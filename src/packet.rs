//! The packets userspace reads and writes: the headers the programs copy to it, and
//! the segments without data it sends itself, IP header included.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const PSH: u8 = 0x08;
pub const ACK: u8 = 0x10;

/// The window every segment advertises, scaled by `WINDOW_SCALE` once both ends
/// agreed in their SYNs: 1 GiB, so that middleboxes tracking windows let through
/// whatever is in flight between two acknowledgments.
const WINDOW: u16 = 0xffff;
const WINDOW_SCALE: u8 = 14;

/// A TCP segment, its data left out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    /// Bytes of data.
    pub len: usize,
}

impl Segment {
    pub fn has(&self, flags: u8) -> bool {
        self.flags & flags == flags
    }

    /// Only ACK among SYN, FIN, RST and ACK, without data.
    pub fn is_bare_ack(&self) -> bool {
        self.flags & (SYN | FIN | RST | ACK) == ACK && self.len == 0
    }
}

/// The addresses of an IP packet, and what follows its header: IPv4 without options
/// or IPv6 without extension headers, as the programs only hand over those.
fn ip(packet: &[u8]) -> Option<(IpAddr, IpAddr, u8, usize, &[u8])> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 && packet[0] == 0x45 => {
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let src = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?);
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?);
            let len = total.checked_sub(20)?;
            Some((src.into(), dst.into(), packet[9], len, &packet[20..]))
        }
        6 if packet.len() >= 40 => {
            let len = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
            Some((src.into(), dst.into(), packet[6], len, &packet[40..]))
        }
        _ => None,
    }
}

/// The source and destination of a UDP datagram, and its payload if `packet` holds
/// all of it.
pub fn udp(packet: &[u8]) -> Option<(SocketAddr, SocketAddr, Option<&[u8]>)> {
    let (src, dst, protocol, len, l4) = ip(packet)?;
    if protocol != 17 || l4.len() < 8 {
        return None;
    }
    let port = |at: usize| u16::from_be_bytes([l4[at], l4[at + 1]]);
    let payload = (len >= 8 && l4.len() >= len).then(|| &l4[8..len]);
    Some((
        SocketAddr::new(src, port(0)),
        SocketAddr::new(dst, port(2)),
        payload,
    ))
}

pub fn tcp(packet: &[u8]) -> Option<Segment> {
    let (src, dst, protocol, len, l4) = ip(packet)?;
    if protocol != 6 || l4.len() < 20 {
        return None;
    }
    let u16_at = |at: usize| u16::from_be_bytes([l4[at], l4[at + 1]]);
    let u32_at = |at: usize| u32::from_be_bytes([l4[at], l4[at + 1], l4[at + 2], l4[at + 3]]);
    let header = usize::from(l4[12] >> 4) * 4;
    Some(Segment {
        src: SocketAddr::new(src, u16_at(0)),
        dst: SocketAddr::new(dst, u16_at(2)),
        seq: u32_at(4),
        ack: u32_at(8),
        flags: l4[13],
        len: len.checked_sub(header)?,
    })
}

/// Adds `bytes` to a one's complement sum, as 16-bit big-endian words.
fn sum(mut acc: u32, bytes: &[u8]) -> u32 {
    let (words, rest) = bytes.as_chunks::<2>();
    for word in words {
        acc += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = rest {
        acc += u32::from(*last) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

/// The TCP checksum of `l4`, header and data, whose checksum field holds zero.
fn checksum(src: IpAddr, dst: IpAddr, l4: &[u8]) -> u16 {
    let mut acc = sum(0, &octets(src));
    acc = sum(acc, &octets(dst));
    acc += 6 + l4.len() as u32;
    !fold(sum(acc, l4))
}

/// The segment, carrying `payload`, as an IP packet for a raw socket that sends
/// headers as given. SYNs carry the options of Linux's without timestamps: the largest
/// segment the path's `mtu` takes, SACK permitted, the window scale. IPv4 leaves its
/// identification and checksum to the kernel.
pub fn build(segment: &Segment, payload: &[u8], mtu: u32) -> Vec<u8> {
    let options: &[u8] = if segment.has(SYN) {
        let headers = if segment.src.is_ipv4() { 40 } else { 60 };
        let mss = u16::try_from(mtu.saturating_sub(headers)).unwrap_or(u16::MAX);
        let [high, low] = mss.to_be_bytes();
        &[2, 4, high, low, 1, 1, 4, 2, 1, 3, 3, WINDOW_SCALE]
    } else {
        &[]
    };
    let mut l4 = Vec::with_capacity(20 + options.len());
    l4.extend(segment.src.port().to_be_bytes());
    l4.extend(segment.dst.port().to_be_bytes());
    l4.extend(segment.seq.to_be_bytes());
    l4.extend(segment.ack.to_be_bytes());
    l4.extend([(((20 + options.len()) / 4) << 4) as u8, segment.flags]);
    l4.extend(WINDOW.to_be_bytes());
    l4.extend([0; 4]);
    l4.extend(options);
    l4.extend(payload);
    let check = checksum(segment.src.ip(), segment.dst.ip(), &l4);
    l4[16..18].copy_from_slice(&check.to_be_bytes());

    let mut packet = Vec::with_capacity(40 + l4.len());
    match (segment.src.ip(), segment.dst.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet.extend([0x45, 0]);
            packet.extend((20 + l4.len() as u16).to_be_bytes());
            // No identification, don't fragment, a TTL of 64, TCP.
            packet.extend([0, 0, 0x40, 0, 64, 6, 0, 0]);
            packet.extend(src.octets());
            packet.extend(dst.octets());
        }
        (src, dst) => {
            packet.extend([0x60, 0, 0, 0]);
            packet.extend((l4.len() as u16).to_be_bytes());
            packet.extend([6, 64]);
            packet.extend(octets(src));
            packet.extend(octets(dst));
        }
    }
    packet.extend(l4);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn segment(src: &str, dst: &str, flags: u8) -> Segment {
        Segment {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            seq: 0x0102_0304,
            ack: 0xa0b0_c0d0,
            flags,
            len: 0,
        }
    }

    #[test]
    fn segments_read_back_as_built() {
        for (src, dst) in [
            ("192.0.2.1:51820", "198.51.100.7:1337"),
            ("[2001:db8::1]:40000", "[2001:db8::2]:443"),
        ] {
            for flags in [SYN, SYN | ACK, ACK, RST | ACK] {
                let sent = segment(src, dst, flags);
                let packet = build(&sent, &[], 1500);
                assert_eq!(tcp(&packet), Some(sent.clone()));
                let data = Segment {
                    len: 3,
                    ..sent.clone()
                };
                assert_eq!(tcp(&build(&data, b"abc", 1500)), Some(data));
            }
        }
    }

    #[test]
    fn checksums_verify() {
        let packet = build(
            &segment("192.0.2.1:51820", "198.51.100.7:1337", SYN),
            &[],
            1500,
        );
        let (src, dst, _, _, l4) = ip(&packet).unwrap();
        // A segment with its checksum sums to all ones.
        let mut acc = sum(0, &octets(src));
        acc = sum(acc, &octets(dst));
        acc += 6 + l4.len() as u32;
        assert_eq!(fold(sum(acc, l4)), 0xffff);
        assert_eq!(&l4[20..], &[2, 4, 0x05, 0xb4, 1, 1, 4, 2, 1, 3, 3, 14]);
        assert_eq!(l4[12], 8 << 4);
    }

    #[test]
    fn syns_say_the_largest_segment_the_path_takes() {
        for (src, dst, mtu, mss) in [
            ("192.0.2.1:1", "192.0.2.2:2", 1500, 1460u16),
            ("192.0.2.1:1", "192.0.2.2:2", 9000, 8960),
            ("[2001:db8::1]:1", "[2001:db8::2]:2", 1500, 1440),
        ] {
            let packet = build(&segment(src, dst, SYN), &[], mtu);
            let (.., l4) = ip(&packet).unwrap();
            assert_eq!(l4[22..24], mss.to_be_bytes());
        }
    }

    #[test]
    fn odd_lengths_pad_with_zero() {
        assert_eq!(sum(0, &[0x12, 0x34, 0x56]), 0x1234 + 0x5600);
        assert_eq!(fold(0x1_fffe), 0xffff);
    }

    #[test]
    fn truncated_or_foreign_packets_are_refused() {
        let packet = build(&segment("192.0.2.1:1", "192.0.2.2:2", ACK), &[], 1500);
        assert_eq!(tcp(&packet[..30]), None);
        assert_eq!(udp(&packet), None);
        assert_eq!(tcp(&[0x46; 60]), None);
        assert_eq!(tcp(&[]), None);
    }
}
