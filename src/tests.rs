//! The programs, run by the kernel on packets made up here. Loading them takes
//! `CAP_BPF` and `CAP_NET_ADMIN`: without, these tests say so and pass.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;
use bpf::asm::{Asm, Insn, R1, R2, R6};
use bpf::prog::{
    COOKIE_SHIFT, ESTABLISHED, EVENT_FLOW, EVENT_HANDSHAKE, EVENT_SEGMENT, LISTEN, MAX_HANDSHAKES,
    MAX_PUNTS, MAX_SEGMENTS, REMOTE, SECOND_SHIFT, SERVER, SLOT, SLOT_TCP, SYN_SENT, WINDOW,
};
use packet::{ACK, FIN, PSH, RST, SYN, Segment};
use tunnel::key;

const NEXT: i32 = -1;
const DROP: i32 = 2;
const REDIRECT: i32 = 7;
/// The cookies' key in these tests: that of SipHash's paper, the bytes 0 to 15.
const KEY: [u64; 2] = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];

struct Rig {
    ports: Map<u32, u32>,
    conns: Map<Key, Conn>,
    clients: Map<u32, Client>,
    remotes: Map<Key, u8>,
    events: RingBuf,
    handshakes: RingBuf,
    stats: Counters,
    egress: Program,
    ingress: Program,
    /// `ingress` on packets taken as verified, as the card or GRO leave them.
    verified: Program,
}

impl Rig {
    fn new() -> Option<Self> {
        Self::with(false)
    }

    /// With `--offload-checksum`'s egress program if `offload`.
    fn with(offload: bool) -> Option<Self> {
        let ports = match Map::<u32, u32>::array("rt_ports", 1 << 16) {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("not allowed to load programs here");
                return None;
            }
            ports => ports.unwrap(),
        };
        let conns = Map::<Key, Conn>::hash("rt_conns", 16).unwrap();
        let clients = Map::<u32, Client>::array("rt_clients", prog::CLIENTS).unwrap();
        let remotes = Map::<Key, u8>::hash("rt_remotes", 16).unwrap();
        let events = RingBuf::new("rt_events", 1 << 16).unwrap();
        let handshakes = RingBuf::new("rt_handshakes", 1 << 16).unwrap();
        let secret = Map::<u32, [u64; 2]>::array("rt_secret", 1).unwrap();
        secret.insert(&0u32, &KEY).unwrap();
        let sources = Map::<[u8; 16], [u32; 2]>::lru("rt_sources", 64).unwrap();
        let stats = Counters::new("rt_stats", prog::STATS).unwrap();
        let maps = prog::Maps {
            ports: ports.fd(),
            conns: conns.fd(),
            clients: clients.fd(),
            remotes: remotes.fd(),
            events: events.fd(),
            handshakes: handshakes.fd(),
            secret: secret.fd(),
            sources: sources.fd(),
            stats: stats.fd(),
        };
        let egress = Program::load("rt_egress", &prog::egress(&maps, 1500, offload))
            .unwrap_or_else(|e| panic!("{e}"));
        let ingress = Program::load("rt_ingress", &prog::ingress(&maps, 1500))
            .unwrap_or_else(|e| panic!("{e}"));
        let verified = Program::load("rt_verified", &as_verified(prog::ingress(&maps, 1500)))
            .unwrap_or_else(|e| panic!("{e}"));
        Some(Self {
            ports,
            conns,
            clients,
            remotes,
            events,
            handshakes,
            stats,
            egress,
            ingress,
            verified,
        })
    }

    fn events(&self) -> Vec<(u32, Vec<u8>)> {
        Self::drain(&self.events)
    }

    fn handshakes(&self) -> Vec<(u32, Vec<u8>)> {
        Self::drain(&self.handshakes)
    }

    fn drain(ring: &RingBuf) -> Vec<(u32, Vec<u8>)> {
        let mut found = Vec::new();
        ring.drain(|record| {
            let kind = u32::from_ne_bytes(record[..4].try_into().unwrap());
            let len = u32::from_ne_bytes(record[4..8].try_into().unwrap()) as usize;
            found.push((kind, record[8..8 + len].to_vec()));
        });
        found
    }

    /// A server's: TCP port 1337 accepts connections for UDP port 51820.
    fn listening() -> Option<Self> {
        let rig = Self::new()?;
        rig.ports.insert(&51820u32, &SERVER).unwrap();
        let value = prog::delivers_to(51820) | LISTEN;
        rig.ports.insert(&1337u32, &value).unwrap();
        Some(rig)
    }

    /// The ingress program's verdict on `frame`, and what it made of it.
    fn ingress(&self, frame: &[u8]) -> (i32, Vec<u8>) {
        let mut packet = frame.to_vec();
        (self.ingress.run(&mut packet).unwrap(), packet)
    }

    fn stat(&self, stat: Stat) -> u64 {
        self.stats.counter(stat as u32).unwrap()
    }
}

/// `program`, after a call of `bpf_csum_level` (135) with `BPF_CSUM_LEVEL_INC` (1),
/// which has the packet taken as verified.
fn as_verified(program: Vec<Insn>) -> Vec<Insn> {
    let mut a = Asm::default();
    a.mov(R6, R1);
    a.mov_imm(R2, 1);
    a.call(135);
    a.mov(R1, R6);
    let mut insns = a.finish();
    insns.extend(program);
    insns
}

fn sum(mut acc: u64, bytes: &[u8]) -> u64 {
    for (i, byte) in bytes.iter().enumerate() {
        acc += u64::from(*byte) << if i % 2 == 0 { 8 } else { 0 };
    }
    acc
}

fn fold(mut acc: u64) -> u16 {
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

/// The one's complement sum of the pseudo-header and the transport header and data.
fn l4_sum(src: IpAddr, dst: IpAddr, protocol: u8, l4: &[u8]) -> u16 {
    let acc = sum(sum(0, &octets(src)), &octets(dst)) + u64::from(protocol) + l4.len() as u64;
    fold(sum(acc, l4))
}

/// An Ethernet frame of IP carrying `protocol`'s `l4`, its checksum filled in at
/// `check` (in `l4`) unless `None`.
fn frame(src: IpAddr, dst: IpAddr, protocol: u8, mut l4: Vec<u8>, check: Option<usize>) -> Vec<u8> {
    if let Some(at) = check {
        l4[at..at + 2].fill(0);
        let mut value = !l4_sum(src, dst, protocol, &l4);
        if protocol == 17 && value == 0 {
            value = 0xffff;
        }
        l4[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
    let mut packet = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2];
    if let (IpAddr::V4(s), IpAddr::V4(d)) = (src, dst) {
        packet.extend([0x08, 0x00, 0x45, 0]);
        packet.extend((20 + l4.len() as u16).to_be_bytes());
        packet.extend([0x12, 0x34, 0x40, 0, 61, protocol, 0, 0]);
        packet.extend(s.octets());
        packet.extend(d.octets());
        let check = !fold(sum(0, &packet[14..34]));
        packet[24..26].copy_from_slice(&check.to_be_bytes());
    } else {
        packet.extend([0x86, 0xdd, 0x60, 0, 0, 0]);
        packet.extend((l4.len() as u16).to_be_bytes());
        packet.extend([protocol, 61]);
        packet.extend(octets(src));
        packet.extend(octets(dst));
    }
    packet.extend(l4);
    packet
}

fn udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend(src.port().to_be_bytes());
    l4.extend(dst.port().to_be_bytes());
    l4.extend((8 + payload.len() as u16).to_be_bytes());
    l4.extend([0, 0]);
    l4.extend(payload);
    frame(src.ip(), dst.ip(), 17, l4, Some(6))
}

/// The IP header's length, and its addresses.
fn ip(packet: &[u8]) -> (usize, IpAddr, IpAddr) {
    let ip = &packet[14..];
    if ip[0] >> 4 == 4 {
        assert_eq!(!fold(sum(0, &ip[..20])), 0, "IPv4 header checksum");
        let src: [u8; 4] = ip[12..16].try_into().unwrap();
        let dst: [u8; 4] = ip[16..20].try_into().unwrap();
        assert_eq!(usize::from(u16::from_be_bytes([ip[2], ip[3]])), ip.len());
        (20, src.into(), dst.into())
    } else {
        let src: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst: [u8; 16] = ip[24..40].try_into().unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([ip[4], ip[5]])) + 40,
            ip.len()
        );
        (40, src.into(), dst.into())
    }
}

/// Swaps addresses and ports, which keeps every checksum right: as if the packet had
/// come back from the other end.
fn mirror(packet: &mut [u8]) {
    let (header, ..) = ip(packet);
    let half = if header == 20 { 4 } else { 16 };
    let at = 14 + header - 2 * half;
    let (src, dst) = packet[at..at + 2 * half].split_at_mut(half);
    src.swap_with_slice(dst);
    let (sport, dport) = packet[14 + header..14 + header + 4].split_at_mut(2);
    sport.swap_with_slice(dport);
}

fn payload(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7 + len) as u8).collect()
}

const LOCAL_V4: &str = "192.0.2.1:51820";
const PEER_V4: &str = "198.51.100.7:40001";
const LOCAL_V6: &str = "[2001:db8::1]:51820";
const PEER_V6: &str = "[2001:db8::7]:40001";

/// Datagrams of the connections from UDP port 51820 to `PEER_V4` and `PEER_V6` become
/// segments and come back, the connections in the table or in the port's slot.
fn round_trips(rig: &Rig, slotted: bool) {
    let (udp_flags, tcp_flags) = if slotted {
        (SLOT, SLOT_TCP)
    } else {
        (SERVER, 0)
    };
    rig.ports.insert(&51820u32, &udp_flags).unwrap();
    rig.ports
        .insert(&1337u32, &(prog::delivers_to(51820) | tcp_flags))
        .unwrap();
    for (local, peer) in [(LOCAL_V4, PEER_V4), (LOCAL_V6, PEER_V6)] {
        let (local, peer): (SocketAddr, SocketAddr) =
            (local.parse().unwrap(), peer.parse().unwrap());
        let key = key(51820, peer);
        // The segments come back to this same end: what it sends is what it expects.
        // The numbers wrap around during the test.
        let (mut snd, ack) = (0xffff_ff00u32, 0x1234_5678);
        let conn = |snd, rcv| Conn {
            state: ESTABLISHED,
            tcp_port: 1337u16.to_be_bytes(),
            snd_nxt: snd,
            rcv_nxt: rcv,
            ..Conn::default()
        };
        let set = |conn| {
            if slotted {
                rig.clients
                    .insert(&prog::slot(51820), &Client { conn, key })
            } else {
                rig.conns.insert(&key, &conn)
            }
            .unwrap();
        };
        let current = || {
            if slotted {
                rig.clients.get(&prog::slot(51820)).unwrap().unwrap().conn
            } else {
                rig.conns.get(&key).unwrap().unwrap()
            }
        };
        for len in [1, 2, 3, 100, 1271, 1400] {
            set(conn(snd, ack));
            let data = payload(len);
            let datagram = udp(local, peer, &data);
            let mut packet = datagram.clone();
            assert_eq!(rig.egress.run(&mut packet).unwrap(), NEXT);
            assert_eq!(packet.len(), datagram.len() + 14);
            let (header, src, dst) = ip(&packet);
            assert_eq!((src, dst), (local.ip(), peer.ip()));
            assert_eq!(packet[14 + if header == 20 { 9 } else { 6 }], 6);
            let tcp = &packet[14 + header..];
            assert_eq!(&tcp[..4], &[0x05, 0x39, 0x9c, 0x41], "ports 1337 to 40001");
            assert_eq!(u32::from_be_bytes(tcp[4..8].try_into().unwrap()), snd);
            assert_eq!(u32::from_be_bytes(tcp[8..12].try_into().unwrap()), ack);
            assert_eq!(&tcp[12..16], &[0x50, 0x18, 0xff, 0xff]);
            assert_eq!(&tcp[18..20], &[0, 0], "urgent pointer");
            assert_eq!(&tcp[22..], &data[..]);
            assert_eq!(
                l4_sum(src, dst, 6, tcp),
                0xffff,
                "TCP checksum, {len} bytes"
            );
            let end = snd.wrapping_add(2 + len as u32);
            assert_eq!(current().snd_nxt, end);

            // The segment, come back, is the datagram again, and acknowledged.
            set(conn(ack, snd));
            mirror(&mut packet);
            let replay = packet.clone();
            assert_eq!(rig.ingress.run(&mut packet).unwrap(), NEXT);
            let mut expected = datagram.clone();
            mirror(&mut expected);
            assert_eq!(packet, expected, "{len} bytes");
            assert_eq!(current().rcv_nxt, end);
            // Once acknowledged, the same segment acknowledges nothing more.
            set(conn(ack, end.wrapping_add(5000)));
            let mut packet = replay.clone();
            assert_eq!(rig.ingress.run(&mut packet).unwrap(), NEXT);
            assert_eq!(current().rcv_nxt, end.wrapping_add(5000));
            // Verified, it is the datagram with the 2 bytes ahead of it as checksum.
            let at = 14 + header;
            expected[at + 6..at + 8].copy_from_slice(&replay[at + 20..at + 22]);
            let mut packet = replay;
            assert_eq!(rig.verified.run(&mut packet).unwrap(), NEXT);
            assert_eq!(packet, expected, "{len} bytes, verified");
            snd = end;
        }
    }
    assert_eq!(rig.events(), []);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn datagrams_become_segments_and_back() {
    let Some(rig) = Rig::new() else { return };
    round_trips(&rig, false);

    // A datagram that fills the 1500-byte MTU would not leave once a segment.
    let (local, peer): (SocketAddr, SocketAddr) =
        (LOCAL_V4.parse().unwrap(), PEER_V4.parse().unwrap());
    let mut packet = udp(local, peer, &payload(1500 - 28));
    assert_eq!(rig.egress.run(&mut packet).unwrap(), DROP);
    assert_eq!(rig.stat(Stat::TooBig), 1);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn segments_left_to_the_card_come_out_the_same() {
    // Only whether the packet is marked encapsulated differs, which tests cannot see.
    let Some(rig) = Rig::with(true) else { return };
    round_trips(&rig, true);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn clients_find_their_connection_in_its_slot() {
    let Some(rig) = Rig::new() else { return };
    round_trips(&rig, true);

    // Only through the ports' flags, and only for the packets of its key: the others
    // are of the connection in the table. The one in the slot, still opening, has
    // those it takes dropped.
    rig.ports.insert(&40001u32, &REMOTE).unwrap();
    let flagged = [
        (51820u32, SLOT),
        (1337, prog::delivers_to(51820) | SLOT_TCP),
    ];
    let unflagged = [(51820u32, 0), (1337, prog::delivers_to(51820))];
    // Remotes whose keys differ from the packets' in one of the words compared each.
    let v4: &[&str] = &[
        "198.51.100.7:40002",
        "198.51.100.8:40001",
        "[::c633:6407]:40001",
        "[2001:db8::ffff:c633:6407]:40001",
    ];
    let v6: &[&str] = &[
        "[2001:db8::7]:40002",
        "[2001:db8::8]:40001",
        "[2001:db9::7]:40001",
    ];
    for (local, peer, others) in [(LOCAL_V4, PEER_V4, v4), (LOCAL_V6, PEER_V6, v6)] {
        let (local, peer): (SocketAddr, SocketAddr) =
            (local.parse().unwrap(), peer.parse().unwrap());
        let conn = Conn {
            state: ESTABLISHED,
            tcp_port: 1337u16.to_be_bytes(),
            ..Conn::default()
        };
        rig.conns.insert(&key(51820, peer), &conn).unwrap();
        let datagram = udp(local, peer, b"data");
        let mut segment = datagram.clone();
        assert_eq!(rig.egress.run(&mut segment).unwrap(), NEXT);
        mirror(&mut segment);
        let verdicts = |key, ports: [(u32, u32); 2]| {
            let conn = Conn {
                state: SYN_SENT,
                ..conn
            };
            rig.clients
                .insert(&prog::slot(51820), &Client { conn, key })
                .unwrap();
            for (port, value) in ports {
                rig.ports.insert(&port, &value).unwrap();
            }
            let (mut datagram, mut segment) = (datagram.clone(), segment.clone());
            let egress = rig.egress.run(&mut datagram).unwrap();
            (egress, rig.ingress.run(&mut segment).unwrap())
        };
        let mine = key(51820, peer);
        assert_eq!(verdicts(mine, flagged), (DROP, DROP));
        assert_eq!(verdicts(mine, unflagged), (NEXT, NEXT));
        let others = (others.iter())
            .map(|other| key(51820, other.parse().unwrap()))
            .chain([key(51820 + prog::CLIENTS as u16, peer)]);
        for other in others {
            assert_eq!(verdicts(other, flagged), (NEXT, NEXT), "{other:?}");
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn only_data_acknowledging_what_was_sent_moves_the_numbers() {
    let Some(rig) = Rig::new() else { return };
    rig.ports.insert(&51820u32, &SERVER).unwrap();
    rig.ports
        .insert(&1337u32, &prog::delivers_to(51820))
        .unwrap();
    let (local, peer): (SocketAddr, SocketAddr) =
        (LOCAL_V4.parse().unwrap(), PEER_V4.parse().unwrap());
    let key = key(51820, peer);
    let conn = |snd, rcv| Conn {
        state: ESTABLISHED,
        tcp_port: 1337u16.to_be_bytes(),
        snd_nxt: snd,
        rcv_nxt: rcv,
        ..Conn::default()
    };
    // A datagram of 100 bytes, 102 of data from 1000, acknowledging 5000, comes back to
    // this same end.
    rig.conns.insert(&key, &conn(1000, 5000)).unwrap();
    let datagram = udp(local, peer, &payload(100));
    let mut segment = datagram.clone();
    assert_eq!(rig.egress.run(&mut segment).unwrap(), NEXT);
    mirror(&mut segment);
    let mut expected = datagram;
    mirror(&mut expected);
    for (snd, rcv) in [
        (5000, 1102),
        (5000 + WINDOW, 1102),
        (5001 + WINDOW, 1000),
        (4999, 1000),
    ] {
        rig.conns.insert(&key, &conn(snd, 1000)).unwrap();
        let mut packet = segment.clone();
        assert_eq!(rig.ingress.run(&mut packet).unwrap(), NEXT);
        assert_eq!(packet, expected, "the data arrives all the same");
        let current = rig.conns.get(&key).unwrap().unwrap();
        assert_eq!(current.rcv_nxt, rcv, "{snd} sent");
    }
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn other_traffic_goes_through_untouched() {
    let Some(rig) = Rig::new() else { return };
    rig.ports.insert(&51820u32, &SERVER).unwrap();
    let (local, peer): (SocketAddr, SocketAddr) =
        (LOCAL_V4.parse().unwrap(), PEER_V4.parse().unwrap());
    let other: SocketAddr = "192.0.2.1:53".parse().unwrap();
    for datagram in [
        udp(other, peer, b"dns"),
        udp(local, peer, b"no connection yet"),
    ] {
        let mut packet = datagram.clone();
        assert_eq!(rig.egress.run(&mut packet).unwrap(), NEXT);
        assert_eq!(packet, datagram);
    }
    let mut l4 = vec![
        0x9c, 0x41, 0x00, 0x16, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0,
    ];
    l4.extend(b"ssh");
    let segment = frame(peer.ip(), local.ip(), 6, l4, Some(16));
    let mut packet = segment.clone();
    assert_eq!(rig.ingress.run(&mut packet).unwrap(), NEXT);
    assert_eq!(packet, segment);
    assert_eq!(rig.events(), []);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn what_is_not_data_goes_to_userspace() {
    let Some(rig) = Rig::new() else { return };
    let (local, peer): (SocketAddr, SocketAddr) =
        (LOCAL_V4.parse().unwrap(), PEER_V4.parse().unwrap());
    // A client: datagrams to the remote open a connection.
    rig.ports.insert(&40001u32, &REMOTE).unwrap();
    rig.remotes.insert(&key(0, peer), &1u8).unwrap();
    let mut packet = udp(local, peer, b"handshake initiation");
    assert_eq!(rig.egress.run(&mut packet).unwrap(), DROP);
    let events = rig.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, EVENT_FLOW);
    let initiation = &b"handshake initiation"[..];
    assert_eq!(
        packet::udp(&events[0].1),
        Some((local, peer, Some(initiation)))
    );

    // Until established, its first datagrams go to userspace, which sends them once
    // it is; the others are dropped.
    let conn = Conn {
        state: SYN_SENT,
        tcp_port: 50000u16.to_be_bytes(),
        snd_nxt: 1,
        ..Conn::default()
    };
    rig.conns.insert(&key(51820, peer), &conn).unwrap();
    for _ in 0..10 {
        let mut packet = udp(local, peer, b"data");
        assert_eq!(rig.egress.run(&mut packet).unwrap(), DROP);
    }
    let events = rig.events();
    assert_eq!(events.len(), MAX_PUNTS as usize);
    let data = &b"data"[..];
    assert_eq!(packet::udp(&events[7].1), Some((local, peer, Some(data))));

    // Its SYN-ACK goes to userspace, and not to the kernel's TCP.
    rig.ports
        .insert(&50000u32, &prog::delivers_to(51820))
        .unwrap();
    let synack = packet::Segment {
        src: peer,
        dst: SocketAddr::new(local.ip(), 50000),
        seq: 7,
        ack: 2,
        flags: packet::SYN | packet::ACK,
        len: 0,
    };
    let mut packet = vec![2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 0x08, 0x00];
    packet.extend(packet::build(&synack, &[], 1500));
    assert_eq!(rig.ingress.run(&mut packet).unwrap(), DROP);
    let events = rig.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].0, EVENT_SEGMENT);
    assert_eq!(packet::tcp(&events[0].1), Some(synack));
}

const LISTENING_V4: &str = "192.0.2.1:1337";
const LISTENING_V6: &str = "[2001:db8::1]:1337";

/// Nanoseconds on the clock the programs read.
fn monotonic() -> u64 {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is valid for the call.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64
}

/// Waits, if `shift`'s period on that clock ends within `margin`, for the next one,
/// and returns it: what a test asks of the programs then falls within it.
fn within(shift: i32, margin: Duration) -> u64 {
    let length = 1u64 << shift;
    let left = length - monotonic() % length;
    if u128::from(left) < margin.as_nanos() {
        std::thread::sleep(Duration::from_nanos(left));
    }
    monotonic() >> shift
}

/// The cookies' period, a second from its end at least.
fn period() -> u64 {
    within(COOKIE_SHIFT, Duration::from_secs(1))
}

/// SipHash-2-4 keyed by `KEY`, as the standard library has it.
#[allow(deprecated)]
fn siphash(message: &[u8]) -> u64 {
    use std::hash::{Hasher, SipHasher};
    let mut hasher = SipHasher::new_with_keys(KEY[0], KEY[1]);
    hasher.write(message);
    hasher.finish()
}

/// The cookie of a SYN from `remote` to `local` in `period`, whose parity it ends in.
fn cookie(remote: SocketAddr, local: SocketAddr, period: u64) -> u32 {
    let mut message = Vec::new();
    message.extend(key(0, remote).remote);
    message.extend(key(0, local).remote);
    message.extend(remote.port().to_be_bytes());
    message.extend(local.port().to_be_bytes());
    message.extend((period as u32).to_ne_bytes());
    siphash(&message) as u32 & !1 | period as u32 & 1
}

/// `segment`, its TCP header with `options`, carrying `data`, as a frame to this host:
/// the device of test runs, loopback, has the address 0.
fn tcp(segment: &Segment, options: &[u8], data: &[u8]) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend(segment.src.port().to_be_bytes());
    l4.extend(segment.dst.port().to_be_bytes());
    l4.extend(segment.seq.to_be_bytes());
    l4.extend(segment.ack.to_be_bytes());
    l4.extend([(((20 + options.len()) / 4) << 4) as u8, segment.flags]);
    l4.extend([0x72, 0x10, 0, 0, 0, 0]);
    l4.extend(options);
    l4.extend(data);
    let mut packet = frame(segment.src.ip(), segment.dst.ip(), 6, l4, Some(16));
    packet[..6].fill(0);
    packet
}

/// The answer `got` to `sent`, which must go back where `sent` came from, the segment
/// as userspace builds it, with the IPv4 checksum it leaves to the kernel.
fn answered(sent: &[u8], got: &[u8]) -> Segment {
    assert_eq!((&got[..6], &got[6..12]), (&sent[6..12], &sent[..6]));
    let (header, ..) = ip(got);
    let segment = packet::tcp(&got[14..]).expect("a segment");
    let mut built = packet::build(&segment, &[], 1500);
    if header == 20 {
        built[10..12].copy_from_slice(&got[24..26]);
    }
    assert_eq!(&got[14..], &built[..], "{segment:?}");
    segment
}

/// Pairs of a listening address and a peer, IPv4 then IPv6.
fn ends() -> [(SocketAddr, SocketAddr); 2] {
    [(LISTENING_V4, PEER_V4), (LISTENING_V6, PEER_V6)]
        .map(|(local, peer)| (local.parse().unwrap(), peer.parse().unwrap()))
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn syns_get_their_cookie_back() {
    let Some(rig) = Rig::listening() else { return };
    // Whatever the SYN's options, Linux's with timestamps among them, and its data.
    let linux = [
        2, 4, 5, 180, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    for (local, peer) in ends() {
        for (options, data) in [
            (&[][..], &[][..]),
            (&[2, 4, 5, 180, 1, 1, 4, 2, 1, 3, 3, 14][..], &[][..]),
            (&linux[..], &b"fast open"[..]),
        ] {
            let syn = Segment {
                src: peer,
                dst: local,
                seq: u32::MAX,
                ack: 0,
                flags: SYN,
                len: 0,
            };
            let period = period();
            let sent = tcp(&syn, options, data);
            let (verdict, got) = rig.ingress(&sent);
            assert_eq!(verdict, REDIRECT);
            let synack = answered(&sent, &got);
            assert_eq!(
                (synack.seq, synack.ack, synack.flags),
                (cookie(peer, local, period), 0, SYN | ACK)
            );
        }
    }
    assert_eq!((rig.events(), rig.handshakes()), (vec![], vec![]));
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn cookies_are_siphash() {
    assert_eq!(
        siphash(&(0..15).collect::<Vec<u8>>()),
        0xa129_ca61_49be_45e5,
        "the paper's"
    );
    let Some(rig) = Rig::listening() else { return };
    let mut random = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        random
    };
    for n in 0..1000 {
        let (local, remote): (IpAddr, IpAddr) = if n % 2 == 0 {
            (
                Ipv4Addr::from_bits(next() as u32).into(),
                Ipv4Addr::from_bits(next() as u32).into(),
            )
        } else {
            let mut wide = || u128::from(next()) << 64 | u128::from(next());
            (
                Ipv6Addr::from_bits(wide()).into(),
                Ipv6Addr::from_bits(wide()).into(),
            )
        };
        let (local, remote) = (
            SocketAddr::new(local, 1337),
            SocketAddr::new(remote, next() as u16),
        );
        let syn = Segment {
            src: remote,
            dst: local,
            seq: next() as u32,
            ack: 0,
            flags: SYN,
            len: 0,
        };
        let period = period();
        let (verdict, got) = rig.ingress(&tcp(&syn, &[], &[]));
        assert_eq!(verdict, REDIRECT);
        let synack = packet::tcp(&got[14..]).unwrap();
        assert_eq!(synack.seq, cookie(remote, local, period), "{syn:?}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn acknowledged_cookies_complete_handshakes() {
    let Some(rig) = Rig::listening() else { return };
    for (local, peer) in ends() {
        let period = period();
        // Of this period or the one before, not older, nor of the next; in the first
        // two after boot, the older ones wrap as the program's 32 bits do.
        for (port, at, valid) in [
            (1, period, true),
            (2, period.wrapping_sub(1), true),
            (3, period.wrapping_sub(2), false),
            (4, period + 1, false),
        ] {
            let src = SocketAddr::new(peer.ip(), port);
            let ack = Segment {
                src,
                dst: local,
                seq: 7,
                ack: cookie(src, local, at).wrapping_add(1),
                flags: ACK,
                len: 0,
            };
            let sent = tcp(&ack, &[], &[]);
            let (verdict, got) = rig.ingress(&sent);
            if valid {
                assert_eq!(verdict, DROP);
                let handshakes = rig.handshakes();
                assert_eq!(handshakes.len(), 1);
                assert_eq!(handshakes[0].0, EVENT_HANDSHAKE);
                assert_eq!(packet::tcp(&handshakes[0].1), Some(ack));
            } else {
                assert_eq!(verdict, REDIRECT);
                let rst = answered(&sent, &got);
                assert_eq!((rst.seq, rst.ack, rst.flags), (ack.ack, 0, RST));
            }
        }
        // The first data acknowledging the cookie complete it too, when the ACK was
        // lost; a FIN does not.
        for (port, flags, data, valid) in [
            (5, ACK | PSH, &b"data"[..], true),
            (6, ACK | FIN, &[][..], false),
        ] {
            let src = SocketAddr::new(peer.ip(), port);
            let segment = Segment {
                src,
                dst: local,
                seq: 7,
                ack: cookie(src, local, period).wrapping_add(1),
                flags,
                len: data.len(),
            };
            let (verdict, _) = rig.ingress(&tcp(&segment, &[], data));
            let handshakes = rig.handshakes();
            assert_eq!(
                (verdict, handshakes.len()),
                if valid { (DROP, 1) } else { (REDIRECT, 0) }
            );
            if valid {
                assert_eq!(packet::tcp(&handshakes[0].1), Some(segment));
            }
        }
    }
    assert_eq!(rig.events(), []);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn strangers_get_resets() {
    let Some(rig) = Rig::listening() else { return };
    for (local, peer) in ends() {
        let segment = |flags, seq, ack| Segment {
            src: peer,
            dst: local,
            seq,
            ack,
            flags,
            len: 0,
        };
        for (sent, data, (flags, seq, ack)) in [
            // At the number acknowledged.
            (segment(ACK, 5, 77), &[][..], (RST, 77, 0)),
            (segment(SYN | ACK, 5, 77), &[], (RST, 77, 0)),
            (segment(ACK | PSH, 5, 77), b"data", (RST, 77, 0)),
            // Acknowledging the segment, its data, its FIN or SYN.
            (segment(FIN, 5, 0), b"data", (RST | ACK, 0, 10)),
            (segment(0, u32::MAX, 0), b"data", (RST | ACK, 0, 3)),
            (segment(SYN | FIN, 5, 0), &[], (RST | ACK, 0, 6)),
        ] {
            let frame = tcp(&sent, &[], data);
            let (verdict, got) = rig.ingress(&frame);
            assert_eq!(verdict, REDIRECT, "{sent:?}");
            let rst = answered(&frame, &got);
            assert_eq!((rst.flags, rst.seq, rst.ack), (flags, seq, ack), "{sent:?}");
        }
        // Resets get none.
        for flags in [RST, RST | ACK] {
            let (verdict, _) = rig.ingress(&tcp(&segment(flags, 5, 77), &[], &[]));
            assert_eq!(verdict, DROP);
        }
        // To a client's port, of no connection: userspace closed it.
        rig.ports
            .insert(&40001u32, &prog::delivers_to(51820))
            .unwrap();
        let to_client = Segment {
            dst: SocketAddr::new(local.ip(), 40001),
            ..segment(SYN, 5, 0)
        };
        assert_eq!(rig.ingress(&tcp(&to_client, &[], &[])).0, DROP);
        // To another host on the link: the kernel's.
        let mut other = tcp(&segment(SYN, 5, 0), &[], &[]);
        other[..6].copy_from_slice(&[2, 0, 0, 0, 0, 9]);
        assert_eq!(rig.ingress(&other), (NEXT, other));
    }
    assert_eq!((rig.events(), rig.handshakes()), (vec![], vec![]));
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn a_source_completes_so_many_handshakes_a_second() {
    let Some(rig) = Rig::listening() else { return };
    let period = period();
    within(SECOND_SHIFT, Duration::from_millis(100));
    let handshake = |peer: &str| {
        let peer: SocketAddr = peer.parse().unwrap();
        let local = ends()[usize::from(peer.is_ipv6())].0;
        let ack = Segment {
            src: peer,
            dst: local,
            seq: 1,
            ack: cookie(peer, local, period).wrapping_add(1),
            flags: ACK,
            len: 0,
        };
        assert_eq!(rig.ingress(&tcp(&ack, &[], &[])).0, DROP);
        rig.handshakes().len() == 1
    };
    for port in 0..MAX_HANDSHAKES {
        assert!(handshake(&format!("192.0.2.9:{}", 1000 + port)));
    }
    assert!(!handshake("192.0.2.9:2000"));
    assert!(handshake("192.0.2.10:2000"));
    // An IPv6 source is a /64.
    for port in 0..MAX_HANDSHAKES {
        assert!(handshake(&format!("[2001:db8:1::1]:{}", 1000 + port)));
    }
    assert!(!handshake("[2001:db8:1::2]:2000"));
    assert!(handshake("[2001:db8:1:1::1]:2000"));
    assert_eq!(rig.stat(Stat::TooManyHandshakes), 2);
}

#[test]
#[cfg_attr(miri, ignore = "system calls")]
fn a_connection_sends_userspace_so_many_segments_a_second() {
    let Some(rig) = Rig::listening() else { return };
    let (local, peer) = ends()[0];
    let conn = Conn {
        state: ESTABLISHED,
        tcp_port: 1337u16.to_be_bytes(),
        snd_nxt: 1000,
        rcv_nxt: 5000,
        ..Conn::default()
    };
    rig.conns.insert(&key(51820, peer), &conn).unwrap();
    within(SECOND_SHIFT, Duration::from_millis(100));
    let probe = Segment {
        src: peer,
        dst: local,
        seq: 4999,
        ack: 1000,
        flags: ACK,
        len: 0,
    };
    for _ in 0..MAX_SEGMENTS + 4 {
        assert_eq!(rig.ingress(&tcp(&probe, &[], &[])).0, DROP);
    }
    let events = rig.events();
    assert_eq!(events.len(), MAX_SEGMENTS as usize);
    for (kind, data) in events {
        assert_eq!(
            (kind, packet::tcp(&data)),
            (EVENT_SEGMENT, Some(probe.clone()))
        );
    }
    assert_eq!(rig.stat(Stat::TooManySegments), 4);
    // Its data still arrive.
    let data = Segment {
        seq: 5000,
        len: 10,
        ..probe
    };
    assert_eq!(rig.ingress(&tcp(&data, &[], b"\0\0datagram")).0, NEXT);
}
