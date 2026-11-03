//! The two programs, on each interface: egress turns the tunnels' UDP datagrams into
//! TCP segments as they leave, ingress turns the segments back into datagrams before
//! the kernel's network stack sees them. The connections' state lives in maps that
//! userspace fills; whatever these programs do not handle is copied to userspace and
//! dropped, so that the kernel's TCP never answers for a connection it knows nothing
//! about.
//!
//! The segments carry 12 bytes more than the datagrams: the TCP header is 20 bytes,
//! UDP's 8. Both directions insert or remove them right after the IP header, which
//! moves headers only, never the payload.

use super::asm::{Asm, Cond, FP, Insn, Label, R0, R1, R2, R3, R4, R5, R6, R7, R8, R9, Reg, Size};

/// A connection, keyed by the datagrams' local UDP port and remote address: what both
/// directions know.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Key {
    /// In network order, as are the ports below.
    pub udp_port: [u8; 2],
    pub remote_port: [u8; 2],
    /// IPv4 mapped to IPv6.
    pub remote: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conn {
    pub state: u32,
    /// Local TCP port, in network order.
    pub tcp_port: [u8; 2],
    pub pad: u16,
    /// Next sequence number to send, which egress advances, and the next one expected
    /// from the peer, which ingress advances; both in host order.
    pub snd_nxt: u32,
    pub rcv_nxt: u32,
    /// Datagrams copied to userspace since the connection started opening, which
    /// egress counts: past `MAX_PUNTS`, it drops them instead.
    pub punts: u32,
}

const STATE: i16 = 0;
const TCP_PORT: i16 = 4;
const SND_NXT: i16 = 8;
const RCV_NXT: i16 = 12;
const PUNTS: i16 = 16;
pub const MAX_PUNTS: u32 = 8;
/// How far behind the next sequence number to send a segment's acknowledgment may be
/// for its data to move the next one expected: 64 MiB, half a second at 1 Gbit/s.
/// Only the peer knows what it got: anyone else, guessing, would set the number
/// resets must have to end the connection. Further behind, data still arrives.
pub const WINDOW: u32 = 1 << 26;

/// Datagrams are dropped until then: the handshake is userspace's.
pub const SYN_SENT: u32 = 1;
pub const ESTABLISHED: u32 = 2;

/// Values of the ports array, by port number. Its UDP datagrams leaving from a port
/// with `SERVER`, or to one with `REMOTE`, may be a connection's.
pub const SERVER: u32 = 1;
pub const REMOTE: u32 = 2;

/// For the ports array: segments arriving to TCP port `tcp` are datagrams for local
/// UDP port `udp`.
pub fn delivers_to(udp: u16) -> u32 {
    u32::from(u16::from_ne_bytes(udp.to_be_bytes())) << 16
}

/// What is copied to userspace: its kind, the length copied, then the packet from its
/// IP header. `EVENT_FLOW`: a datagram of a connection not established, or to a
/// remote from a port without one, up to `DATAGRAM` bytes. `EVENT_SEGMENT`: the
/// headers of a segment that is not an established connection's data, up to
/// `EVENT_DATA` bytes.
#[repr(C)]
pub struct Event {
    pub kind: u32,
    pub len: u32,
    pub data: [u8; EVENT_DATA],
}

pub const EVENT_FLOW: u32 = 1;
pub const EVENT_SEGMENT: u32 = 2;
/// The largest IPv6 header, then the largest TCP one.
pub const EVENT_DATA: usize = 104;
/// A datagram as large as a standard Ethernet frame carries, and some.
pub const DATAGRAM: usize = 1600;

/// Packets dropped for a reason userspace reports, counted per CPU.
#[derive(Clone, Copy, Debug)]
pub enum Stat {
    /// Dropped, userspace's buffer being full.
    EventsLost,
    /// Datagrams sent with UDP segmentation offload, which could only leave as UDP.
    Segmented,
    /// Datagrams too large for the interface once segments.
    TooBig,
    /// Datagrams without a checksum, or empty, which segments cannot carry.
    Unsupported,
    /// Segments the receive offload merged, which cannot be split back.
    Merged,
    /// Packets the kernel refused to resize.
    Failed,
}

pub const STATS: u32 = Stat::Failed as u32 + 1;

/// Descriptors of the maps, for the programs to load.
pub struct Maps {
    pub ports: i32,
    pub conns: i32,
    pub remotes: i32,
    pub events: i32,
    pub stats: i32,
}

// Offsets in `struct __sk_buff`.
const SKB_LEN: i16 = 0;
const SKB_PROTOCOL: i16 = 16;
const SKB_DATA: i16 = 76;
const SKB_DATA_END: i16 = 80;
const SKB_GSO_SEGS: i16 = 164;

// Helpers.
const MAP_LOOKUP_ELEM: i32 = 1;
const SKB_STORE_BYTES: i32 = 9;
const L4_CSUM_REPLACE: i32 = 11;
const SKB_LOAD_BYTES: i32 = 26;
const SKB_ADJUST_ROOM: i32 = 50;
const RINGBUF_OUTPUT: i32 = 130;
const RINGBUF_RESERVE: i32 = 131;
const RINGBUF_SUBMIT: i32 = 132;

const ADJ_ROOM_NET: i32 = 0;
const ADJ_ROOM_ENCAP_L3_IPV4: i32 = 1 << 1;
const ADJ_ROOM_ENCAP_L3_IPV6: i32 = 1 << 2;
const ADJ_ROOM_ENCAP_L4_UDP: i32 = 1 << 4;
const ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;
const RECOMPUTE_CSUM: i32 = 1;

/// tcx verdicts: on to the next program, if any, then the kernel; or dropped.
const NEXT: i32 = -1;
const DROP: i32 = 2;

/// Ethernet, without VLAN tags: what the programs see on the interfaces they accept.
const ETH: i16 = 14;
/// TCP header minus UDP header.
const GROWTH: i32 = 12;

// Stack slots, from the frame pointer.
const IDX: i16 = -8;
const KEY: i16 = -48;
const PLEN: i16 = -56;
const ACK: i16 = -52;
const SEQ: i16 = -64;
const PORTS: i16 = -60;
const SUM: i16 = -72;
const HDR: i16 = -80;
const EVENT: i16 = -192;

/// A 16-bit field as it is in the packet, read as a native integer: values written
/// to packets or compared with what they hold are given this way.
fn wire16(bytes: [u8; 2]) -> i32 {
    i32::from(u16::from_ne_bytes(bytes))
}

#[derive(Clone, Copy, PartialEq)]
enum Family {
    V4,
    V6,
}

impl Family {
    /// `skb->protocol`.
    fn ethertype(self) -> i32 {
        match self {
            Self::V4 => wire16([0x08, 0x00]),
            Self::V6 => wire16([0x86, 0xdd]),
        }
    }

    fn header(self) -> i16 {
        match self {
            Self::V4 => 20,
            Self::V6 => 40,
        }
    }

    /// Offset of the protocol of what follows.
    fn protocol(self) -> i16 {
        match self {
            Self::V4 => 9,
            Self::V6 => 6,
        }
    }

    fn source(self) -> i16 {
        match self {
            Self::V4 => 12,
            Self::V6 => 8,
        }
    }

    fn destination(self) -> i16 {
        match self {
            Self::V4 => 16,
            Self::V6 => 24,
        }
    }

    /// 32-bit words of an address.
    fn words(self) -> i16 {
        match self {
            Self::V4 => 1,
            Self::V6 => 4,
        }
    }

    fn encap(self) -> i32 {
        match self {
            Self::V4 => ADJ_ROOM_ENCAP_L3_IPV4,
            Self::V6 => ADJ_ROOM_ENCAP_L3_IPV6,
        }
    }

    /// Offset of the transport header.
    fn l4(self) -> i16 {
        ETH + self.header()
    }
}

struct Gen<'a> {
    asm: Asm,
    maps: &'a Maps,
    next: Label,
    drop: Label,
    /// Counts the stat in `R9`, then drops.
    fail: Label,
    /// Copies the packet to userspace as an event of the kind in `R9`, then drops:
    /// whole for egress, its headers for ingress.
    punt: Label,
}

impl<'a> Gen<'a> {
    fn new(maps: &'a Maps) -> Self {
        let mut asm = Asm::default();
        let (next, drop, fail, punt) = (asm.label(), asm.label(), asm.label(), asm.label());
        Self {
            asm,
            maps,
            next,
            drop,
            fail,
            punt,
        }
    }

    /// Keeps the context in `R6`, and branches on the IP version.
    fn prologue(&mut self, v6: Label) {
        let a = &mut self.asm;
        a.mov(R6, R1);
        a.load(Size::U32, R1, R6, SKB_PROTOCOL);
        a.jump_if_imm(Cond::Eq, R1, Family::V6.ethertype(), v6);
        a.jump_if_imm(Cond::Ne, R1, Family::V4.ethertype(), self.next);
    }

    /// `R2` = the packet, `R3` its end, unless shorter than `len`.
    fn packet(&mut self, len: i16, short: Label) {
        let a = &mut self.asm;
        a.load(Size::U32, R2, R6, SKB_DATA);
        a.load(Size::U32, R3, R6, SKB_DATA_END);
        a.mov(R4, R2);
        a.add_imm(R4, len.into());
        a.jump_if(Cond::Gt, R4, R3, short);
    }

    /// Whether the IP header in the packet at `R2` is unfragmented `protocol`, without
    /// IPv4 options or IPv6 extension headers; if not, on to the next program.
    fn ip(&mut self, family: Family, protocol: i32) {
        let a = &mut self.asm;
        if family == Family::V4 {
            a.load(Size::U8, R4, R2, ETH);
            a.jump_if_imm(Cond::Ne, R4, 0x45, self.next);
            a.load(Size::U16, R4, R2, ETH + 6);
            a.and_imm(R4, wire16([0x3f, 0xff]));
            a.jump_if_imm(Cond::Ne, R4, 0, self.next);
        }
        a.load(Size::U8, R4, R2, ETH + family.protocol());
        a.jump_if_imm(Cond::Ne, R4, protocol, self.next);
    }

    /// `R0` = the ports array's value for `port`, in network order; clobbers `R1`-`R5`.
    fn port(&mut self, port: Reg) {
        let a = &mut self.asm;
        a.mov(R1, port);
        a.be(R1, 16);
        a.store(Size::U32, FP, IDX, R1);
        a.load_map(R1, self.maps.ports);
        a.mov(R2, FP);
        a.add_imm(R2, IDX.into());
        a.call(MAP_LOOKUP_ELEM);
        a.jump_if_imm(Cond::Eq, R0, 0, self.next);
        a.load(Size::U32, R0, R0, 0);
    }

    /// Completes the key, whose ports are in place, with the address at `addr` in the
    /// IP header of the packet at `R2`; clobbers `R1`.
    fn key_address(&mut self, family: Family, addr: i16) {
        let a = &mut self.asm;
        if family == Family::V4 {
            a.store_imm(Size::U32, FP, KEY + 4, 0);
            a.store_imm(Size::U32, FP, KEY + 8, 0);
            a.store_imm(Size::U32, FP, KEY + 12, wire32([0, 0, 0xff, 0xff]));
        }
        let first = KEY + 4 + 4 * (4 - family.words());
        for word in 0..family.words() {
            a.load(Size::U32, R1, R2, ETH + addr + 4 * word);
            a.store(Size::U32, FP, first + 4 * word, R1);
        }
    }

    /// `R0` = the lookup of the key in `map`; clobbers `R1`-`R5`.
    fn lookup(&mut self, map: i32) {
        let a = &mut self.asm;
        a.load_map(R1, map);
        a.mov(R2, FP);
        a.add_imm(R2, KEY.into());
        a.call(MAP_LOOKUP_ELEM);
    }

    /// `acc` += both addresses of the IP header at `R2`, as 32-bit words; clobbers `R1`.
    fn sum_addresses(&mut self, family: Family, acc: Reg) {
        let a = &mut self.asm;
        for word in 0..2 * family.words() {
            a.load(Size::U32, R1, R2, ETH + family.source() + 4 * word);
            a.add(acc, R1);
        }
    }

    /// `acc` += `words` 32-bit words of the packet at `R2`, from `off`; clobbers `R1`.
    fn sum_words(&mut self, acc: Reg, off: i16, words: i16) {
        let a = &mut self.asm;
        for word in 0..words {
            a.load(Size::U32, R1, R2, off + 4 * word);
            a.add(acc, R1);
        }
    }

    /// Folds the one's complement sum in `reg` to 16 bits; clobbers `tmp`.
    fn fold(&mut self, reg: Reg, tmp: Reg) {
        let a = &mut self.asm;
        for _ in 0..2 {
            a.mov(tmp, reg);
            a.rsh_imm(tmp, 32);
            a.lsh_imm(reg, 32);
            a.rsh_imm(reg, 32);
            a.add(reg, tmp);
        }
        for _ in 0..2 {
            a.mov(tmp, reg);
            a.rsh_imm(tmp, 16);
            a.and_imm(reg, 0xffff);
            a.add(reg, tmp);
        }
    }

    /// Writes the IPv4 header checksum of the packet at `R2`; clobbers `R1`, `R4`, `R5`.
    fn ipv4_checksum(&mut self) {
        self.asm.store_imm(Size::U16, R2, ETH + 10, 0);
        self.asm.mov_imm(R4, 0);
        let a = &mut self.asm;
        for word in 0..5 {
            a.load(Size::U32, R1, R2, ETH + 4 * word);
            a.add(R4, R1);
        }
        self.fold(R4, R5);
        self.asm.xor_imm(R4, 0xffff);
        self.asm.store(Size::U16, R2, ETH + 10, R4);
    }

    /// Adds one to the stat whose index is in `reg`; clobbers `R0`-`R5`.
    fn count(&mut self, reg: Reg) {
        let a = &mut self.asm;
        let done = a.label();
        a.store(Size::U32, FP, IDX, reg);
        a.load_map(R1, self.maps.stats);
        a.mov(R2, FP);
        a.add_imm(R2, IDX.into());
        a.call(MAP_LOOKUP_ELEM);
        a.jump_if_imm(Cond::Eq, R0, 0, done);
        a.load(Size::U64, R1, R0, 0);
        a.add_imm(R1, 1);
        a.store(Size::U64, R0, 0, R1);
        a.bind(done);
    }

    fn fail_with(&mut self, stat: Stat) {
        self.asm.mov_imm(R9, stat as i32);
        self.asm.jump(self.fail);
    }

    /// The exits, and what they share, punting `whole` packets or their headers.
    fn epilogue(&mut self, whole: bool) {
        let (next, drop, fail, punt) = (self.next, self.drop, self.fail, self.punt);
        self.asm.bind(fail);
        self.count(R9);
        self.asm.jump(drop);

        self.asm.bind(punt);
        let a = &mut self.asm;
        let (bounded, lost) = (a.label(), a.label());
        let max = if whole { DATAGRAM } else { EVENT_DATA } as i32;
        a.load(Size::U32, R8, R6, SKB_LEN);
        a.sub_imm(R8, ETH.into());
        a.jump_if_imm(Cond::Le, R8, max, bounded);
        a.mov_imm(R8, max);
        a.bind(bounded);
        a.jump_if_imm(Cond::Eq, R8, 0, drop);
        if whole {
            // Too large for the stack: written in place in the ring buffer.
            a.load_map(R1, self.maps.events);
            a.mov_imm(R2, 8 + max);
            a.mov_imm(R3, 0);
            a.call(RINGBUF_RESERVE);
            a.jump_if_imm(Cond::Eq, R0, 0, lost);
            a.mov(R7, R0);
            a.store(Size::U32, R7, 0, R9);
            a.store(Size::U32, R7, 4, R8);
            a.mov(R1, R6);
            a.mov_imm(R2, ETH.into());
            a.mov(R3, R7);
            a.add_imm(R3, 8);
            a.mov(R4, R8);
            a.call(SKB_LOAD_BYTES);
            a.mov(R1, R7);
            a.mov_imm(R2, 0);
            a.call(RINGBUF_SUBMIT);
        } else {
            for slot in 0..size_of::<Event>() as i16 / 8 {
                a.store_imm(Size::U64, FP, EVENT + 8 * slot, 0);
            }
            a.store(Size::U32, FP, EVENT, R9);
            a.store(Size::U32, FP, EVENT + 4, R8);
            a.mov(R1, R6);
            a.mov_imm(R2, ETH.into());
            a.mov(R3, FP);
            a.add_imm(R3, (EVENT + 8).into());
            a.mov(R4, R8);
            a.call(SKB_LOAD_BYTES);
            a.load_map(R1, self.maps.events);
            a.mov(R2, FP);
            a.add_imm(R2, EVENT.into());
            a.mov_imm(R3, size_of::<Event>() as i32);
            a.mov_imm(R4, 0);
            a.call(RINGBUF_OUTPUT);
            a.jump_if_imm(Cond::Ne, R0, 0, lost);
        }
        self.asm.jump(drop);
        self.asm.bind(lost);
        self.fail_with(Stat::EventsLost);

        let a = &mut self.asm;
        a.bind(next);
        a.mov_imm(R0, NEXT);
        a.exit();
        a.bind(drop);
        a.mov_imm(R0, DROP);
        a.exit();
    }
}

fn wire32(bytes: [u8; 4]) -> i32 {
    i32::from_ne_bytes(bytes)
}

/// The UDP datagrams of established connections leave as TCP segments, unless larger
/// than `mtu` then; those to a remote from a port without a connection go to
/// userspace, which opens one, and so do the first of a connection opening, which it
/// sends once open.
pub fn egress(maps: &Maps, mtu: u32) -> Vec<Insn> {
    let mut g = Gen::new(maps);
    let v6 = g.asm.label();
    let mtu = i32::try_from(mtu).unwrap_or(i32::MAX - 2);
    g.prologue(v6);
    egress_family(&mut g, Family::V4, mtu);
    g.asm.bind(v6);
    egress_family(&mut g, Family::V6, mtu);
    g.epilogue(true);
    g.asm.finish()
}

#[allow(clippy::too_many_lines)]
fn egress_family(g: &mut Gen, family: Family, mtu: i32) {
    let l4 = family.l4();
    let (keyed, no_conn) = (g.asm.label(), g.asm.label());
    g.packet(l4 + 8, g.next);
    g.ip(family, 17);
    g.asm.load(Size::U16, R8, R2, l4);
    g.asm.load(Size::U16, R9, R2, l4 + 2);
    g.port(R8);
    g.asm.and_imm(R0, SERVER as i32);
    g.asm.jump_if_imm(Cond::Ne, R0, 0, keyed);
    g.port(R9);
    g.asm.and_imm(R0, REMOTE as i32);
    g.asm.jump_if_imm(Cond::Eq, R0, 0, g.next);

    g.asm.bind(keyed);
    g.packet(l4 + 8, g.next);
    g.asm.store(Size::U16, FP, KEY, R8);
    g.asm.store(Size::U16, FP, KEY + 2, R9);
    g.key_address(family, family.destination());
    g.lookup(g.maps.conns);
    g.asm.mov(R7, R0);
    g.asm.jump_if_imm(Cond::Eq, R7, 0, no_conn);

    let a = &mut g.asm;
    let (not_established, segmented, unsupported, too_big, failed) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.load(Size::U32, R1, R7, STATE);
    a.jump_if_imm(Cond::Ne, R1, ESTABLISHED as i32, not_established);
    a.load(Size::U32, R1, R6, SKB_GSO_SEGS);
    a.jump_if_imm(Cond::Gt, R1, 1, segmented);
    g.packet(l4 + 8, g.next);
    let a = &mut g.asm;
    a.load(Size::U16, R1, R2, l4 + 4);
    a.be(R1, 16);
    a.sub_imm(R1, 8);
    a.jump_if_imm(Cond::Sle, R1, 0, unsupported);
    a.store(Size::U32, FP, PLEN, R1);
    if family == Family::V4 {
        a.load(Size::U16, R1, R2, l4 + 6);
        a.jump_if_imm(Cond::Eq, R1, 0, unsupported);
    }
    // The interface would not send it.
    a.load(Size::U32, R1, R6, SKB_LEN);
    a.jump_if_imm(Cond::Gt, R1, mtu + i32::from(ETH) - GROWTH, too_big);

    // The payload's sum, from the UDP checksum: ~C - pseudo-header - UDP header. Words
    // subtracted are added complemented.
    a.load(Size::U16, R8, R2, l4 + 6);
    a.xor32_imm(R8, 0xffff);
    for word in 0..2 * family.words() {
        a.load(Size::U32, R1, R2, ETH + family.source() + 4 * word);
        a.xor32_imm(R1, u32::MAX);
        a.add(R8, R1);
    }
    a.load(Size::U32, R1, R2, l4);
    a.xor32_imm(R1, u32::MAX);
    a.add(R8, R1);
    a.load(Size::U16, R1, R2, l4 + 4);
    a.xor32_imm(R1, 0xffff);
    a.add(R8, R1);
    a.add(R8, R1);
    a.add_imm(R8, 0xffff ^ wire16([0, 17]));
    a.store(Size::U64, FP, SUM, R8);

    // The connection's numbers, and the ports of the segment.
    a.load(Size::U32, R1, FP, PLEN);
    a.fetch_add32(R7, SND_NXT, R1);
    a.store(Size::U32, FP, SEQ, R1);
    a.load(Size::U32, R1, R7, RCV_NXT);
    a.store(Size::U32, FP, ACK, R1);
    a.load(Size::U16, R1, R7, TCP_PORT);
    a.store(Size::U16, FP, PORTS, R1);
    a.load(Size::U16, R1, R2, l4 + 2);
    a.store(Size::U16, FP, PORTS + 2, R1);

    // Room for the TCP header. As for a tunnel's outer header, it marks the packet
    // encapsulated with its transport header past the room, which makes drivers
    // checksum it the generic way, or in software: see `tcp_header`.
    a.mov(R1, R6);
    a.mov_imm(R2, GROWTH);
    a.mov_imm(R3, ADJ_ROOM_NET);
    a.mov_imm(R4, family.encap() | ADJ_ROOM_ENCAP_L4_UDP);
    a.call(SKB_ADJUST_ROOM);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    g.packet(l4 + 20, g.drop);
    let a = &mut g.asm;
    a.store_imm(Size::U8, R2, ETH + family.protocol(), 6);
    a.load(Size::U32, R1, FP, PLEN);
    if family == Family::V4 {
        a.add_imm(R1, 40);
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 2, R1);
        g.ipv4_checksum();
    } else {
        a.add_imm(R1, 20);
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 4, R1);
    }
    tcp_header(g, family);
    g.asm.jump(g.next);

    let a = &mut g.asm;
    a.bind(no_conn);
    a.store_imm(Size::U16, FP, KEY, 0);
    g.lookup(g.maps.remotes);
    let a = &mut g.asm;
    a.jump_if_imm(Cond::Eq, R0, 0, g.next);
    a.mov_imm(R9, EVENT_FLOW as i32);
    a.jump(g.punt);

    a.bind(not_established);
    a.mov_imm(R1, 1);
    a.fetch_add32(R7, PUNTS, R1);
    a.mov_imm(R9, EVENT_FLOW as i32);
    a.jump_if_imm(Cond::Le, R1, MAX_PUNTS as i32 - 1, g.punt);
    a.jump(g.drop);

    for (label, stat) in [
        (segmented, Stat::Segmented),
        (unsupported, Stat::Unsupported),
        (too_big, Stat::TooBig),
        (failed, Stat::Failed),
    ] {
        g.asm.bind(label);
        g.fail_with(stat);
    }
}

/// Writes the TCP header in the room made for it, in the packet at `R2`.
///
/// The packet keeps the checksum state of the datagram. When its checksum was
/// left to the network card (`CHECKSUM_PARTIAL`), as WireGuard's always are, the
/// card or the kernel will sum from where the UDP header was, 12 bytes into the TCP
/// header, to the end, and store the result 6 bytes further: in the urgent pointer,
/// unused without the URG flag. Seeding that field with the sum of the pseudo-header
/// and of the 12 bytes before makes the segment's checksum come out right, whatever
/// the checksum field holds. When the datagram's checksum was computed in full, the
/// card touches nothing, and `bpf_l4_csum_replace` sets the checksum field from the
/// payload's sum, known from the UDP checksum. For packets in the first state, that
/// helper does nothing: one call covers both without telling them apart.
///
/// For cards that compute TCP checksums by themselves, the checksum field starts as
/// the pseudo-header's sum, which they expect, and they find the transport header at
/// its place; most drivers send encapsulated packets of unknown tunnels through the
/// generic path or the kernel's software checksum anyway.
fn tcp_header(g: &mut Gen, family: Family) {
    let l4 = family.l4();
    let a = &mut g.asm;
    a.load(Size::U16, R1, FP, PORTS);
    a.store(Size::U16, R2, l4, R1);
    a.load(Size::U16, R1, FP, PORTS + 2);
    a.store(Size::U16, R2, l4 + 2, R1);
    a.load(Size::U32, R1, FP, SEQ);
    a.be(R1, 32);
    a.store(Size::U32, R2, l4 + 4, R1);
    a.load(Size::U32, R1, FP, ACK);
    a.be(R1, 32);
    a.store(Size::U32, R2, l4 + 8, R1);
    // Data offset 5, ACK and PSH: PSH keeps receive offloads from merging segments.
    a.store_imm(Size::U16, R2, l4 + 12, wire16([0x50, 0x18]));
    a.store_imm(Size::U16, R2, l4 + 14, 0xffff);

    // R8 = pseudo-header, R9 = ports, sequence and acknowledgment numbers.
    a.mov_imm(R8, wire16([0, 6]));
    a.load(Size::U32, R1, FP, PLEN);
    a.add_imm(R1, 20);
    a.be(R1, 16);
    a.add(R8, R1);
    g.sum_addresses(family, R8);
    g.asm.mov_imm(R9, 0);
    g.sum_words(R9, l4, 3);
    // R3 = checksum field, R4 = urgent pointer.
    let a = &mut g.asm;
    a.mov(R3, R8);
    g.fold(R3, R5);
    let a = &mut g.asm;
    a.store(Size::U16, R2, l4 + 16, R3);
    a.mov(R4, R8);
    a.add(R4, R9);
    g.fold(R4, R5);
    let a = &mut g.asm;
    a.store(Size::U16, R2, l4 + 18, R4);
    // Without offload, the checksum field must become ~(pseudo-header + header +
    // payload); bpf_l4_csum_replace sets it to ~(diff - field).
    a.add(R3, R8);
    a.add(R3, R9);
    a.add(R3, R4);
    a.load(Size::U32, R1, R2, l4 + 12);
    a.add(R3, R1);
    a.load(Size::U64, R1, FP, SUM);
    a.add(R3, R1);
    g.fold(R3, R5);
    let a = &mut g.asm;
    a.mov(R4, R3);
    a.mov(R1, R6);
    a.mov_imm(R2, (l4 + 16).into());
    a.mov_imm(R3, 0);
    a.mov_imm(R5, 0);
    a.call(L4_CSUM_REPLACE);
}

/// Established connections' data segments become their UDP datagrams again; every
/// other segment to their ports goes to userspace.
pub fn ingress(maps: &Maps) -> Vec<Insn> {
    let mut g = Gen::new(maps);
    let v6 = g.asm.label();
    g.prologue(v6);
    ingress_family(&mut g, Family::V4);
    g.asm.bind(v6);
    ingress_family(&mut g, Family::V6);
    g.epilogue(false);
    g.asm.finish()
}

#[allow(clippy::too_many_lines)]
fn ingress_family(g: &mut Gen, family: Family) {
    let l4 = family.l4();
    let a = &mut g.asm;
    let (punt, merged, failed, acked) = (a.label(), a.label(), a.label(), a.label());
    g.packet(l4 + 20, g.next);
    g.ip(family, 6);
    g.asm.load(Size::U16, R1, R2, l4 + 2);
    g.port(R1);
    let a = &mut g.asm;
    a.mov(R8, R0);
    a.rsh_imm(R8, 16);
    a.jump_if_imm(Cond::Eq, R8, 0, g.next);
    g.packet(l4 + 20, g.next);
    let a = &mut g.asm;
    a.store(Size::U16, FP, KEY, R8);
    a.load(Size::U16, R1, R2, l4);
    a.store(Size::U16, FP, KEY + 2, R1);
    g.key_address(family, family.source());
    g.lookup(g.maps.conns);
    let a = &mut g.asm;
    a.mov(R7, R0);
    a.jump_if_imm(Cond::Eq, R7, 0, punt);
    a.load(Size::U32, R1, R7, STATE);
    a.jump_if_imm(Cond::Ne, R1, ESTABLISHED as i32, punt);
    g.packet(l4 + 20, g.next);
    // Data offset 5, ACK, neither SYN, FIN nor RST.
    let a = &mut g.asm;
    a.load(Size::U16, R1, R2, l4 + 12);
    a.and_imm(R1, wire16([0xf0, 0x17]));
    a.jump_if_imm(Cond::Ne, R1, wire16([0x50, 0x10]), punt);
    if family == Family::V4 {
        a.load(Size::U16, R9, R2, ETH + 2);
        a.be(R9, 16);
        a.sub_imm(R9, 40);
    } else {
        a.load(Size::U16, R9, R2, ETH + 4);
        a.be(R9, 16);
        a.sub_imm(R9, 20);
    }
    a.jump_if_imm(Cond::Sle, R9, 0, punt);
    a.store(Size::U32, FP, PLEN, R9);
    a.load(Size::U32, R1, R6, SKB_GSO_SEGS);
    a.jump_if_imm(Cond::Gt, R1, 1, merged);

    // Acknowledges up to the end of the segment, unless already further, or unless
    // it does not acknowledge what was sent.
    a.load(Size::U32, R1, R2, l4 + 8);
    a.be(R1, 32);
    a.load(Size::U32, R4, R7, SND_NXT);
    a.sub(R4, R1);
    a.jump32_if_imm(Cond::Gt, R4, WINDOW as i32, acked);
    a.load(Size::U32, R1, R2, l4 + 4);
    a.be(R1, 32);
    a.add(R1, R9);
    a.load(Size::U32, R4, R7, RCV_NXT);
    a.mov(R5, R1);
    a.sub(R5, R4);
    a.jump32_if_imm(Cond::Sle, R5, 0, acked);
    a.store(Size::U32, R7, RCV_NXT, R1);
    a.bind(acked);

    // The payload's sum: -(pseudo-header + TCP header), then the UDP checksum.
    a.mov_imm(R8, 0);
    g.sum_addresses(family, R8);
    let a = &mut g.asm;
    a.mov(R4, R8);
    a.add_imm(R4, wire16([0, 6]));
    a.mov(R1, R9);
    a.add_imm(R1, 20);
    a.be(R1, 16);
    a.add(R4, R1);
    g.sum_words(R4, l4, 5);
    g.fold(R4, R5);
    let a = &mut g.asm;
    a.xor_imm(R4, 0xffff);
    a.add(R8, R4);
    a.add_imm(R8, wire16([0, 17]));
    a.mov(R1, R9);
    a.add_imm(R1, 8);
    a.be(R1, 16);
    a.store(Size::U16, FP, HDR + 4, R1);
    a.add(R8, R1);
    a.add(R8, R1);
    a.load(Size::U16, R1, R2, l4);
    a.store(Size::U16, FP, HDR, R1);
    a.add(R8, R1);
    a.load(Size::U16, R1, FP, KEY);
    a.store(Size::U16, FP, HDR + 2, R1);
    a.add(R8, R1);
    g.fold(R8, R5);
    let a = &mut g.asm;
    let nonzero = a.label();
    a.xor_imm(R8, 0xffff);
    a.jump_if_imm(Cond::Ne, R8, 0, nonzero);
    a.mov_imm(R8, 0xffff);
    a.bind(nonzero);
    a.store(Size::U16, FP, HDR + 6, R8);

    // Without the first 12 bytes of the TCP header, its last 8 are where the UDP
    // header goes. Kept as verified, the checksum state now stands for the datagram,
    // whose checksum follows from the segment's.
    a.mov(R1, R6);
    a.mov_imm(R2, -GROWTH);
    a.mov_imm(R3, ADJ_ROOM_NET);
    a.mov_imm(R4, ADJ_ROOM_NO_CSUM_RESET);
    a.call(SKB_ADJUST_ROOM);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    // Written through the helper, which keeps a CHECKSUM_COMPLETE sum right.
    a.mov(R1, R6);
    a.mov_imm(R2, l4.into());
    a.mov(R3, FP);
    a.add_imm(R3, HDR.into());
    a.mov_imm(R4, 8);
    a.mov_imm(R5, RECOMPUTE_CSUM);
    a.call(SKB_STORE_BYTES);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    g.packet(l4 + 8, g.drop);
    let a = &mut g.asm;
    a.load(Size::U32, R9, FP, PLEN);
    if family == Family::V4 {
        // An IPv4 header sums to zero before and after: no sum to keep right.
        a.store_imm(Size::U8, R2, ETH + 9, 17);
        a.add_imm(R9, 28);
        a.be(R9, 16);
        a.store(Size::U16, R2, ETH + 2, R9);
        g.ipv4_checksum();
    } else {
        a.add_imm(R9, 8);
        a.be(R9, 16);
        a.store(Size::U16, FP, HDR, R9);
        a.store_imm(Size::U8, FP, HDR + 2, 17);
        a.load(Size::U8, R1, R2, ETH + 7);
        a.store(Size::U8, FP, HDR + 3, R1);
        a.mov(R1, R6);
        a.mov_imm(R2, (ETH + 4).into());
        a.mov(R3, FP);
        a.add_imm(R3, HDR.into());
        a.mov_imm(R4, 4);
        a.mov_imm(R5, RECOMPUTE_CSUM);
        a.call(SKB_STORE_BYTES);
    }
    g.asm.jump(g.next);

    let a = &mut g.asm;
    a.bind(punt);
    a.mov_imm(R9, EVENT_SEGMENT as i32);
    a.jump(g.punt);
    a.bind(merged);
    g.fail_with(Stat::Merged);
    g.asm.bind(failed);
    g.fail_with(Stat::Failed);
}
