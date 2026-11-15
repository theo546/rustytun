//! The two programs, on each interface: egress turns the tunnels' UDP datagrams into
//! TCP segments as they leave, ingress turns the segments back into datagrams before
//! the kernel's network stack sees them, and answers those to a listening port of no
//! connection, as a TCP listening with SYN cookies would. The connections' state lives
//! in maps that userspace fills; whatever else these programs do not handle is copied
//! to userspace and dropped, so that the kernel's TCP never answers for a connection
//! it knows nothing about.
//!
//! The segments carry 14 bytes more than the datagrams: the TCP header is 20 bytes,
//! UDP's 8, and the datagram comes 2 bytes into the segment's data, see `tcp_header`.
//! Both directions insert or remove them right after the IP header, which moves
//! headers only, never the payload.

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
    /// Segments copied to userspace in the second `second`, see `SECOND_SHIFT`, which
    /// ingress counts: past `MAX_SEGMENTS`, it drops them instead.
    pub second: u32,
    pub segments: u32,
}

const STATE: i16 = 0;
const TCP_PORT: i16 = 4;
const SND_NXT: i16 = 8;
const RCV_NXT: i16 = 12;
const PUNTS: i16 = 16;
const SECOND: i16 = 20;
const SEGMENTS: i16 = 24;
pub const MAX_PUNTS: u32 = 8;
/// Segments a connection hands userspace a second: it needs few, its probes, their
/// answers, its end.
pub const MAX_SEGMENTS: u32 = 8;
/// Handshakes completed a second by one source, an IPv4 address or an IPv6 /64: a
/// host needs one per attempt, a second apart. Their buffer stays for the others.
pub const MAX_HANDSHAKES: u32 = 10;
/// A second, near enough: 2^30 ns.
pub const SECOND_SHIFT: i32 = 30;
/// Cookies hold for the period of 2^36 ns, about 69 s, they were made in, and the
/// next one.
pub const COOKIE_SHIFT: i32 = 36;
/// How far behind the next sequence number to send a segment's acknowledgment may be
/// for its data to move the next one expected: 64 MiB, half a second at 1 Gbit/s.
/// Only the peer knows what it got: anyone else, guessing, would set the number
/// resets must have to end the connection. Further behind, data still arrives.
pub const WINDOW: u32 = 1 << 26;

/// Datagrams are dropped until then: the handshake is userspace's.
pub const SYN_SENT: u32 = 1;
pub const ESTABLISHED: u32 = 2;

/// Values of the ports array, by port number. Its UDP datagrams leaving from a port
/// with `SERVER`, or to one with `REMOTE`, may be a connection's. Segments to a port
/// with `LISTEN` that are no connection's get their answer from ingress. Datagrams
/// leaving from a port with `SLOT`, and segments to one with `SLOT_TCP`, may be those
/// of the connection in the slot of their UDP port, see [`slot`].
pub const SERVER: u32 = 1;
pub const REMOTE: u32 = 2;
pub const LISTEN: u32 = 4;
pub const SLOT: u32 = 8;
pub const SLOT_TCP: u32 = 16;

/// For the ports array: segments arriving to TCP port `tcp` are datagrams for local
/// UDP port `udp`.
pub fn delivers_to(udp: u16) -> u32 {
    u32::from(u16::from_ne_bytes(udp.to_be_bytes())) << 16
}

/// A client's established connection, and its key, in the clients array: the programs
/// find it there without hashing the key, which they check.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Client {
    pub conn: Conn,
    pub key: Key,
}

const CLIENT_KEY: i16 = size_of::<Conn>() as i16;
/// Slots of the clients array, a power of two: a client has few UDP ports, those of
/// its WireGuard interfaces.
pub const CLIENTS: u32 = 256;

/// The slot in the clients array of a connection from UDP port `port`. Its other
/// connections, and those of the other ports of the slot, stay in the table.
pub fn slot(port: u16) -> u32 {
    u32::from(port) % CLIENTS
}

/// What is copied to userspace: its kind, the length copied, then the packet from its
/// IP header. `EVENT_FLOW`: a datagram of a connection not established, or to a
/// remote from a port without one, up to `DATAGRAM` bytes. `EVENT_SEGMENT`: the
/// headers of a segment of a connection that is not its data, up to `EVENT_DATA`
/// bytes. `EVENT_HANDSHAKE`: the headers of a segment acknowledging a cookie, in a
/// buffer of their own.
#[repr(C)]
pub struct Event {
    pub kind: u32,
    pub len: u32,
    pub data: [u8; EVENT_DATA],
}

pub const EVENT_FLOW: u32 = 1;
pub const EVENT_SEGMENT: u32 = 2;
pub const EVENT_HANDSHAKE: u32 = 3;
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
    /// Segments of a connection past `MAX_SEGMENTS` a second.
    TooManySegments,
    /// Handshakes of a source past `MAX_HANDSHAKES` a second.
    TooManyHandshakes,
}

pub const STATS: u32 = Stat::TooManyHandshakes as u32 + 1;

/// Descriptors of the maps, for the programs to load. `secret` holds the cookies' key,
/// two 64-bit words; `sources`, by source, the second and the handshakes counted in it.
pub struct Maps {
    pub ports: i32,
    pub conns: i32,
    pub clients: i32,
    pub remotes: i32,
    pub events: i32,
    pub handshakes: i32,
    pub secret: i32,
    pub sources: i32,
    pub stats: i32,
}

// Offsets in `struct __sk_buff`.
const SKB_LEN: i16 = 0;
const SKB_PKT_TYPE: i16 = 4;
const SKB_PROTOCOL: i16 = 16;
const SKB_IFINDEX: i16 = 40;
const SKB_DATA: i16 = 76;
const SKB_DATA_END: i16 = 80;
const SKB_GSO_SEGS: i16 = 164;
/// `skb->pkt_type` of a packet to this host's address on the link.
const PACKET_HOST: i32 = 0;

// Helpers.
const MAP_LOOKUP_ELEM: i32 = 1;
const MAP_UPDATE_ELEM: i32 = 2;
const KTIME_GET_NS: i32 = 5;
const SKB_STORE_BYTES: i32 = 9;
const L4_CSUM_REPLACE: i32 = 11;
const REDIRECT: i32 = 23;
const SKB_LOAD_BYTES: i32 = 26;
const SKB_CHANGE_TAIL: i32 = 38;
const SKB_ADJUST_ROOM: i32 = 50;
const RINGBUF_OUTPUT: i32 = 130;
const RINGBUF_RESERVE: i32 = 131;
const RINGBUF_SUBMIT: i32 = 132;
const CSUM_LEVEL: i32 = 135;

const ADJ_ROOM_NET: i32 = 0;
const ADJ_ROOM_ENCAP_L3_IPV4: i32 = 1 << 1;
const ADJ_ROOM_ENCAP_L3_IPV6: i32 = 1 << 2;
const ADJ_ROOM_ENCAP_L4_UDP: i32 = 1 << 4;
const ADJ_ROOM_NO_CSUM_RESET: i32 = 1 << 5;
const RECOMPUTE_CSUM: i32 = 1;
/// Has `bpf_csum_level` return how many checksums past the first the card or GRO
/// verified, or an error if none.
const CSUM_LEVEL_QUERY: i32 = 0;

/// tcx verdicts: on to the next program, if any, then the kernel; or dropped.
const NEXT: i32 = -1;
const DROP: i32 = 2;

/// Ethernet, without VLAN tags: what the programs see on the interfaces they accept.
const ETH: i16 = 14;
/// Bytes of a segment's data ahead of its datagram, where the card stores the checksum
/// of the segments it sums: see `tcp_header`.
pub const PREFIX: usize = 2;
/// TCP header minus UDP header, and `PREFIX`.
const GROWTH: i32 = 12 + PREFIX as i32;

// TCP flags.
const TCP_FIN: i32 = 0x01;
const TCP_SYN: i32 = 0x02;
const TCP_RST: i32 = 0x04;
const TCP_ACK: i32 = 0x10;
/// The window scale of SYN-ACKs, as of userspace's SYNs: see `packet::build`.
const WINDOW_SCALE: u8 = 14;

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
/// What a cookie is the hash of: the remote then the local address, mapped to IPv6,
/// the remote then the local port, in network order, then the period, 32 bits.
const MSG: i16 = -240;
const MSG_WORDS: i16 = 5;
const PERIOD: i16 = MSG + 8 * MSG_WORDS - 4;
/// What `sources` has for a source.
const BUDGET: i16 = -248;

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

    /// The largest segment SYN-ACKs say an interface of `mtu` takes, as userspace's SYNs
    /// do.
    fn mss(self, mtu: u32) -> u16 {
        u16::try_from(mtu.saturating_sub((self.header() + 20) as u32)).unwrap_or(u16::MAX)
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

    /// Whether the packet is of the connection in the slot of UDP port `udp`, in network
    /// order: whether the slot's key is `udp`, the port at `port` in the packet and the
    /// address at `addr` in its IP header. If so, `R7` = the slot, if not, on to
    /// `other`; clobbers `R0`-`R5`.
    fn client(&mut self, family: Family, udp: Reg, port: i16, addr: i16, other: Label) {
        let a = &mut self.asm;
        a.mov(R1, udp);
        a.be(R1, 16);
        a.and_imm(R1, CLIENTS as i32 - 1);
        a.store(Size::U32, FP, IDX, R1);
        self.lookup(self.maps.clients, IDX);
        self.asm.jump_if_imm(Cond::Eq, R0, 0, other);
        self.packet(family.l4() + 4, self.next);
        let a = &mut self.asm;
        a.load(Size::U16, R1, R0, CLIENT_KEY);
        a.jump_if(Cond::Ne, R1, udp, other);
        a.load(Size::U16, R1, R0, CLIENT_KEY + 2);
        a.load(Size::U16, R3, R2, port);
        a.jump_if(Cond::Ne, R1, R3, other);
        if family == Family::V4 {
            a.load(Size::U64, R1, R0, CLIENT_KEY + 4);
            a.jump_if_imm(Cond::Ne, R1, 0, other);
            a.load(Size::U32, R1, R0, CLIENT_KEY + 12);
            a.jump32_if_imm(Cond::Ne, R1, wire32([0, 0, 0xff, 0xff]), other);
            a.load(Size::U32, R1, R0, CLIENT_KEY + 16);
            a.load(Size::U32, R3, R2, ETH + addr);
            a.jump_if(Cond::Ne, R1, R3, other);
        } else {
            for half in 0..2 {
                a.load(Size::U64, R1, R0, CLIENT_KEY + 4 + 8 * half);
                a.load(Size::U64, R3, R2, ETH + addr + 8 * half);
                a.jump_if(Cond::Ne, R1, R3, other);
            }
        }
        a.mov(R7, R0);
    }

    /// Writes the address at `addr` in the IP header of the packet at `R2` to the 16
    /// bytes at `slot`, IPv4 mapped to IPv6; clobbers `R1`.
    fn mapped(&mut self, family: Family, addr: i16, slot: i16) {
        let a = &mut self.asm;
        if family == Family::V4 {
            a.store_imm(Size::U32, FP, slot, 0);
            a.store_imm(Size::U32, FP, slot + 4, 0);
            a.store_imm(Size::U32, FP, slot + 8, wire32([0, 0, 0xff, 0xff]));
        }
        let first = slot + 4 * (4 - family.words());
        for word in 0..family.words() {
            a.load(Size::U32, R1, R2, ETH + addr + 4 * word);
            a.store(Size::U32, FP, first + 4 * word, R1);
        }
    }

    /// `R0` = SipHash-2-4 of the `MSG_WORDS` words at `MSG`, keyed by the two at
    /// `key`; clobbers `R1`, `R3`-`R5` and `R7`.
    fn siphash(&mut self, key: Reg) {
        let (v0, v1, v2, v3, m) = (R0, R1, R3, R4, R7);
        let a = &mut self.asm;
        a.load(Size::U64, v0, key, 0);
        a.load(Size::U64, v1, key, 8);
        a.mov(v2, v0);
        a.mov(v3, v1);
        for (v, constant) in [
            (v0, 0x736f_6d65_7073_6575),
            (v1, 0x646f_7261_6e64_6f6d),
            (v2, 0x6c79_6765_6e65_7261),
            (v3, 0x7465_6462_7974_6573),
        ] {
            a.mov64_imm(R5, constant);
            a.xor(v, R5);
        }
        // The words, then the length in the last byte of a word of its own.
        for word in 0..=MSG_WORDS {
            let a = &mut self.asm;
            if word < MSG_WORDS {
                a.load(Size::U64, m, FP, MSG + 8 * word);
            } else {
                a.mov64_imm(m, (8 * MSG_WORDS as u64) << 56);
            }
            a.xor(v3, m);
            self.sip_rounds(2);
            self.asm.xor(v0, m);
        }
        self.asm.xor_imm(v2, 0xff);
        self.sip_rounds(4);
        let a = &mut self.asm;
        a.xor(v0, v1);
        a.xor(v0, v2);
        a.xor(v0, v3);
    }

    /// `rounds` SipRounds of the state in `R0`, `R1`, `R3` and `R4`; clobbers `R5`.
    fn sip_rounds(&mut self, rounds: usize) {
        fn rotate(a: &mut Asm, v: Reg, bits: i32) {
            a.mov(R5, v);
            a.rsh_imm(R5, 64 - bits);
            a.lsh_imm(v, bits);
            a.or(v, R5);
        }
        let (v0, v1, v2, v3) = (R0, R1, R3, R4);
        let a = &mut self.asm;
        for _ in 0..rounds {
            a.add(v0, v1);
            rotate(a, v1, 13);
            a.xor(v1, v0);
            rotate(a, v0, 32);
            a.add(v2, v3);
            rotate(a, v3, 16);
            a.xor(v3, v2);
            a.add(v0, v3);
            rotate(a, v3, 21);
            a.xor(v3, v0);
            a.add(v2, v1);
            rotate(a, v1, 17);
            a.xor(v1, v2);
            rotate(a, v2, 32);
        }
    }

    /// `R0` = the lookup in `map` of the key at `key`; clobbers `R1`-`R5`.
    fn lookup(&mut self, map: i32, key: i16) {
        let a = &mut self.asm;
        a.load_map(R1, map);
        a.mov(R2, FP);
        a.add_imm(R2, key.into());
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
        // At most zero rather than zero: from the latter, Linux 6.6's verifier would
        // not learn that the helper below gets one byte at least.
        a.jump_if_imm(Cond::Sle, R8, 0, drop);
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
            // Handshakes in a buffer of their own, which no flood of the others fills.
            let output = |a: &mut Asm, map| {
                a.load_map(R1, map);
                a.mov(R2, FP);
                a.add_imm(R2, EVENT.into());
                a.mov_imm(R3, size_of::<Event>() as i32);
                a.mov_imm(R4, 0);
                a.call(RINGBUF_OUTPUT);
            };
            let (others, written) = (a.label(), a.label());
            a.jump_if_imm(Cond::Ne, R9, EVENT_HANDSHAKE as i32, others);
            output(a, self.maps.handshakes);
            a.jump(written);
            a.bind(others);
            output(a, self.maps.events);
            a.bind(written);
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
/// sends once open. `offload` leaves their checksum to the card: see where room is made
/// for the TCP header.
pub fn egress(maps: &Maps, mtu: u32, offload: bool) -> Vec<Insn> {
    let mut g = Gen::new(maps);
    let v6 = g.asm.label();
    let mtu = i32::try_from(mtu).unwrap_or(i32::MAX - 2);
    g.prologue(v6);
    egress_family(&mut g, Family::V4, mtu, offload);
    g.asm.bind(v6);
    egress_family(&mut g, Family::V6, mtu, offload);
    g.epilogue(true);
    g.asm.finish()
}

#[allow(clippy::too_many_lines)]
fn egress_family(g: &mut Gen, family: Family, mtu: i32, offload: bool) {
    let l4 = family.l4();
    let a = &mut g.asm;
    let (slotted, remote, keyed, found, no_conn) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    g.packet(l4 + 8, g.next);
    g.ip(family, 17);
    g.asm.load(Size::U16, R8, R2, l4);
    g.asm.load(Size::U16, R9, R2, l4 + 2);
    g.port(R8);
    g.asm.jump_if_imm(Cond::Set, R0, SERVER as i32, keyed);
    g.asm.jump_if_imm(Cond::Set, R0, SLOT as i32, slotted);
    g.asm.bind(remote);
    g.port(R9);
    g.asm.and_imm(R0, REMOTE as i32);
    g.asm.jump_if_imm(Cond::Eq, R0, 0, g.next);

    g.asm.bind(keyed);
    g.packet(l4 + 8, g.next);
    g.asm.store(Size::U16, FP, KEY, R8);
    g.asm.store(Size::U16, FP, KEY + 2, R9);
    g.mapped(family, family.destination(), KEY + 4);
    g.lookup(g.maps.conns, KEY);
    g.asm.mov(R7, R0);
    g.asm.jump_if_imm(Cond::Eq, R7, 0, no_conn);

    let a = &mut g.asm;
    let (not_established, segmented, unsupported, too_big, failed) =
        (a.label(), a.label(), a.label(), a.label(), a.label());
    a.bind(found);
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
    a.add_imm(R1, PREFIX as i32);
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
    // checksum it the generic way, or in software: see `tcp_header`. With `offload`,
    // the packet stays unmarked, its checksum left to cards that sum from where told,
    // as virtio's, which hand it to the hypervisor.
    let marked = family.encap() | ADJ_ROOM_ENCAP_L4_UDP;
    a.mov(R1, R6);
    a.mov_imm(R2, GROWTH);
    a.mov_imm(R3, ADJ_ROOM_NET);
    a.mov_imm(R4, if offload { 0 } else { marked });
    a.call(SKB_ADJUST_ROOM);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    g.packet(l4 + 20 + PREFIX as i16, g.drop);
    let a = &mut g.asm;
    a.store_imm(Size::U8, R2, ETH + family.protocol(), 6);
    a.load(Size::U32, R1, FP, PLEN);
    if family == Family::V4 {
        a.add_imm(R1, 40 + PREFIX as i32);
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 2, R1);
        g.ipv4_checksum();
    } else {
        a.add_imm(R1, 20 + PREFIX as i32);
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 4, R1);
    }
    tcp_header(g, family);
    g.asm.jump(g.next);

    g.asm.bind(slotted);
    g.client(family, R8, l4 + 2, family.destination(), remote);
    g.asm.jump(found);

    let a = &mut g.asm;
    a.bind(no_conn);
    a.store_imm(Size::U16, FP, KEY, 0);
    g.lookup(g.maps.remotes, KEY);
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
/// card or the kernel will sum from where the UDP header was, 14 bytes into the TCP
/// header, to the end, and store the result 6 bytes further: in the `PREFIX` bytes of
/// data ahead of the datagram, where ingress puts the datagram's checksum. Seeding
/// them with the sum of the pseudo-header and of the 14 bytes before makes the
/// segment's checksum come out right, whatever the checksum field holds. Without them,
/// the result would land in the urgent pointer, which some hosts' DDoS filters want
/// zero without the URG flag, and which no seed could keep zero: the kernel, summing
/// in software, stores 0xffff in its place. When the datagram's checksum was computed
/// in full, the card touches nothing, and `bpf_l4_csum_replace` sets the checksum
/// field from the payload's sum, known from the UDP checksum. For packets in the first
/// state, that helper does nothing: one call covers both without telling them apart.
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
    a.store_imm(Size::U16, R2, l4 + 18, 0);

    // R8 = pseudo-header, R9 = ports, sequence and acknowledgment numbers, data offset
    // and flags.
    a.mov_imm(R8, wire16([0, 6]));
    a.load(Size::U32, R1, FP, PLEN);
    a.add_imm(R1, 20 + PREFIX as i32);
    a.be(R1, 16);
    a.add(R8, R1);
    g.sum_addresses(family, R8);
    g.asm.mov_imm(R9, 0);
    g.sum_words(R9, l4, 3);
    // R3 = checksum field, R4 = the data's first bytes.
    let a = &mut g.asm;
    a.load(Size::U16, R1, R2, l4 + 12);
    a.add(R9, R1);
    a.mov(R3, R8);
    g.fold(R3, R5);
    let a = &mut g.asm;
    a.store(Size::U16, R2, l4 + 16, R3);
    a.mov(R4, R8);
    a.add(R4, R9);
    g.fold(R4, R5);
    let a = &mut g.asm;
    a.store(Size::U16, R2, l4 + 20, R4);
    // Without offload, the checksum field must become ~(pseudo-header + header +
    // data); bpf_l4_csum_replace sets it to ~(diff - field).
    a.add(R3, R8);
    a.add(R3, R9);
    a.add(R3, R4);
    a.load(Size::U16, R1, R2, l4 + 14);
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

/// Established connections' data segments become their UDP datagrams again; their
/// other segments go to userspace, so many a second, and those of no connection get
/// their answer here, from an interface of `mtu`: see `stranger`.
pub fn ingress(maps: &Maps, mtu: u32) -> Vec<Insn> {
    let mut g = Gen::new(maps);
    let v6 = g.asm.label();
    g.prologue(v6);
    ingress_family(&mut g, Family::V4, mtu);
    g.asm.bind(v6);
    ingress_family(&mut g, Family::V6, mtu);
    g.epilogue(false);
    g.asm.finish()
}

#[allow(clippy::too_many_lines)]
fn ingress_family(g: &mut Gen, family: Family, mtu: u32) {
    let l4 = family.l4();
    let a = &mut g.asm;
    let (slotted, keyed, found, limited, unknown, merged, failed, acked) = (
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
    );
    g.packet(l4 + 20, g.next);
    g.ip(family, 6);
    g.asm.load(Size::U16, R1, R2, l4 + 2);
    g.port(R1);
    let a = &mut g.asm;
    a.mov(R9, R0);
    a.mov(R8, R0);
    a.rsh_imm(R8, 16);
    a.jump_if_imm(Cond::Eq, R8, 0, g.next);
    a.jump_if_imm(Cond::Set, R9, SLOT_TCP as i32, slotted);
    a.bind(keyed);
    g.packet(l4 + 20, g.next);
    let a = &mut g.asm;
    a.store(Size::U16, FP, KEY, R8);
    a.load(Size::U16, R1, R2, l4);
    a.store(Size::U16, FP, KEY + 2, R1);
    g.mapped(family, family.source(), KEY + 4);
    g.lookup(g.maps.conns, KEY);
    let a = &mut g.asm;
    a.mov(R7, R0);
    a.jump_if_imm(Cond::Eq, R7, 0, unknown);
    a.bind(found);
    a.load(Size::U32, R1, R7, STATE);
    a.jump_if_imm(Cond::Ne, R1, ESTABLISHED as i32, limited);
    g.packet(l4 + 20, g.next);
    // Data offset 5, ACK, neither SYN, FIN nor RST.
    let a = &mut g.asm;
    a.load(Size::U16, R1, R2, l4 + 12);
    a.and_imm(R1, wire16([0xf0, 0x17]));
    a.jump_if_imm(Cond::Ne, R1, wire16([0x50, 0x10]), limited);
    if family == Family::V4 {
        a.load(Size::U16, R9, R2, ETH + 2);
        a.be(R9, 16);
        a.sub_imm(R9, 40);
    } else {
        a.load(Size::U16, R9, R2, ETH + 4);
        a.be(R9, 16);
        a.sub_imm(R9, 20);
    }
    a.jump_if_imm(Cond::Sle, R9, PREFIX as i32, limited);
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

    // The datagram's length, and its UDP header but the checksum.
    a.sub_imm(R9, PREFIX as i32);
    a.store(Size::U32, FP, PLEN, R9);
    a.mov(R1, R9);
    a.add_imm(R1, 8);
    a.be(R1, 16);
    a.store(Size::U16, FP, HDR + 4, R1);
    a.load(Size::U16, R1, R2, l4);
    a.store(Size::U16, FP, HDR, R1);
    a.load(Size::U16, R1, FP, KEY);
    a.store(Size::U16, FP, HDR + 2, R1);

    // Without the first 14 bytes of the TCP header, its last 6 and `PREFIX` are where
    // the UDP header goes. Kept as verified, the checksum state now stands for the
    // datagram.
    let shrink = |a: &mut Asm| {
        a.mov(R1, R6);
        a.mov_imm(R2, -GROWTH);
        a.mov_imm(R3, ADJ_ROOM_NET);
        a.mov_imm(R4, ADJ_ROOM_NO_CSUM_RESET);
        a.call(SKB_ADJUST_ROOM);
        a.jump_if_imm(Cond::Ne, R0, 0, failed);
    };

    // A segment verified, by the card or by GRO, makes a datagram the kernel takes as
    // verified too, as do the containers it hands it to: `PREFIX` stays as it is, as
    // the datagram's checksum. Only IPv6 reads it, to refuse zero, which only a card
    // stores there, as often as in WireGuard's datagrams. Another host, were the
    // datagram forwarded there, would drop it.
    let (summed, converted) = (a.label(), a.label());
    a.mov(R1, R6);
    a.mov_imm(R2, CSUM_LEVEL_QUERY);
    a.call(CSUM_LEVEL);
    a.jump_if_imm(Cond::Sle, R0, -1, summed);
    shrink(a);
    g.packet(l4 + 6, g.drop);
    let a = &mut g.asm;
    a.load(Size::U32, R1, FP, HDR);
    a.store(Size::U32, R2, l4, R1);
    a.load(Size::U16, R1, FP, HDR + 4);
    a.store(Size::U16, R2, l4 + 4, R1);
    a.jump(converted);

    // Otherwise the datagram's checksum follows from the segment's: the payload's sum
    // is -(pseudo-header + TCP header + `PREFIX`), `PREFIX` read through the helper, as
    // drivers may leave it out of the packet's head.
    a.bind(summed);
    a.mov(R1, R6);
    a.mov_imm(R2, (l4 + 20).into());
    a.mov(R3, FP);
    a.add_imm(R3, (HDR + 6).into());
    a.mov_imm(R4, PREFIX as i32);
    a.call(SKB_LOAD_BYTES);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    g.packet(l4 + 20, g.drop);
    let a = &mut g.asm;
    a.mov_imm(R8, 0);
    g.sum_addresses(family, R8);
    let a = &mut g.asm;
    a.mov(R4, R8);
    a.add_imm(R4, wire16([0, 6]));
    a.mov(R1, R9);
    a.add_imm(R1, 20 + PREFIX as i32);
    a.be(R1, 16);
    a.add(R4, R1);
    g.sum_words(R4, l4, 5);
    let a = &mut g.asm;
    a.load(Size::U16, R1, FP, HDR + 6);
    a.add(R4, R1);
    g.fold(R4, R5);
    let a = &mut g.asm;
    a.xor_imm(R4, 0xffff);
    a.add(R8, R4);
    a.add_imm(R8, wire16([0, 17]));
    a.load(Size::U16, R1, FP, HDR + 4);
    a.add(R8, R1);
    a.add(R8, R1);
    a.load(Size::U16, R1, FP, HDR);
    a.add(R8, R1);
    a.load(Size::U16, R1, FP, HDR + 2);
    a.add(R8, R1);
    g.fold(R8, R5);
    let a = &mut g.asm;
    let nonzero = a.label();
    a.xor_imm(R8, 0xffff);
    a.jump_if_imm(Cond::Ne, R8, 0, nonzero);
    a.mov_imm(R8, 0xffff);
    a.bind(nonzero);
    a.store(Size::U16, FP, HDR + 6, R8);
    shrink(a);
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
    a.bind(converted);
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

    g.asm.bind(slotted);
    g.client(family, R8, l4, family.source(), keyed);
    let a = &mut g.asm;
    // Where the conversion reads the UDP port.
    a.store(Size::U16, FP, KEY, R8);
    a.jump(found);

    // The connection's other segments, for userspace: so many a second, which whoever
    // guessed its ports and floods it cannot outdo.
    let a = &mut g.asm;
    let (counting, too_many) = (a.label(), a.label());
    a.bind(limited);
    a.call(KTIME_GET_NS);
    a.rsh_imm(R0, SECOND_SHIFT);
    a.load(Size::U32, R1, R7, SECOND);
    a.jump32_if(Cond::Eq, R1, R0, counting);
    a.store(Size::U32, R7, SECOND, R0);
    a.store_imm(Size::U32, R7, SEGMENTS, 0);
    a.bind(counting);
    a.load(Size::U32, R1, R7, SEGMENTS);
    a.add_imm(R1, 1);
    a.store(Size::U32, R7, SEGMENTS, R1);
    a.jump_if_imm(Cond::Gt, R1, MAX_SEGMENTS as i32, too_many);
    a.mov_imm(R9, EVENT_SEGMENT as i32);
    a.jump(g.punt);

    stranger(g, family, unknown, mtu);
    for (label, stat) in [
        (merged, Stat::Merged),
        (failed, Stat::Failed),
        (too_many, Stat::TooManySegments),
    ] {
        g.asm.bind(label);
        g.fail_with(stat);
    }
}

/// A segment of no connection, `R9` the ports array's value for its port. To a port
/// not listening, it is dropped: a client's, its connection closed lately. To a
/// listening one, and for this host, it gets the answer of a TCP listening with SYN
/// cookies. A SYN gets a SYN-ACK whose sequence number is the cookie: SipHash of the
/// addresses, the ports and the period, under the key of `secret`, its lowest bit the
/// period's parity, which tells which one to hash again. A segment that acknowledges
/// a cookie of this period or of the one before completes the handshake: it goes to
/// userspace, which opens the connection, so many a second from one source. Anything
/// else gets a reset, but resets.
#[allow(clippy::too_many_lines)]
fn stranger(g: &mut Gen, family: Family, at: Label, mtu: u32) {
    let l4 = family.l4();
    let a = &mut g.asm;
    let (hash, this_period, synack, rst, unacked, handshake, answer) = (
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
        a.label(),
    );
    a.bind(at);
    a.and_imm(R9, LISTEN as i32);
    a.jump_if_imm(Cond::Eq, R9, 0, g.drop);
    a.load(Size::U32, R1, R6, SKB_PKT_TYPE);
    a.jump_if_imm(Cond::Ne, R1, PACKET_HOST, g.next);
    // The period, and in R8 the key, before the packet is read again.
    a.call(KTIME_GET_NS);
    a.rsh_imm(R0, COOKIE_SHIFT);
    a.store(Size::U32, FP, PERIOD, R0);
    a.store_imm(Size::U32, FP, IDX, 0);
    g.lookup(g.maps.secret, IDX);
    let a = &mut g.asm;
    a.jump_if_imm(Cond::Eq, R0, 0, g.drop);
    a.mov(R8, R0);
    g.packet(l4 + 20, g.next);
    let a = &mut g.asm;
    a.load(Size::U8, R9, R2, l4 + 13);
    a.and_imm(R9, TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN);
    a.mov(R1, R9);
    a.and_imm(R1, TCP_RST);
    a.jump_if_imm(Cond::Ne, R1, 0, g.drop);
    a.jump_if_imm(Cond::Eq, R9, TCP_SYN, hash);
    a.jump_if_imm(Cond::Ne, R9, TCP_ACK, rst);

    a.bind(hash);
    g.mapped(family, family.source(), MSG);
    g.mapped(family, family.destination(), MSG + 16);
    let a = &mut g.asm;
    a.load(Size::U16, R1, R2, l4);
    a.store(Size::U16, FP, MSG + 32, R1);
    a.load(Size::U16, R1, R2, l4 + 2);
    a.store(Size::U16, FP, MSG + 34, R1);
    // An acknowledged cookie whose parity is not this period's is of the one before.
    a.jump_if_imm(Cond::Eq, R9, TCP_SYN, this_period);
    a.load(Size::U32, R1, R2, l4 + 8);
    a.be(R1, 32);
    a.sub_imm(R1, 1);
    a.load(Size::U32, R3, FP, PERIOD);
    a.xor(R1, R3);
    a.and_imm(R1, 1);
    a.jump_if_imm(Cond::Eq, R1, 0, this_period);
    a.sub_imm(R3, 1);
    a.store(Size::U32, FP, PERIOD, R3);
    a.bind(this_period);
    g.siphash(R8);
    let a = &mut g.asm;
    a.and_imm(R0, -2);
    a.load(Size::U32, R1, FP, PERIOD);
    a.and_imm(R1, 1);
    a.or(R0, R1);
    a.jump_if_imm(Cond::Eq, R9, TCP_SYN, synack);
    a.load(Size::U32, R5, R2, l4 + 8);
    a.be(R5, 32);
    a.sub_imm(R5, 1);
    a.jump32_if(Cond::Eq, R5, R0, handshake);
    a.jump(rst);

    // R7 = the answer's TCP header length, R8 = its flags; its numbers on the stack.
    a.bind(synack);
    a.store(Size::U32, FP, SEQ, R0);
    a.load(Size::U32, R1, R2, l4 + 4);
    a.be(R1, 32);
    a.add_imm(R1, 1);
    a.store(Size::U32, FP, ACK, R1);
    a.mov_imm(R7, 32);
    a.mov_imm(R8, TCP_SYN | TCP_ACK);
    a.jump(answer);

    // The reset of a closed port: at the number acknowledged, or acknowledging the
    // segment, its data and its SYN or FIN.
    a.bind(rst);
    a.mov_imm(R7, 20);
    a.mov(R1, R9);
    a.and_imm(R1, TCP_ACK);
    a.jump_if_imm(Cond::Eq, R1, 0, unacked);
    a.load(Size::U32, R1, R2, l4 + 8);
    a.be(R1, 32);
    a.store(Size::U32, FP, SEQ, R1);
    a.store_imm(Size::U32, FP, ACK, 0);
    a.mov_imm(R8, TCP_RST);
    a.jump(answer);
    a.bind(unacked);
    if family == Family::V4 {
        a.load(Size::U16, R1, R2, ETH + 2);
        a.be(R1, 16);
        a.sub_imm(R1, 20);
    } else {
        a.load(Size::U16, R1, R2, ETH + 4);
        a.be(R1, 16);
    }
    a.load(Size::U8, R3, R2, l4 + 12);
    a.rsh_imm(R3, 4);
    a.lsh_imm(R3, 2);
    a.sub(R1, R3);
    let data_only = a.label();
    a.mov(R3, R9);
    a.and_imm(R3, TCP_SYN | TCP_FIN);
    a.jump_if_imm(Cond::Eq, R3, 0, data_only);
    a.add_imm(R1, 1);
    a.bind(data_only);
    a.load(Size::U32, R3, R2, l4 + 4);
    a.be(R3, 32);
    a.add(R1, R3);
    a.store(Size::U32, FP, ACK, R1);
    a.store_imm(Size::U32, FP, SEQ, 0);
    a.mov_imm(R8, TCP_RST | TCP_ACK);
    a.jump(answer);

    // Counted against its source, the address hashed first, or for IPv6 its /64.
    a.bind(handshake);
    if family == Family::V6 {
        a.store_imm(Size::U64, FP, MSG + 8, 0);
    }
    let (new, counting, counted, too_many) = (a.label(), a.label(), a.label(), a.label());
    a.call(KTIME_GET_NS);
    a.rsh_imm(R0, SECOND_SHIFT);
    a.mov(R8, R0);
    g.lookup(g.maps.sources, MSG);
    let a = &mut g.asm;
    a.jump_if_imm(Cond::Eq, R0, 0, new);
    a.load(Size::U32, R1, R0, 0);
    a.jump32_if(Cond::Eq, R1, R8, counting);
    a.store(Size::U32, R0, 0, R8);
    a.store_imm(Size::U32, R0, 4, 0);
    a.bind(counting);
    a.load(Size::U32, R1, R0, 4);
    a.add_imm(R1, 1);
    a.store(Size::U32, R0, 4, R1);
    a.jump_if_imm(Cond::Gt, R1, MAX_HANDSHAKES as i32, too_many);
    a.jump(counted);
    a.bind(new);
    a.store(Size::U32, FP, BUDGET, R8);
    a.store_imm(Size::U32, FP, BUDGET + 4, 1);
    a.load_map(R1, g.maps.sources);
    a.mov(R2, FP);
    a.add_imm(R2, MSG.into());
    a.mov(R3, FP);
    a.add_imm(R3, BUDGET.into());
    a.mov_imm(R4, 0);
    a.call(MAP_UPDATE_ELEM);
    a.bind(counted);
    a.mov_imm(R9, EVENT_HANDSHAKE as i32);
    a.jump(g.punt);
    a.bind(too_many);
    g.fail_with(Stat::TooManyHandshakes);

    answer_back(g, family, answer, mtu);
}

/// Turns the segment into the answer whose TCP header length is in `R7`, flags in `R8`
/// and numbers on the stack, and sends it back where it came from.
#[allow(clippy::too_many_lines)]
fn answer_back(g: &mut Gen, family: Family, at: Label, mtu: u32) {
    let l4 = family.l4();
    let a = &mut g.asm;
    let (summed, failed) = (a.label(), a.label());
    // Its headers only: whatever followed goes.
    a.bind(at);
    a.mov(R1, R6);
    a.mov(R2, R7);
    a.add_imm(R2, l4.into());
    a.mov_imm(R3, 0);
    a.call(SKB_CHANGE_TAIL);
    a.jump_if_imm(Cond::Ne, R0, 0, failed);
    g.packet(l4 + 20, g.drop);

    // Addresses and ports swapped.
    let a = &mut g.asm;
    a.load(Size::U32, R1, R2, 0);
    a.load(Size::U16, R3, R2, 4);
    a.load(Size::U32, R4, R2, 6);
    a.load(Size::U16, R5, R2, 10);
    a.store(Size::U32, R2, 0, R4);
    a.store(Size::U16, R2, 4, R5);
    a.store(Size::U32, R2, 6, R1);
    a.store(Size::U16, R2, 10, R3);
    for word in 0..family.words() {
        let (src, dst) = (
            ETH + family.source() + 4 * word,
            ETH + family.destination() + 4 * word,
        );
        a.load(Size::U32, R1, R2, src);
        a.load(Size::U32, R3, R2, dst);
        a.store(Size::U32, R2, src, R3);
        a.store(Size::U32, R2, dst, R1);
    }
    a.load(Size::U16, R1, R2, l4);
    a.load(Size::U16, R3, R2, l4 + 2);
    a.store(Size::U16, R2, l4, R3);
    a.store(Size::U16, R2, l4 + 2, R1);
    // As userspace's segments: no identification, don't fragment, 64 hops.
    a.mov(R1, R7);
    if family == Family::V4 {
        a.store_imm(Size::U8, R2, ETH + 1, 0);
        a.add_imm(R1, 20);
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 2, R1);
        a.store_imm(Size::U32, R2, ETH + 4, wire32([0, 0, 0x40, 0]));
        a.store_imm(Size::U8, R2, ETH + 8, 64);
        g.ipv4_checksum();
    } else {
        a.store_imm(Size::U32, R2, ETH, wire32([0x60, 0, 0, 0]));
        a.be(R1, 16);
        a.store(Size::U16, R2, ETH + 4, R1);
        a.store_imm(Size::U8, R2, ETH + 7, 64);
    }
    let a = &mut g.asm;
    for (at, slot) in [(4, SEQ), (8, ACK)] {
        a.load(Size::U32, R1, FP, slot);
        a.be(R1, 32);
        a.store(Size::U32, R2, l4 + at, R1);
    }
    a.mov(R1, R7);
    a.lsh_imm(R1, 2);
    a.store(Size::U8, R2, l4 + 12, R1);
    a.store(Size::U8, R2, l4 + 13, R8);
    a.store_imm(Size::U16, R2, l4 + 14, 0xffff);
    a.store_imm(Size::U32, R2, l4 + 16, 0);

    // As egress does, see `tcp_header`: the checksum field starts as the pseudo-header's
    // sum, which the card or the kernel adds the rest to when the segment's checksum
    // was left to them, and `bpf_l4_csum_replace` sets it right otherwise.
    a.mov_imm(R9, wire16([0, 6]));
    a.mov(R1, R7);
    a.be(R1, 16);
    a.add(R9, R1);
    g.sum_addresses(family, R9);
    let a = &mut g.asm;
    a.mov(R3, R9);
    g.fold(R3, R5);
    g.asm.store(Size::U16, R2, l4 + 16, R3);
    g.sum_words(R9, l4, 5);
    // A SYN-ACK's options, those of userspace's SYNs.
    let a = &mut g.asm;
    a.mov(R1, R8);
    a.and_imm(R1, TCP_SYN);
    a.jump_if_imm(Cond::Eq, R1, 0, summed);
    g.packet(l4 + 32, g.drop);
    let [high, low] = family.mss(mtu).to_be_bytes();
    let a = &mut g.asm;
    a.store_imm(Size::U32, R2, l4 + 20, wire32([2, 4, high, low]));
    a.store_imm(Size::U32, R2, l4 + 24, wire32([1, 1, 4, 2]));
    a.store_imm(Size::U32, R2, l4 + 28, wire32([1, 3, 3, WINDOW_SCALE]));
    g.sum_words(R9, l4 + 20, 3);
    g.asm.bind(summed);
    g.fold(R9, R5);
    let a = &mut g.asm;
    a.mov(R1, R6);
    a.mov_imm(R2, (l4 + 16).into());
    a.mov_imm(R3, 0);
    a.mov(R4, R9);
    a.mov_imm(R5, 0);
    a.call(L4_CSUM_REPLACE);
    a.load(Size::U32, R1, R6, SKB_IFINDEX);
    a.mov_imm(R2, 0);
    a.call(REDIRECT);
    a.exit();
    a.bind(failed);
    g.fail_with(Stat::Failed);
}
