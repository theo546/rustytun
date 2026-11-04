use std::collections::HashSet;

use super::*;
use crate::bpf::prog::MAX_PUNTS;

/// Maps and sockets as plain collections; segments sent pile up in `sent`.
struct Fake {
    conns: HashMap<Key, Conn>,
    ports: HashMap<u16, u32>,
    remotes: HashSet<Key>,
    reserved: HashSet<u16>,
    next_port: u16,
    sent: Vec<Segment>,
    /// The payloads of the segments sent with data.
    data: Vec<(u32, Vec<u8>)>,
    random: u32,
}

impl Fake {
    fn new(random: u32) -> Self {
        Self {
            conns: HashMap::new(),
            ports: HashMap::new(),
            remotes: HashSet::new(),
            reserved: HashSet::new(),
            next_port: 40000,
            sent: Vec::new(),
            data: Vec::new(),
            random,
        }
    }

    fn take(&mut self) -> Vec<Segment> {
        std::mem::take(&mut self.sent)
    }
}

impl Kernel for Fake {
    fn conn(&self, key: &Key) -> io::Result<Option<Conn>> {
        Ok(self.conns.get(key).copied())
    }

    fn set_conn(&mut self, key: &Key, conn: &Conn) -> io::Result<()> {
        self.conns.insert(*key, *conn);
        Ok(())
    }

    fn remove_conn(&mut self, key: &Key) -> io::Result<()> {
        self.conns.remove(key);
        Ok(())
    }

    fn set_port(&mut self, port: u16, value: u32) -> io::Result<()> {
        self.ports.insert(port, value);
        Ok(())
    }

    fn add_remote(&mut self, key: &Key) -> io::Result<()> {
        self.remotes.insert(*key);
        Ok(())
    }

    fn reserve(&mut self, _: IpAddr) -> io::Result<u16> {
        self.next_port += 1;
        self.reserved.insert(self.next_port);
        Ok(self.next_port)
    }

    fn release(&mut self, port: u16) {
        assert!(self.reserved.remove(&port), "port {port} released twice");
    }

    fn source_for(&self, _: SocketAddr) -> io::Result<IpAddr> {
        Ok(LAN.parse::<SocketAddr>().unwrap().ip())
    }

    fn send(&mut self, segment: &Segment, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() {
            self.sent.push(segment.clone());
        } else {
            self.data.push((segment.seq, payload.to_vec()));
        }
        Ok(())
    }

    fn random(&mut self) -> u32 {
        self.random = self.random.wrapping_mul(0x9e37_79b9).wrapping_add(1);
        self.random
    }
}

const LAN: &str = "192.168.1.10:51820";
const SERVER_ADDR: &str = "198.51.100.7:1337";

fn config() -> Config {
    Config {
        listen: vec![(1337, 51820)],
        remotes: vec![SERVER_ADDR.parse().unwrap()],
        keepalive: Duration::from_secs(5),
        timeout: Duration::from_secs(15),
        idle: Duration::from_secs(180),
    }
}

/// The IP and UDP headers of a 100-byte datagram, as the egress program hands
/// over larger ones.
fn datagram(src: &str, dst: &str) -> Vec<u8> {
    let mut packet = whole(src, dst, &[0; 100]);
    packet.truncate(28);
    packet
}

/// A datagram, whole.
fn whole(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
    let (src, dst): (SocketAddr, SocketAddr) = (src.parse().unwrap(), dst.parse().unwrap());
    let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
        unreachable!()
    };
    let mut packet = vec![0x45, 0];
    packet.extend((28 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 0, 0x40, 0, 64, 17, 0, 0]);
    packet.extend(s.octets());
    packet.extend(d.octets());
    packet.extend(src.port().to_be_bytes());
    packet.extend(dst.port().to_be_bytes());
    packet.extend((8 + payload.len() as u16).to_be_bytes());
    packet.extend([0xab, 0xcd]);
    packet.extend(payload);
    packet
}

struct Pair {
    client: Tunnel<Fake>,
    server: Tunnel<Fake>,
    now: Instant,
}

impl Pair {
    fn new() -> Self {
        let now = Instant::now();
        let (mut client, mut server) = (config(), config());
        client.listen.clear();
        server.remotes.clear();
        Self {
            client: Tunnel::new(Fake::new(1), client, now).unwrap(),
            server: Tunnel::new(Fake::new(2), server, now).unwrap(),
            now,
        }
    }

    /// Hands what each side sent to the other, through no NAT, until neither sends.
    fn exchange(&mut self) -> usize {
        let mut count = 0;
        loop {
            let (to_server, to_client) = (self.client.kernel().take(), self.server.kernel().take());
            if to_server.is_empty() && to_client.is_empty() {
                return count;
            }
            count += to_server.len() + to_client.len();
            for segment in to_server {
                self.server
                    .event(EVENT_SEGMENT, &packet::build(&segment, &[]), self.now);
            }
            for segment in to_client {
                self.client
                    .event(EVENT_SEGMENT, &packet::build(&segment, &[]), self.now);
            }
        }
    }

    fn connect(&mut self) {
        self.client
            .event(EVENT_FLOW, &datagram(LAN, SERVER_ADDR), self.now);
        self.exchange();
    }

    fn after(&mut self, secs: u64) {
        for _ in 0..secs {
            self.now += Duration::from_secs(1);
            self.client.tick(self.now);
            self.server.tick(self.now);
        }
    }

    fn client_conn(&mut self) -> Conn {
        let key = key(51820, SERVER_ADDR.parse().unwrap());
        self.client.kernel().conns[&key]
    }

    fn server_conn(&mut self) -> Option<Conn> {
        let conns = &self.server.kernel().conns;
        assert!(conns.len() <= 1);
        conns.values().next().copied()
    }
}

#[test]
fn the_handshake_establishes_both_ends() {
    let mut pair = Pair::new();
    pair.client
        .event(EVENT_FLOW, &datagram(LAN, SERVER_ADDR), pair.now);
    let syn = pair.client.kernel().sent[0].clone();
    assert_eq!(syn.flags, SYN);
    assert_eq!(syn.src, "192.168.1.10:40001".parse().unwrap());
    assert_eq!(pair.client_conn().state, SYN_SENT);
    // Segments to the client's port go to WireGuard's.
    assert_eq!(pair.client.kernel().ports[&40001], prog::delivers_to(51820));
    assert_eq!(pair.client.kernel().ports[&1337], REMOTE);

    // The SYN, the SYN-ACK, the ACK, and the server's ACK saying it knows.
    assert_eq!(pair.exchange(), 4);
    let (client, server) = (pair.client_conn(), pair.server_conn().unwrap());
    assert_eq!((client.state, server.state), (ESTABLISHED, ESTABLISHED));
    assert_eq!(client.snd_nxt, server.rcv_nxt);
    assert_eq!(client.rcv_nxt, server.snd_nxt);
    assert_eq!(client.snd_nxt, syn.seq.wrapping_add(1));
    assert_eq!(server.tcp_port, 1337u16.to_be_bytes());
    let server_key = key(51820, "192.168.1.10:40001".parse().unwrap());
    assert!(pair.server.kernel().conns.contains_key(&server_key));
    assert_eq!(
        pair.server.kernel().ports[&51820],
        SERVER,
        "the listening UDP port"
    );
    assert_eq!(pair.server.kernel().ports[&1337], prog::delivers_to(51820));
}

#[test]
fn a_second_datagram_opens_nothing_more() {
    let mut pair = Pair::new();
    pair.connect();
    pair.client
        .event(EVENT_FLOW, &datagram(LAN, SERVER_ADDR), pair.now);
    assert_eq!(pair.client.kernel().sent, []);
    // Nor does one to elsewhere.
    pair.client
        .event(EVENT_FLOW, &datagram(LAN, "203.0.113.1:1337"), pair.now);
    assert_eq!(pair.client.kernel().sent, []);
}

#[test]
fn silence_gets_probed_and_answered() {
    let mut pair = Pair::new();
    pair.connect();
    pair.after(4);
    assert_eq!(pair.client.kernel().sent, []);
    pair.after(1);
    let probe = pair.client.kernel().sent[0].clone();
    assert!(probe.is_bare_ack());
    assert_eq!(probe.seq, pair.client_conn().snd_nxt.wrapping_sub(1));
    assert_eq!(pair.exchange(), 2, "the probe and its answer");
    // Answered every 5 s, the connection holds well past the timeout.
    for _ in 0..10 {
        pair.after(5);
        pair.exchange();
    }
    assert_eq!(pair.client.kernel().reserved.len(), 1);
    assert!(pair.server_conn().is_some());
}

#[test]
fn unanswered_probes_go_again_each_second() {
    let mut pair = Pair::new();
    pair.connect();
    pair.after(5);
    // Lost, as on a congested link, nine of them.
    for _ in 0..9 {
        let lost = pair.client.kernel().take();
        assert!(lost.len() == 1 && lost[0].is_bare_ack());
        pair.after(1);
    }
    // The tenth reaches the server before it forgets the connection.
    assert_eq!(pair.exchange(), 2, "the probe and its answer");
    pair.after(1);
    assert!(pair.server_conn().is_some());
    assert_eq!(pair.client.kernel().sent, []);
}

#[test]
fn a_silent_server_gets_a_new_connection() {
    let mut pair = Pair::new();
    pair.connect();
    pair.after(14);
    pair.client.kernel().take();
    pair.after(1);
    let sent = pair.client.kernel().take();
    let flags: Vec<u8> = sent.iter().map(|s| s.flags).collect();
    assert_eq!(flags, [RST | ACK, SYN]);
    assert_eq!(sent[1].src.port(), 40002, "from a new port");
    assert_eq!(pair.client.kernel().reserved, HashSet::from([40002]));
    assert_eq!(pair.client.kernel().ports[&40001], 0);
    assert_eq!(pair.client_conn().state, SYN_SENT);
    // The server forgot the first one meanwhile, and takes the new one.
    assert!(pair.server_conn().is_none());
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&sent[1], &[]), pair.now);
    pair.exchange();
    assert_eq!(pair.client_conn().state, ESTABLISHED);
    assert_eq!(pair.server_conn().unwrap().state, ESTABLISHED);
}

#[test]
fn unanswered_syns_move_to_another_port() {
    let mut pair = Pair::new();
    pair.client
        .event(EVENT_FLOW, &datagram(LAN, SERVER_ADDR), pair.now);
    pair.after(3);
    let syns = pair.client.kernel().take();
    assert_eq!(syns.len(), 4);
    assert!(syns.iter().all(|s| s.flags == SYN && s.src.port() == 40001));
    pair.after(1);
    let next = pair.client.kernel().take();
    assert_eq!(next.len(), 1);
    assert_eq!(next[0].src.port(), 40002);
    assert_ne!(next[0].seq, syns[0].seq);
}

#[test]
fn a_reset_reconnects_at_once() {
    let mut pair = Pair::new();
    pair.connect();
    let conn = pair.client_conn();
    let rst = Segment {
        src: SERVER_ADDR.parse().unwrap(),
        dst: "192.168.1.10:40001".parse().unwrap(),
        seq: conn.rcv_nxt.wrapping_add(1),
        ack: 0,
        flags: RST,
        len: 0,
    };
    // Of another sequence number, it is ignored.
    pair.client
        .event(EVENT_SEGMENT, &packet::build(&rst, &[]), pair.now);
    assert_eq!(pair.client.kernel().sent, []);
    assert_eq!(pair.client_conn(), conn);
    let rst = Segment {
        seq: conn.rcv_nxt,
        ..rst
    };
    pair.client
        .event(EVENT_SEGMENT, &packet::build(&rst, &[]), pair.now);
    let sent = pair.client.kernel().take();
    assert_eq!(sent.len(), 1);
    assert_eq!((sent[0].flags, sent[0].src.port()), (SYN, 40002));
}

#[test]
fn servers_end_connections_at_their_sequence_number_only() {
    let mut pair = Pair::new();
    pair.connect();
    let conn = pair.server_conn().unwrap();
    let from_client = |flags, seq| {
        let segment = Segment {
            src: "192.168.1.10:40001".parse().unwrap(),
            dst: SERVER_ADDR.parse().unwrap(),
            seq,
            ack: conn.snd_nxt,
            flags,
            len: 0,
        };
        packet::build(&segment, &[])
    };
    for (flags, seq) in [
        (RST, conn.rcv_nxt.wrapping_add(1)),
        (FIN | ACK, conn.rcv_nxt.wrapping_sub(1)),
        (SYN, 7),
    ] {
        pair.server
            .event(EVENT_SEGMENT, &from_client(flags, seq), pair.now);
    }
    assert_eq!(pair.server_conn(), Some(conn));
    // The SYN got the connection's numbers back, TCP's challenge ACK.
    let sent = pair.server.kernel().take();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].is_bare_ack());
    assert_eq!((sent[0].seq, sent[0].ack), (conn.snd_nxt, conn.rcv_nxt));
    pair.server.event(
        EVENT_SEGMENT,
        &from_client(FIN | ACK, conn.rcv_nxt),
        pair.now,
    );
    assert!(pair.server_conn().is_none());
}

#[test]
fn a_restarted_server_resets_the_old_connection() {
    let mut pair = Pair::new();
    pair.connect();
    pair.server = Tunnel::new(Fake::new(3), config(), pair.now).unwrap();
    // The client's data reaches a server that knows nothing of it.
    let conn = pair.client_conn();
    let data = Segment {
        src: "192.168.1.10:40001".parse().unwrap(),
        dst: SERVER_ADDR.parse().unwrap(),
        seq: conn.snd_nxt,
        ack: conn.rcv_nxt,
        flags: ACK,
        len: 100,
    };
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&data, &[]), pair.now);
    let rst = pair.server.kernel().sent[0].clone();
    assert_eq!((rst.flags, rst.seq), (RST, conn.rcv_nxt));
    pair.exchange();
    assert_eq!(pair.client_conn().state, ESTABLISHED);
    assert_eq!(pair.server_conn().unwrap().state, ESTABLISHED);
}

#[test]
fn servers_forget_silent_clients() {
    let mut pair = Pair::new();
    pair.connect();
    // Datagrams from the client keep it.
    for _ in 0..30 {
        pair.server
            .kernel()
            .conns
            .values_mut()
            .for_each(|c| c.rcv_nxt += 100);
        pair.after(1);
    }
    assert!(pair.server_conn().is_some());
    pair.after(15);
    assert!(pair.server_conn().is_none());
}

#[test]
fn cookies_are_checked() {
    let mut pair = Pair::new();
    let ack = Segment {
        src: "192.0.2.1:5000".parse().unwrap(),
        dst: SERVER_ADDR.parse().unwrap(),
        seq: 1,
        ack: 12345,
        flags: ACK,
        len: 0,
    };
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&ack, &[]), pair.now);
    assert!(pair.server_conn().is_none());
    let rst = pair.server.kernel().take();
    assert_eq!((rst[0].flags, rst[0].seq), (RST, 12345));
    // A cookie holds for the period after its own, not longer.
    let syn = Segment {
        flags: SYN,
        ack: 0,
        ..ack.clone()
    };
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&syn, &[]), pair.now);
    let cookie = pair.server.kernel().take()[0].seq;
    let late = Segment {
        ack: cookie.wrapping_add(1),
        ..ack
    };
    pair.now += Duration::from_secs(2 * COOKIE_PERIOD);
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&late, &[]), pair.now);
    assert!(pair.server_conn().is_none());
    pair.now -= Duration::from_secs(COOKIE_PERIOD);
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&late, &[]), pair.now);
    assert!(pair.server_conn().is_some());
}

/// A segment from `src` to the server's listening port.
fn to_server(src: &str, flags: u8) -> Segment {
    let src: SocketAddr = src.parse().unwrap();
    let dst = if src.is_ipv4() {
        SERVER_ADDR
    } else {
        "[2001:db8::7]:1337"
    };
    Segment {
        src,
        dst: dst.parse().unwrap(),
        seq: 1,
        ack: 0,
        flags,
        len: 0,
    }
}

/// SYNs from 100 ports of `host`, and how many the server answered.
fn syns(pair: &mut Pair, host: &str) -> usize {
    for port in 1000..1100 {
        let syn = to_server(&format!("{host}:{port}"), SYN);
        pair.server
            .event(EVENT_SEGMENT, &packet::build(&syn, &[]), pair.now);
    }
    pair.server.kernel().take().len()
}

/// Completes a handshake from `src` with a cookie got earlier, and says how the
/// server answered.
fn handshake(pair: &mut Pair, src: &str) -> u8 {
    let mut ack = to_server(src, ACK);
    ack.ack = pair.server.cookie(&ack, 0).wrapping_add(1);
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&ack, &[]), pair.now);
    pair.server.kernel().take()[0].flags
}

#[test]
fn answers_to_strangers_are_limited() {
    let mut pair = Pair::new();
    for host in 0..ANSWERS as u32 + 1000 {
        let syn = to_server(&format!("198.18.{}.{}:1000", host >> 8, host & 255), SYN);
        pair.server
            .event(EVENT_SEGMENT, &packet::build(&syn, &[]), pair.now);
    }
    assert_eq!(pair.server.kernel().take().len(), ANSWERS as usize);
    // The sources not answered are not kept either.
    assert_eq!(pair.server.sources.len(), ANSWERS as usize);
    // A thousandth of a second brings 10 more, here to one source.
    pair.now += Duration::from_millis(1);
    assert_eq!(syns(&mut pair, "192.0.2.2"), SOURCE_ANSWERS as usize);
    assert_eq!(syns(&mut pair, "192.0.2.3"), 0);
}

#[test]
fn one_source_gets_its_share_of_answers() {
    let mut pair = Pair::new();
    assert_eq!(syns(&mut pair, "192.0.2.1"), SOURCE_ANSWERS as usize);
    assert_eq!(syns(&mut pair, "192.0.2.1"), 0);
    assert_eq!(syns(&mut pair, "192.0.2.2"), SOURCE_ANSWERS as usize);
    // An IPv6 source is a /64.
    assert_eq!(syns(&mut pair, "[2001:db8::1]"), SOURCE_ANSWERS as usize);
    assert_eq!(syns(&mut pair, "[2001:db8::2]"), 0);
    assert_eq!(
        syns(&mut pair, "[2001:db8:0:1::1]"),
        SOURCE_ANSWERS as usize
    );
    pair.now += Duration::from_secs(1);
    assert_eq!(syns(&mut pair, "192.0.2.1"), SOURCE_ANSWERS as usize);
}

#[test]
fn one_source_keeps_so_many_connections() {
    let mut pair = Pair::new();
    for port in 0..SOURCE_CONNS {
        assert_eq!(
            handshake(&mut pair, &format!("192.0.2.1:{}", 1000 + port)),
            ACK
        );
    }
    // One more gets the reset of a closed port, another source its connection.
    assert_eq!(handshake(&mut pair, "192.0.2.1:2000"), RST);
    assert_eq!(handshake(&mut pair, "192.0.2.2:1000"), ACK);
    // One that closes, at the sequence number its handshake left, makes room.
    let rst = to_server("192.0.2.1:1000", RST);
    pair.server
        .event(EVENT_SEGMENT, &packet::build(&rst, &[]), pair.now);
    assert_eq!(handshake(&mut pair, "192.0.2.1:2000"), ACK);
    assert_eq!(pair.server.kernel().conns.len(), SOURCE_CONNS as usize + 1);
    // Silent, they are forgotten, and their sources with them.
    pair.after(15);
    assert!(pair.server.kernel().conns.is_empty());
    assert!(pair.server.sources.is_empty());
}

#[test]
fn idle_clients_close() {
    let mut pair = Pair::new();
    pair.connect();
    for _ in 0..36 {
        pair.after(5);
        pair.exchange();
    }
    assert_eq!(pair.client.kernel().conns.len(), 0);
    assert_eq!(pair.client.kernel().reserved.len(), 0);
    assert!(pair.server_conn().is_none(), "reset by the client");
}

#[test]
fn shutdown_resets_peers() {
    let mut pair = Pair::new();
    pair.connect();
    pair.client.shutdown();
    assert_eq!(pair.client.kernel().conns.len(), 0);
    pair.exchange();
    assert!(pair.server_conn().is_none());
}

#[test]
fn ipv6_connects_too() {
    let mut config = config();
    config.remotes = vec!["[2001:db8::7]:1337".parse().unwrap()];
    let now = Instant::now();
    let mut client = Tunnel::new(Fake::new(1), config, now).unwrap();
    let mut packet = vec![0x60, 0, 0, 0, 0, 108, 17, 64];
    packet.extend(
        "2001:db8::1"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet.extend(
        "2001:db8::7"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet.extend([0xca, 0x6c, 0x05, 0x39, 0, 108, 0, 0]);
    client.event(EVENT_FLOW, &packet, now);
    let syn = &client.kernel().sent[0];
    assert_eq!(syn.dst, "[2001:db8::7]:1337".parse().unwrap());
    assert_eq!(syn.src, "[2001:db8::1]:40001".parse().unwrap());
}

#[test]
fn datagrams_sent_while_connecting_follow_once_connected() {
    let mut pair = Pair::new();
    for i in 0..10u8 {
        let datagram = whole(LAN, SERVER_ADDR, &[i; 50]);
        pair.client.event(EVENT_FLOW, &datagram, pair.now);
    }
    let isn = pair.client.kernel().sent[0].seq;
    pair.exchange();
    // The last 8, numbered from the first sequence number on; egress goes on after.
    let data = std::mem::take(&mut pair.client.kernel().data);
    assert_eq!(data.len(), MAX_PUNTS as usize);
    for (n, (seq, payload)) in data.iter().enumerate() {
        assert_eq!(*seq, isn.wrapping_add(1 + 50 * n as u32));
        assert_eq!(payload, &[n as u8 + 2; 50]);
    }
    assert_eq!(pair.client_conn().snd_nxt, isn.wrapping_add(1 + 400));
    // Only once.
    pair.after(5);
    pair.exchange();
    assert_eq!(pair.client.kernel().data, []);
}

#[test]
fn kept_datagrams_go_without_word_from_the_server() {
    let mut pair = Pair::new();
    pair.client.event(
        EVENT_FLOW,
        &whole(LAN, SERVER_ADDR, b"initiation"),
        pair.now,
    );
    let syn = pair.client.kernel().take().remove(0);
    let synack = Segment {
        src: syn.dst,
        dst: syn.src,
        seq: 77,
        ack: syn.seq.wrapping_add(1),
        flags: SYN | ACK,
        len: 0,
    };
    pair.client
        .event(EVENT_SEGMENT, &packet::build(&synack, &[]), pair.now);
    assert_eq!(pair.client.kernel().data, []);
    pair.after(1);
    assert_eq!(
        pair.client.kernel().data,
        [(syn.seq.wrapping_add(1), b"initiation".to_vec())]
    );
}

#[test]
fn reports_start_over_even_when_too_quiet_to_tell() {
    let mut pair = Pair::new();
    pair.connect();
    let key = key(51820, SERVER_ADDR.parse().unwrap());
    pair.client.flows.get_mut(&key).unwrap().up = 100;
    pair.client.report(Duration::from_secs(60));
    assert_eq!(pair.client.flows[&key].up, 0);
}
