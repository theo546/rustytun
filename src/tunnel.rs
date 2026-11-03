//! The connections, as userspace keeps them: their handshakes, keepalives and ends.
//! The programs carry their data; what the kernel holds goes through [`Kernel`].
//!
//! Clients open a connection for each local UDP port that sends to a remote, as
//! WireGuard does from its listening port, and open it again from a new port when the
//! server is silent too long or resets it. Servers answer SYNs with cookies and keep
//! no state until the handshake completes, then forget connections silent too long.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use crate::bpf::prog::{
    self, Conn, ESTABLISHED, EVENT_FLOW, EVENT_SEGMENT, Key, MAX_PUNTS, REMOTE, SERVER, SYN_SENT,
};
use crate::packet::{self, ACK, FIN, PSH, RST, SYN, Segment};

/// What the connections need from the kernel, and from the system.
pub trait Kernel {
    fn conn(&self, key: &Key) -> io::Result<Option<Conn>>;
    fn set_conn(&mut self, key: &Key, conn: &Conn) -> io::Result<()>;
    fn remove_conn(&mut self, key: &Key) -> io::Result<()>;
    /// The programs' value for `port`, see [`prog::SERVER`].
    fn set_port(&mut self, port: u16, value: u32) -> io::Result<()>;
    fn add_remote(&mut self, key: &Key) -> io::Result<()>;
    /// A free TCP port on `local`, which no other socket of the host gets until
    /// released.
    fn reserve(&mut self, local: IpAddr) -> io::Result<u16>;
    fn release(&mut self, port: u16);
    /// The address the host sends from to reach `to`.
    fn source_for(&self, to: SocketAddr) -> io::Result<IpAddr>;
    fn send(&mut self, segment: &Segment, payload: &[u8]) -> io::Result<()>;
    fn random(&mut self) -> u32;
}

pub struct Config {
    /// TCP ports accepting connections, each with the local UDP port whose datagrams
    /// they carry.
    pub listen: Vec<(u16, u16)>,
    pub remotes: Vec<SocketAddr>,
    /// Silence after which a client probes its server.
    pub keepalive: Duration,
    /// Silence after which a connection is given up: clients connect again, servers
    /// forget it.
    pub timeout: Duration,
    /// Time without datagrams after which a client closes its connection.
    pub idle: Duration,
}

/// SYNs of an attempt, a second apart, before the next attempt from another port.
const SYN_INTERVAL: Duration = Duration::from_secs(1);
const SYN_TRIES: u32 = 4;
/// Answers to segments of no connection, per second: SYN-ACKs and resets. As each
/// source gets few, this only bounds the work and the sources kept: the higher, the
/// more forged SYNs it takes to leave real ones unanswered.
const ANSWERS: f64 = 10_000.0;
/// Of those, the answers per second to one source, see [`source_of`], and the
/// connections it keeps: a host needs one answer per SYN, a second apart, and one
/// connection per WireGuard interface, two while it reconnects.
const SOURCE_ANSWERS: f64 = 10.0;
const SOURCE_CONNS: u32 = 64;
/// Cookies hold for one or two of these.
const COOKIE_PERIOD: u64 = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    SynSent,
    Established,
}

struct Flow {
    role: Role,
    state: State,
    remote: SocketAddr,
    local: IpAddr,
    udp_port: u16,
    tcp_port: u16,
    isn: u32,
    /// When the attempt or the connection started.
    since: Instant,
    /// When the peer was last heard from.
    heard: Instant,
    /// When datagrams last left, or were held back while the connection opened.
    active: Instant,
    /// When a segment of userspace's own last left.
    sent: Instant,
    syns: u32,
    /// The connection's numbers when last read.
    snd: u32,
    rcv: u32,
    /// Payload bytes each way since the last report.
    up: u64,
    down: u64,
    /// The latest datagrams sent while the connection opened, to send once the server
    /// knows of it, from sequence number `replay`.
    pending: VecDeque<Vec<u8>>,
    replay: u32,
}

impl Flow {
    fn new(role: Role, remote: SocketAddr, local: IpAddr, udp_port: u16, now: Instant) -> Self {
        Self {
            role,
            state: State::SynSent,
            remote,
            local,
            udp_port,
            tcp_port: 0,
            isn: 0,
            since: now,
            heard: now,
            active: now,
            sent: now,
            syns: 0,
            snd: 0,
            rcv: 0,
            up: 0,
            down: 0,
            pending: VecDeque::new(),
            replay: 0,
        }
    }

    fn segment(&self, seq: u32, ack: u32, flags: u8) -> Segment {
        Segment {
            src: SocketAddr::new(self.local, self.tcp_port),
            dst: self.remote,
            seq,
            ack,
            flags,
            len: 0,
        }
    }
}

/// An allowance of `rate` a second, a second's worth at most.
struct Bucket {
    rate: f64,
    tokens: f64,
    refilled: Instant,
}

impl Bucket {
    fn new(rate: f64, now: Instant) -> Self {
        Self {
            rate,
            tokens: rate,
            refilled: now,
        }
    }

    /// What is left, with what came since last asked.
    fn left(&mut self, now: Instant) -> f64 {
        let refill = (now - self.refilled).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + refill).min(self.rate);
        self.refilled = now;
        self.tokens
    }
}

/// What a source of segments to the listening ports was given.
struct Source {
    answers: Bucket,
    conns: u32,
}

/// The source of segments from `ip`: the address itself, or for IPv6 its /64, the
/// least a network gets, so that one host does not pass for many.
fn source_of(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => Ipv6Addr::from_bits(v6.to_bits() & u128::MAX << 64).into(),
    }
}

pub fn key(udp_port: u16, remote: SocketAddr) -> Key {
    let ip = match remote.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    Key {
        udp_port: udp_port.to_be_bytes(),
        remote_port: remote.port().to_be_bytes(),
        remote: ip.octets(),
    }
}

pub struct Tunnel<K> {
    kernel: K,
    config: Config,
    flows: HashMap<Key, Flow>,
    /// The programs' value of each port, as last written.
    ports: HashMap<u16, u32>,
    /// The local UDP port of each TCP port whose segments are a tunnel's.
    delivers: HashMap<u16, u16>,
    cookies: RandomState,
    start: Instant,
    answers: Bucket,
    /// The sources answered lately, and those with connections.
    sources: HashMap<IpAddr, Source>,
}

impl<K: Kernel> Tunnel<K> {
    pub fn new(kernel: K, config: Config, now: Instant) -> io::Result<Self> {
        let mut tunnel = Self {
            kernel,
            config,
            flows: HashMap::new(),
            ports: HashMap::new(),
            delivers: HashMap::new(),
            cookies: RandomState::new(),
            start: now,
            answers: Bucket::new(ANSWERS, now),
            sources: HashMap::new(),
        };
        for (tcp, udp) in tunnel.config.listen.clone() {
            tunnel.port(udp, |value| value | SERVER)?;
            tunnel.deliver(tcp, Some(udp))?;
        }
        for remote in tunnel.config.remotes.clone() {
            tunnel.port(remote.port(), |value| value | REMOTE)?;
            tunnel.kernel.add_remote(&key(0, remote))?;
        }
        Ok(tunnel)
    }

    fn port(&mut self, port: u16, f: impl FnOnce(u32) -> u32) -> io::Result<()> {
        let old = self.ports.get(&port).copied().unwrap_or(0);
        let new = f(old);
        if new != old {
            self.kernel.set_port(port, new)?;
            if new == 0 {
                self.ports.remove(&port);
            } else {
                self.ports.insert(port, new);
            }
        }
        Ok(())
    }

    /// Segments to TCP port `tcp` become datagrams to UDP port `udp`, or no longer.
    fn deliver(&mut self, tcp: u16, udp: Option<u16>) -> io::Result<()> {
        let value = udp.map_or(0, prog::delivers_to);
        self.port(tcp, |old| old & 0xffff | value)?;
        match udp {
            Some(udp) => self.delivers.insert(tcp, udp),
            None => self.delivers.remove(&tcp),
        };
        Ok(())
    }

    pub fn event(&mut self, kind: u32, data: &[u8], now: Instant) {
        match kind {
            EVENT_FLOW => {
                if let Some((src, dst, payload)) = packet::udp(data) {
                    self.datagram(src, dst, payload, now);
                }
            }
            EVENT_SEGMENT => {
                if let Some(segment) = packet::tcp(data) {
                    self.segment(&segment, now);
                }
            }
            _ => {}
        }
    }

    /// A datagram of a connection opening, kept to send once open, or to a remote from
    /// a port without a connection, which opens one.
    fn datagram(&mut self, src: SocketAddr, dst: SocketAddr, payload: Option<&[u8]>, now: Instant) {
        let key = key(src.port(), dst);
        if !self.flows.contains_key(&key) {
            if !self.config.remotes.contains(&dst) {
                return;
            }
            info!("{dst}: connecting, for UDP port {}", src.port());
            let flow = Flow::new(Role::Client, dst, src.ip(), src.port(), now);
            self.flows.insert(key, flow);
            self.connect(key, now);
        }
        let flow = self.flows.get_mut(&key).expect("a flow");
        flow.active = now;
        if let (State::SynSent, Some(payload)) = (flow.state, payload) {
            if flow.pending.len() == MAX_PUNTS as usize {
                flow.pending.pop_front();
            }
            flow.pending.push_back(payload.to_vec());
        }
    }

    /// Starts an attempt from a new port, leaving the previous one, if any.
    fn connect(&mut self, key: Key, now: Instant) {
        let Some(flow) = self.flows.get(&key) else {
            return;
        };
        let (old, mut local, remote) = (flow.tcp_port, flow.local, flow.remote);
        if old != 0 {
            self.kernel.release(old);
            self.try_io(|t| t.deliver(old, None));
        }
        let mut reserved = self.kernel.reserve(local);
        if reserved.is_err() {
            // The address it had may have gone, such as one leased by DHCP.
            if let Ok(source) = self.kernel.source_for(remote) {
                local = source;
                reserved = self.kernel.reserve(local);
            }
        }
        let isn = self.kernel.random();
        let flow = self.flows.get_mut(&key).expect("a flow");
        flow.local = local;
        flow.state = State::SynSent;
        flow.since = now;
        flow.syns = 0;
        flow.isn = isn;
        flow.tcp_port = *reserved.as_ref().unwrap_or(&0);
        // Whatever egress sent so far, it holds datagrams back from now on.
        let conn = Conn {
            state: SYN_SENT,
            tcp_port: flow.tcp_port.to_be_bytes(),
            pad: 0,
            snd_nxt: isn.wrapping_add(1),
            rcv_nxt: 0,
            punts: 0,
        };
        self.try_io(|t| t.kernel.set_conn(&key, &conn));
        let flow = self.flows.get_mut(&key).expect("a flow");
        match reserved {
            Ok(tcp_port) => {
                let udp_port = flow.udp_port;
                self.try_io(|t| t.deliver(tcp_port, Some(udp_port)));
                self.syn(key, now);
            }
            Err(e) => {
                // Tried again on the next tick.
                warn!("{remote}: no port to connect from: {e}");
                flow.sent = now;
                flow.syns = SYN_TRIES;
            }
        }
    }

    fn syn(&mut self, key: Key, now: Instant) {
        let flow = self.flows.get_mut(&key).expect("a flow");
        flow.syns += 1;
        flow.sent = now;
        let syn = flow.segment(flow.isn, 0, SYN);
        self.send(&syn);
    }

    fn send(&mut self, segment: &Segment) {
        self.send_with(segment, &[]);
    }

    fn send_with(&mut self, segment: &Segment, payload: &[u8]) {
        if let Err(e) = self.kernel.send(segment, payload) {
            debug!("{}: {e}", segment.dst);
        }
    }

    /// Runs `f`, and says what failed: the maps refuse only when full or out of memory,
    /// which leaves connections to time out and try again.
    fn try_io(&mut self, f: impl FnOnce(&mut Self) -> io::Result<()>) {
        if let Err(e) = f(self) {
            warn!("kernel: {e}");
        }
    }

    fn segment(&mut self, segment: &Segment, now: Instant) {
        let Some(&udp) = self.delivers.get(&segment.dst.port()) else {
            return;
        };
        let key = key(udp, segment.src);
        let Some(flow) = self.flows.get_mut(&key) else {
            if self
                .config
                .listen
                .iter()
                .any(|&(tcp, _)| tcp == segment.dst.port())
            {
                self.stranger(segment, udp, now);
            }
            return;
        };
        if flow.tcp_port != segment.dst.port() {
            return;
        }
        let ends = segment.flags & (RST | FIN) != 0;
        // At the sequence number next expected only, which anyone but the peer would
        // have to guess (RFC 5961, and see `prog::WINDOW`).
        if ends && flow.state == State::Established {
            let next = self
                .kernel
                .conn(&key)
                .ok()
                .flatten()
                .map(|conn| conn.rcv_nxt);
            if next != Some(segment.seq) {
                return debug!("{}: end out of sequence, ignored", flow.remote);
            }
        }
        match (flow.role, flow.state) {
            (Role::Client, State::SynSent) => {
                if segment.has(SYN | ACK) && segment.ack == flow.isn.wrapping_add(1) {
                    self.established(key, segment.seq.wrapping_add(1), now);
                } else if segment.has(RST) {
                    debug!("{}: refused", flow.remote);
                }
            }
            (Role::Client, State::Established) => {
                flow.heard = now;
                if ends {
                    info!("{}: closed by the server, connecting again", flow.remote);
                    self.connect(key, now);
                } else if segment.has(SYN | ACK) {
                    // Ours was lost.
                    let ack =
                        flow.segment(flow.isn.wrapping_add(1), segment.seq.wrapping_add(1), ACK);
                    self.send(&ack);
                } else {
                    // The server knows of the connection.
                    self.replay(key);
                }
            }
            (Role::Server, _) => {
                flow.heard = now;
                if ends {
                    info!("{}: closed by the client", flow.remote);
                    self.forget(key);
                } else if segment.is_bare_ack() || segment.flags & (SYN | ACK) == SYN {
                    // Probes, and acknowledgments: both get the latest numbers back. So
                    // do SYNs, as TCP's challenge ACK, which a client starting over from
                    // the same port does not take: it tries from another one.
                    self.answer(key);
                }
            }
        }
    }

    /// The client's handshake completes. The datagrams kept meanwhile get their
    /// sequence numbers, before those egress gives the next ones.
    fn established(&mut self, key: Key, rcv: u32, now: Instant) {
        let flow = self.flows.get_mut(&key).expect("a flow");
        let snd = flow.isn.wrapping_add(1);
        let kept: usize = flow.pending.iter().map(Vec::len).sum();
        flow.replay = snd;
        flow.state = State::Established;
        let next = snd.wrapping_add(kept as u32);
        (flow.heard, flow.active, flow.snd, flow.rcv) = (now, now, next, rcv);
        info!(
            "{}: connected from port {}, in {} ms",
            flow.remote,
            flow.tcp_port,
            (now - flow.since).as_millis()
        );
        flow.since = now;
        let ack = flow.segment(snd, rcv, ACK);
        let conn = Conn {
            state: ESTABLISHED,
            tcp_port: flow.tcp_port.to_be_bytes(),
            pad: 0,
            snd_nxt: next,
            rcv_nxt: rcv,
            punts: 0,
        };
        self.try_io(|t| t.kernel.set_conn(&key, &conn));
        self.send(&ack);
    }

    /// Sends the datagrams kept while the connection opened: sent sooner, they could
    /// reach the server before it knows of the connection.
    fn replay(&mut self, key: Key) {
        if self.flows[&key].pending.is_empty() {
            return;
        }
        let rcv = match self.kernel.conn(&key) {
            Ok(Some(conn)) => conn.rcv_nxt,
            _ => return,
        };
        let flow = self.flows.get_mut(&key).expect("a flow");
        let pending = std::mem::take(&mut flow.pending);
        let mut seq = flow.replay;
        let segments: Vec<_> = (pending.iter())
            .map(|payload| {
                let segment = Segment {
                    len: payload.len(),
                    ..flow.segment(seq, rcv, ACK | PSH)
                };
                seq = seq.wrapping_add(payload.len() as u32);
                segment
            })
            .collect();
        for (segment, payload) in segments.iter().zip(&pending) {
            self.send_with(segment, payload);
        }
    }

    fn epoch(&self, now: Instant) -> u64 {
        (now - self.start).as_secs() / COOKIE_PERIOD
    }

    fn cookie(&self, segment: &Segment, epoch: u64) -> u32 {
        self.cookies.hash_one((segment.src, segment.dst, epoch)) as u32
    }

    /// Whether an answer may go to `to`, counted if so. Sources are kept from their
    /// first answer, so that no more come a second than answers.
    fn may_answer(&mut self, to: IpAddr, now: Instant) -> bool {
        if self.answers.left(now) < 1.0 {
            return false;
        }
        let source = self.source(to, now);
        if source.answers.left(now) < 1.0 {
            return false;
        }
        source.answers.tokens -= 1.0;
        self.answers.tokens -= 1.0;
        true
    }

    /// Counts a connection from `ip`, unless its source has as many as it may.
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        let source = self.source(ip, now);
        if source.conns == SOURCE_CONNS {
            debug!("{ip}: refused, its source has {SOURCE_CONNS} connections already");
            return false;
        }
        source.conns += 1;
        true
    }

    fn source(&mut self, ip: IpAddr, now: Instant) -> &mut Source {
        (self.sources.entry(source_of(ip))).or_insert_with(|| Source {
            answers: Bucket::new(SOURCE_ANSWERS, now),
            conns: 0,
        })
    }

    /// A segment to a listening port, of no connection: a SYN gets a SYN-ACK whose
    /// sequence number is a cookie, an acknowledgment of a valid cookie opens the
    /// connection, anything else gets the reset of a closed port.
    fn stranger(&mut self, segment: &Segment, udp: u16, now: Instant) {
        let epoch = self.epoch(now);
        let flags = segment.flags & (SYN | ACK | RST | FIN);
        let reply = |seq, ack, flags| Segment {
            src: segment.dst,
            dst: segment.src,
            seq,
            ack,
            flags,
            len: 0,
        };
        let from = segment.src.ip();
        if flags == SYN {
            if self.may_answer(from, now) {
                let cookie = self.cookie(segment, epoch);
                self.send(&reply(cookie, segment.seq.wrapping_add(1), SYN | ACK));
            }
            return;
        }
        let isn = segment.ack.wrapping_sub(1);
        let valid = isn == self.cookie(segment, epoch)
            || (epoch > 0 && isn == self.cookie(segment, epoch - 1));
        if flags == ACK && valid && self.admit(from, now) {
            let key = key(udp, segment.src);
            let mut flow = Flow::new(Role::Server, segment.src, segment.dst.ip(), udp, now);
            flow.state = State::Established;
            flow.tcp_port = segment.dst.port();
            flow.snd = segment.ack;
            flow.rcv = segment.seq.wrapping_add(segment.len as u32);
            let conn = Conn {
                state: ESTABLISHED,
                tcp_port: flow.tcp_port.to_be_bytes(),
                pad: 0,
                snd_nxt: flow.snd,
                rcv_nxt: flow.rcv,
                punts: 0,
            };
            info!("{}: connected to port {}", segment.src, flow.tcp_port);
            // Tells the client it can send what it kept meanwhile.
            let ack = flow.segment(flow.snd, flow.rcv, ACK);
            self.flows.insert(key, flow);
            self.try_io(|t| t.kernel.set_conn(&key, &conn));
            self.send(&ack);
        } else if flags & RST == 0 && self.may_answer(from, now) {
            let rst = if flags & ACK == 0 {
                let len = segment.len as u32 + u32::from(flags & (SYN | FIN) != 0);
                reply(0, segment.seq.wrapping_add(len), RST | ACK)
            } else {
                reply(segment.ack, 0, RST)
            };
            self.send(&rst);
        }
    }

    /// Answers a bare acknowledgment with the connection's latest numbers.
    fn answer(&mut self, key: Key) {
        let Ok(Some(conn)) = self.kernel.conn(&key) else {
            return;
        };
        let flow = &self.flows[&key];
        let ack = flow.segment(conn.snd_nxt, conn.rcv_nxt, ACK);
        self.send(&ack);
    }

    fn forget(&mut self, key: Key) {
        let Some(flow) = self.flows.remove(&key) else {
            return;
        };
        self.try_io(|t| t.kernel.remove_conn(&key));
        if flow.role == Role::Client && flow.tcp_port != 0 {
            self.kernel.release(flow.tcp_port);
            self.try_io(|t| t.deliver(flow.tcp_port, None));
        }
        if flow.role == Role::Server {
            let source = self.sources.get_mut(&source_of(flow.remote.ip()));
            source.expect("a source").conns -= 1;
        }
    }

    /// Resets an established connection's peer, so that it does not wait for it.
    fn reset(&mut self, key: Key) {
        let Some(flow) = self.flows.get(&key) else {
            return;
        };
        if flow.state == State::Established {
            let rst = flow.segment(flow.snd, flow.rcv, RST | ACK);
            self.send(&rst);
        }
    }

    /// Retries handshakes, probes silent connections, and gives up on dead ones.
    pub fn tick(&mut self, now: Instant) {
        let keys: Vec<Key> = self.flows.keys().copied().collect();
        for key in keys {
            self.tick_flow(key, now);
        }
        // Sources with no connection and all their answers are as good as unknown.
        (self.sources)
            .retain(|_, source| source.conns > 0 || source.answers.left(now) < SOURCE_ANSWERS);
    }

    fn tick_flow(&mut self, key: Key, now: Instant) {
        let Config {
            keepalive,
            timeout,
            idle,
            ..
        } = self.config;
        let flow = self.flows.get_mut(&key).expect("a flow");
        if flow.state == State::SynSent {
            if now - flow.active >= idle {
                info!(
                    "{}: no datagrams for {} s, giving up",
                    flow.remote,
                    idle.as_secs()
                );
                self.forget(key);
            } else if now - flow.sent >= SYN_INTERVAL {
                if flow.syns >= SYN_TRIES {
                    debug!("{}: no answer, trying from another port", flow.remote);
                    self.connect(key, now);
                } else {
                    self.syn(key, now);
                }
            }
            return;
        }

        let conn = match self.kernel.conn(&key) {
            Ok(Some(conn)) => conn,
            Ok(None) => return self.forget(key),
            Err(e) => return warn!("kernel: {e}"),
        };
        let flow = self.flows.get_mut(&key).expect("a flow");
        let received = conn.rcv_nxt != flow.rcv;
        let sent = conn.snd_nxt != flow.snd;
        flow.down += u64::from(conn.rcv_nxt.wrapping_sub(flow.rcv));
        flow.up += u64::from(conn.snd_nxt.wrapping_sub(flow.snd));
        (flow.rcv, flow.snd) = (conn.rcv_nxt, conn.snd_nxt);
        if received {
            flow.heard = now;
        }
        if sent {
            flow.active = now;
        }
        let silence = now - flow.heard;
        if silence >= timeout {
            info!(
                "{}: nothing heard for {} s, {}",
                flow.remote,
                silence.as_secs(),
                if flow.role == Role::Client {
                    "connecting again"
                } else {
                    "forgetting it"
                }
            );
            self.reset(key);
            match self.flows[&key].role {
                Role::Client => self.connect(key, now),
                Role::Server => self.forget(key),
            }
            return;
        }
        if flow.role == Role::Client && now - flow.active >= idle {
            info!(
                "{}: no datagrams for {} s, closing",
                flow.remote,
                idle.as_secs()
            );
            self.reset(key);
            return self.forget(key);
        }
        if !flow.pending.is_empty() && now - flow.since >= SYN_INTERVAL {
            // The server never said it knew of the connection: as good a time as any.
            return self.replay(key);
        }
        let segment = if flow.role == Role::Client && silence >= keepalive {
            // A keepalive probe, as TCP's: one byte before what is next.
            (now - flow.sent >= keepalive)
                .then(|| flow.segment(flow.snd.wrapping_sub(1), flow.rcv, ACK))
        } else {
            // Middleboxes tracking windows want to see acknowledgments now and then.
            (received && !sent).then(|| flow.segment(flow.snd, flow.rcv, ACK))
        };
        if let Some(segment) = segment {
            flow.sent = now;
            self.send(&segment);
        }
    }

    /// Logs each connection's traffic since the last report, `period` ago.
    pub fn report(&mut self, period: Duration) {
        for flow in self.flows.values_mut() {
            let rate = |bytes: u64| bytes * 8 / 1000 / period.as_secs().max(1);
            let (up, down) = (rate(flow.up), rate(flow.down));
            (flow.up, flow.down) = (0, 0);
            if up != 0 || down != 0 {
                info!(
                    "{} (UDP port {}): {up} kbit/s up, {down} kbit/s down",
                    flow.remote, flow.udp_port
                );
            }
        }
    }

    /// Resets every connection, so that peers do not wait for them.
    pub fn shutdown(&mut self) {
        let keys: Vec<Key> = self.flows.keys().copied().collect();
        for key in keys {
            if let Ok(Some(conn)) = self.kernel.conn(&key) {
                let flow = self.flows.get_mut(&key).expect("a flow");
                (flow.snd, flow.rcv) = (conn.snd_nxt, conn.rcv_nxt);
            }
            self.reset(key);
            self.forget(key);
        }
    }

    #[cfg(test)]
    fn kernel(&mut self) -> &mut K {
        &mut self.kernel
    }
}

#[cfg(test)]
mod tests;
