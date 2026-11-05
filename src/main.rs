//! rustytun: carries UDP over fake TCP connections, as phantun does, but rewrites the
//! packets in the kernel with eBPF instead of moving them through userspace.

#[macro_use]
mod log;
mod bpf;
mod net;
mod packet;
mod routes;
mod tunnel;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::process::ExitCode;
use std::ptr;
use std::time::{Duration, Instant};

use bpf::prog::{self, Client, Conn, Key, Stat};
use bpf::ringbuf::RingBuf;
use bpf::{Counters, Map, Program};
use packet::Segment;
use tunnel::{Config, Kernel, Tunnel};

const USAGE: &str = "\
usage: rustytun [--listen TCP:UDP]... [--remote HOST:PORT]... [options]

  --listen TCP:UDP   accept connections on TCP port TCP, for local UDP port UDP
  --remote HOST:PORT carry datagrams sent to HOST:PORT over connections to it
  --remote-file PATH as --remote, for each HOST:PORT of the lines of PATH
  --interface NAME   interface to work on, those of the main table's default routes if none
  --keepalive SECS   silence after which clients probe their server, 5 by default
  --timeout SECS     silence after which a connection is given up, 15 by default
  --idle SECS        time without datagrams after which clients close, 180 by default
  --per-source N     connections a server keeps from an address or IPv6 /64, 8 by default
  --mark MARK        firewall mark of the segments rustytun sends itself, 0 by default
  --offload-checksum leave segments' checksums to the card, which only some get right";

/// Connections at most, all of them together.
const CONNS: u32 = 4096;
const REMOTES: u32 = 256;
const EVENTS: u32 = 256 * 1024;
const HANDSHAKES: u32 = 64 * 1024;
const REPORT: Duration = Duration::from_secs(60);
/// How often the interfaces are checked for having been replaced.
const RECHECK: Duration = Duration::from_secs(5);
// What epoll says is ready.
const EVENTS_READY: u64 = 0;
const SIGNAL: u64 = 1;
const TICK: u64 = 2;
const HANDSHAKES_READY: u64 = 3;

struct Args {
    config: Config,
    interfaces: Vec<String>,
    mark: u32,
    offload: bool,
}

fn parse() -> Result<Args, String> {
    let mut config = Config {
        listen: Vec::new(),
        remotes: Vec::new(),
        keepalive: Duration::from_secs(5),
        timeout: Duration::from_secs(15),
        idle: Duration::from_secs(180),
        per_source: 8,
    };
    let (mut interfaces, mut mark, mut offload) = (Vec::new(), 0, false);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            return Err(String::new());
        }
        // Read only by the options that take one: an unknown option is told as such.
        let mut value = || args.next().ok_or_else(|| format!("{arg} needs a value"));
        let invalid = |value: &str| format!("invalid {arg}: {value}");
        let secs = |value: &str| {
            value
                .parse()
                .ok()
                .filter(|&secs| secs > 0)
                .map(Duration::from_secs)
                .ok_or_else(|| invalid(value))
        };
        match arg.as_str() {
            "--listen" => {
                let value = value()?;
                let (tcp, udp) = value.split_once(':').ok_or_else(|| invalid(&value))?;
                let ports = (tcp.parse(), udp.parse());
                let (Ok(tcp), Ok(udp)) = ports else {
                    return Err(invalid(&value));
                };
                config.listen.push((tcp, udp));
            }
            "--remote" => config.remotes.extend(resolve(&value()?)?),
            "--remote-file" => {
                let value = value()?;
                let text = std::fs::read_to_string(&value).map_err(|e| format!("{value}: {e}"))?;
                for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
                    config
                        .remotes
                        .extend(resolve(line).map_err(|e| format!("{value}: {e}"))?);
                }
            }
            "--interface" => interfaces.push(value()?),
            "--keepalive" => config.keepalive = secs(&value()?)?,
            "--timeout" => config.timeout = secs(&value()?)?,
            "--idle" => config.idle = secs(&value()?)?,
            "--per-source" => {
                let value = value()?;
                let per_source = value.parse().ok().filter(|&n| n > 0);
                config.per_source = per_source.ok_or_else(|| invalid(&value))?;
            }
            "--mark" => {
                let value = value()?;
                mark = value.parse().map_err(|_| invalid(&value))?;
            }
            "--offload-checksum" => offload = true,
            _ => return Err(format!("unknown option {arg}")),
        }
    }
    if config.listen.is_empty() && config.remotes.is_empty() {
        return Err("nothing to do: give --listen or remotes".into());
    }
    let mut tcp: Vec<u16> = config.listen.iter().map(|&(tcp, _)| tcp).collect();
    tcp.sort_unstable();
    if tcp.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("a TCP port is listened on twice".into());
    }
    if config.keepalive >= config.timeout {
        return Err("--keepalive must be shorter than --timeout".into());
    }
    Ok(Args {
        config,
        interfaces,
        mark,
        offload,
    })
}

fn resolve(remote: &str) -> Result<Vec<SocketAddr>, String> {
    remote
        .to_socket_addrs()
        .map(Iterator::collect)
        .map_err(|e| format!("{remote}: {e}"))
}

/// The maps, and what else connections need from the system.
struct System {
    ports: Map<u32, u32>,
    conns: Map<Key, Conn>,
    clients: Map<u32, Client>,
    remotes: Map<Key, u8>,
    raw: net::Raw,
    reserved: HashMap<u16, OwnedFd>,
    mark: u32,
}

impl Kernel for System {
    fn conn(&self, key: &Key) -> io::Result<Option<Conn>> {
        self.conns.get(key)
    }

    fn set_conn(&mut self, key: &Key, conn: &Conn) -> io::Result<()> {
        self.conns.insert(key, conn)
    }

    fn remove_conn(&mut self, key: &Key) -> io::Result<()> {
        match self.conns.remove(key) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    fn client(&self, slot: u32) -> io::Result<Option<Client>> {
        self.clients.get(&slot)
    }

    fn set_client(&mut self, slot: u32, client: &Client) -> io::Result<()> {
        self.clients.insert(&slot, client)
    }

    fn set_port(&mut self, port: u16, value: u32) -> io::Result<()> {
        self.ports.insert(&u32::from(port), &value)
    }

    fn add_remote(&mut self, key: &Key) -> io::Result<()> {
        self.remotes.insert(key, &1u8)
    }

    fn reserve(&mut self, local: IpAddr) -> io::Result<u16> {
        let (fd, port) = net::reserve_except(local, |port| self.reserved.contains_key(&port))?;
        self.reserved.insert(port, fd);
        Ok(port)
    }

    fn release(&mut self, port: u16) {
        self.reserved.remove(&port);
    }

    fn source_for(&self, to: SocketAddr) -> io::Result<IpAddr> {
        net::source_for(to, self.mark)
    }

    fn send(&mut self, segment: &Segment, payload: &[u8]) -> io::Result<()> {
        // Only SYNs say the largest segment the path takes.
        let mtu = if segment.has(packet::SYN) {
            net::path_mtu(segment.dst, self.mark)?
        } else {
            0
        };
        self.raw
            .send(&packet::build(segment, payload, mtu), segment.dst.ip())
    }

    fn random(&mut self) -> u32 {
        let mut value = 0u32;
        // SAFETY: `value` is valid for its 4 bytes. getrandom(2) cannot fail for so
        // few bytes once the pool is initialized, which it is after boot.
        unsafe { libc::getrandom(ptr::from_mut(&mut value).cast(), 4, 0) };
        value
    }
}

/// The programs on one interface, until the links close.
struct Attached {
    name: String,
    index: u32,
    mtu: u32,
    _links: [OwnedFd; 2],
}

fn attach(name: &str, maps: &prog::Maps, offload: bool) -> io::Result<Attached> {
    let with_name = |e: io::Error| io::Error::new(e.kind(), format!("{name}: {e}"));
    let (index, mtu) = (net::interface(name)?, net::mtu(name).map_err(with_name)?);
    let egress = Program::load("rustytun_out", &prog::egress(maps, mtu, offload))?;
    let ingress = Program::load("rustytun_in", &prog::ingress(maps, mtu))?;
    Ok(Attached {
        name: name.to_owned(),
        index,
        mtu,
        _links: [
            egress.attach(index, bpf::TCX_EGRESS).map_err(with_name)?,
            ingress.attach(index, bpf::TCX_INGRESS).map_err(with_name)?,
        ],
    })
}

/// Reads each anomaly's counter, and says what its growth means.
struct Anomalies {
    stats: Counters,
    seen: Vec<u64>,
}

impl Anomalies {
    fn check(&mut self) {
        for (stat, meaning) in [
            (
                Stat::EventsLost,
                "events lost, userspace too slow to read them",
            ),
            (
                Stat::Segmented,
                "datagrams dropped, sent with UDP segmentation offload",
            ),
            (
                Stat::TooBig,
                "datagrams dropped, too large for the interface's MTU once 12 bytes larger: lower the tunnel's MTU",
            ),
            (
                Stat::Unsupported,
                "datagrams dropped, empty or without a checksum",
            ),
            (Stat::Merged, "segments dropped, merged by receive offload"),
            (Stat::Failed, "packets the kernel could not resize"),
            (
                Stat::TooManySegments,
                "segments dropped, past what a connection sends userspace a second",
            ),
            (
                Stat::TooManyHandshakes,
                "handshakes dropped, past what a source completes a second",
            ),
        ] {
            let index = stat as usize;
            let Ok(count) = self.stats.counter(index as u32) else {
                continue;
            };
            if count > self.seen[index] {
                warn!("{} {meaning}", count - self.seen[index]);
                self.seen[index] = count;
            }
        }
    }
}

fn epoll_add(epoll: &OwnedFd, fd: i32, token: u64) -> io::Result<()> {
    let mut event = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: token,
    };
    // SAFETY: `event` is valid for the call.
    if unsafe { libc::epoll_ctl(epoll.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &raw mut event) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn owned(fd: i32) -> io::Result<OwnedFd> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a descriptor the kernel just made.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// SIGINT and SIGTERM, blocked and read from a descriptor.
fn signals() -> io::Result<OwnedFd> {
    // SAFETY: a set initialized by sigemptyset before use.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        libc::sigaddset(&raw mut set, libc::SIGTERM);
        libc::sigprocmask(libc::SIG_BLOCK, &raw const set, ptr::null_mut());
        owned(libc::signalfd(-1, &raw const set, libc::SFD_CLOEXEC))
    }
}

/// The key of the SYN cookies, new at each start.
fn cookie_key() -> io::Result<[u64; 2]> {
    let mut key = [0u64; 2];
    // SAFETY: `key` is valid for its 16 bytes.
    let read = unsafe { libc::getrandom(key.as_mut_ptr().cast(), 16, 0) };
    if read != 16 {
        return Err(io::Error::last_os_error());
    }
    Ok(key)
}

/// A descriptor readable every second.
fn ticker() -> io::Result<OwnedFd> {
    // SAFETY: no pointers.
    let fd = owned(unsafe { libc::timerfd_create(libc::CLOCK_MONOTONIC, libc::TFD_CLOEXEC) })?;
    let second = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    let spec = libc::itimerspec {
        it_interval: second,
        it_value: second,
    };
    // SAFETY: `spec` is valid for the call.
    if unsafe { libc::timerfd_settime(fd.as_raw_fd(), 0, &raw const spec, ptr::null_mut()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Acknowledges the ticker's expirations, a count of 8 bytes.
fn acknowledge(ticker: &OwnedFd) {
    let mut expirations = 0u64;
    // SAFETY: `expirations` holds the 8 bytes read; on failure, the next tick reads them.
    unsafe {
        libc::read(
            ticker.as_raw_fd(),
            ptr::from_mut(&mut expirations).cast(),
            8,
        )
    };
}

#[allow(clippy::too_many_lines)]
fn run(args: Args) -> io::Result<()> {
    let ports = Map::<u32, u32>::array("rt_ports", 1 << 16)?;
    let conns = Map::<Key, Conn>::hash("rt_conns", CONNS)?;
    let clients = Map::<u32, Client>::array("rt_clients", prog::CLIENTS)?;
    let remotes = Map::<Key, u8>::hash("rt_remotes", REMOTES)?;
    let events = RingBuf::new("rt_events", EVENTS)?;
    let handshakes = RingBuf::new("rt_handshakes", HANDSHAKES)?;
    let secret = Map::<u32, [u64; 2]>::array("rt_secret", 1)?;
    secret.insert(&0u32, &cookie_key()?)?;
    let sources = Map::<[u8; 16], [u32; 2]>::lru("rt_sources", CONNS)?;
    let stats = Counters::new("rt_stats", prog::STATS)?;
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

    // The listening ports stay ours: no other socket of the host takes them.
    let mut listening = Vec::new();
    for &(tcp, _) in &args.config.listen {
        let any = SocketAddr::new(IpAddr::from([0u16; 8]), tcp);
        let reserved =
            net::reserve(any).or_else(|_| net::reserve(SocketAddr::new([0; 4].into(), tcp)));
        listening
            .push(reserved.map_err(|e| io::Error::new(e.kind(), format!("TCP port {tcp}: {e}")))?);
    }

    let system = System {
        ports,
        conns,
        clients,
        remotes,
        raw: net::Raw::new(args.mark)?,
        reserved: HashMap::new(),
        mark: args.mark,
    };
    let (listen, remotes) = (args.config.listen.clone(), args.config.remotes.clone());
    let mut tunnel = Tunnel::new(system, args.config)?;
    let interfaces = if args.interfaces.is_empty() {
        let found = routes::default_interfaces()
            .map_err(|e| io::Error::new(e.kind(), format!("default routes: {e}")))?;
        if found.is_empty() {
            return Err(io::Error::other(
                "no default route in the main table: give --interface",
            ));
        }
        found
    } else {
        args.interfaces
    };
    let mut attached = (interfaces.iter())
        .map(|name| attach(name, &maps, args.offload))
        .collect::<io::Result<Vec<_>>>()?;
    for (tcp, udp) in listen {
        info!("listening on TCP port {tcp}, for UDP port {udp}");
    }
    for remote in remotes {
        info!("carrying datagrams to {remote}");
    }
    info!("on {}", interfaces.join(", "));

    let mut anomalies = Anomalies {
        stats,
        seen: vec![0; prog::STATS as usize],
    };
    // SAFETY: no pointers.
    let epoll = owned(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
    let (signals, ticker) = (signals()?, ticker()?);
    epoll_add(&epoll, events.fd(), EVENTS_READY)?;
    epoll_add(&epoll, handshakes.fd(), HANDSHAKES_READY)?;
    epoll_add(&epoll, signals.as_raw_fd(), SIGNAL)?;
    epoll_add(&epoll, ticker.as_raw_fd(), TICK)?;
    let (mut reported, mut rechecked) = (Instant::now(), Instant::now());
    let mut ready = [libc::epoll_event { events: 0, u64: 0 }; 4];
    loop {
        // SAFETY: `ready` is valid for its length.
        let n = unsafe {
            libc::epoll_wait(
                epoll.as_raw_fd(),
                ready.as_mut_ptr(),
                ready.len() as i32,
                -1,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let now = Instant::now();
        let read = |ring: &RingBuf, tunnel: &mut Tunnel<System>| {
            ring.drain(|record| {
                if record.len() >= 8 {
                    let kind = u32::from_ne_bytes(record[..4].try_into().expect("4 bytes"));
                    let len = u32::from_ne_bytes(record[4..8].try_into().expect("4 bytes"));
                    let data = &record[8..];
                    tunnel.event(kind, &data[..(len as usize).min(data.len())], now);
                }
            });
        };
        for event in &ready[..n as usize] {
            match event.u64 {
                // Handshakes first, however many the other events.
                EVENTS_READY | HANDSHAKES_READY => {
                    read(&handshakes, &mut tunnel);
                    read(&events, &mut tunnel);
                }
                SIGNAL => {
                    info!("stopping");
                    // The programs first, which would answer the SYNs the resets bring
                    // for a daemon that is gone.
                    drop(attached);
                    tunnel.shutdown();
                    return Ok(());
                }
                _ => {
                    acknowledge(&ticker);
                    tunnel.tick(now);
                    if now - reported >= REPORT {
                        tunnel.report(now - reported);
                        anomalies.check();
                        reported = now;
                    }
                    if now - rechecked >= RECHECK {
                        rechecked = now;
                        recheck(&mut attached, &maps, args.offload);
                    }
                }
            }
        }
    }
}

/// Attaches the programs again to interfaces replaced since, as a new interface of
/// the same name has none, and to those whose MTU changed.
fn recheck(attached: &mut [Attached], maps: &prog::Maps, offload: bool) {
    for slot in attached {
        let (Ok(index), Ok(mtu)) = (net::interface(&slot.name), net::mtu(&slot.name)) else {
            continue;
        };
        if (index, mtu) == (slot.index, slot.mtu) {
            continue;
        }
        match attach(&slot.name.clone(), maps, offload) {
            Ok(new) => {
                info!("{}: changed, programs attached again", slot.name);
                *slot = new;
            }
            Err(e) => warn!("{e}"),
        }
    }
}

fn main() -> ExitCode {
    log::init();
    let args = match parse() {
        Ok(args) => args,
        Err(e) if e.is_empty() => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Err(e) => {
            eprintln!("{e}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
