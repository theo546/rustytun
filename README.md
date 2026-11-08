# rustytun

UDP over fake TCP connections, for links where UDP fares badly, as
[phantun](https://github.com/dndx/phantun) does, but the packets never leave the
kernel: eBPF programs rewrite datagrams into TCP segments as they leave the host, and
segments back into datagrams as they arrive, before the network stack sees them.
WireGuard over rustytun runs as fast as WireGuard alone, but for 5 to 10 % when the
CPU that sends its packets is full.

```
WireGuard ── UDP ──► [egress: UDP → TCP] ══ fake TCP ══ NAT ══► [ingress: TCP → UDP] ── UDP ──► WireGuard
   client                                                                                server
```

- IPv4 and IPv6, any number of servers and clients; one daemon per host serves both
  roles.
- Connections look like TCP to the middleboxes on the way: three-way handshake, SYNs
  with the options of Linux's but timestamps, sequence and acknowledgment numbers that
  track what was sent, window scaling, valid checksums. Home routers that track TCP
  windows and drop what they find invalid let them through.
- Keepalives: a client probes a silent server, each second until answered, and
  connects again from a new port when it stays silent, when it resets the connection,
  or when it restarts. Servers forget silent clients.
- Datagrams sent while a connection opens are sent once it is open: WireGuard's
  handshake does not wait for its own retry.
- No TUN interface, no routes, no NAT rules to set up: WireGuard's endpoint is the
  server itself.
- One static binary of about 600 KB, `libc` as only dependency.

## How it works

The daemon loads two programs on the host's interfaces, at traffic control's egress
and ingress hooks (tcx), and fills the maps they read:

- **Egress**: a UDP datagram of an established connection gets 12 bytes of room after
  its IP header, as a tunnel's outer header would, and its 8-byte UDP header becomes a
  20-byte TCP header: ACK and PSH, the connection's next sequence number, taken
  atomically, and the last one received as acknowledgment. Only headers move, never
  the payload. PSH keeps receive offloads from merging segments, which could not be
  split back into datagrams.
- **Ingress**: a data segment of an established connection loses the first 12 bytes of
  its TCP header, whose last 8 become the UDP header, and its acknowledgment number
  advances. Its UDP checksum follows from the TCP one without reading the payload, so
  a segment damaged on the way becomes a datagram the kernel drops.
- **Segments of no connection** to a listening port get their answer from ingress, as
  from a TCP listening with SYN cookies: a SYN-ACK, or a reset. An acknowledgment of
  a cookie goes to the daemon, which opens the connection.
- **Everything else** of the tunnels, handshakes, keepalives and resets, goes to the
  daemon through a ring buffer and is dropped: the kernel's own TCP never sees it, so
  never resets a connection it knows nothing of. The daemon sends its segments through
  raw sockets.

The programs find connections in a hash table, by the local UDP port and the remote
address and port. A client's, once established, moves to an array, to the slot of its
UDP port, where they find it without hashing the key, which they only check. That
saves about a fifth of what they spend on a packet: 95 ns of a datagram's 435, 60 of
a segment's 300, on the client VM of the performance section. A server's connections
stay in the table, and so do a client's others from the same port.

Checksums: WireGuard leaves its UDP checksum to the network card
(`CHECKSUM_PARTIAL`), which sums from where the UDP header started, now 12 bytes
into the TCP header, and stores the result 6 bytes further, in the urgent pointer,
unused without the URG flag. Seeded with the sum of the pseudo-header and the 12 bytes
before, that field makes the segment's checksum right whatever the checksum field
holds. Datagrams whose checksum was computed in full get their checksum field set by
`bpf_l4_csum_replace`, which leaves the others alone: one call covers both cases. The
packet is also marked encapsulated, with its transport header at the TCP header, as
for a tunnel: drivers that compute checksums by themselves from that header (Realtek
`r8169`, Intel `i40e`, `ice`, Mellanox `mlx5`, ...) then leave it to the kernel's
generic path. That path computes it in software unless the card offloads the checksums
of encapsulated packets: on a Ryzen 9 5900X with a Realtek RTL8125, about 440 ns for a
segment of 1383 bytes, more than the egress program's own 290 ns. virtio's cards,
though told where to sum from and where to store, do not (Linux 6.12): on the client
VM of the performance section, about 160 ns for a segment of 1280 bytes, and 4 to 6 %
of what gets through on one vCPU. Unmarked, with `--offload-checksum`, rustytun kept up
with WireGuard alone there; its segments then leave the VM with their checksum still to
be computed, which a NAT of the hypervisor would break, or a host storing it elsewhere,
as the limits below say.

Servers answer SYNs with cookies and keep nothing until the handshake completes. The
cookie, the SYN-ACK's sequence number, is SipHash-2-4 of the addresses, the ports and
a period of about 69 s, under a key drawn at start, its lowest bit the period's
parity, which tells an acknowledgment's period from the one before. Floods of SYNs and
of segments of no connection never reach the daemon: the program answers each once,
as Linux's TCP would. Acknowledgments of cookies reach it through a buffer of their
own, 10 a second from one source, an IPv4 address or an IPv6 /64, which keeps 8
connections at most (`--per-source`), shared by the hosts behind one NAT: enough for 4
WireGuard links to a server, each opened again meanwhile. A connection hands the
daemon 8 segments a second that are not its data, which its probes and their answers
need. A source can neither starve the others of handshakes nor drown the daemon; it
takes 512 of them, with real addresses, to fill the 4096 connections of the table,
after which no other host connects until they go.

A reset or a FIN ends a connection only at the sequence number expected next, which
data moves only when it acknowledges what was sent, and a SYN gets a challenge ACK
(RFC 5961): ending a connection takes guessing both its numbers, not only its ports.

## Usage

```
rustytun [--listen TCP:UDP]... [--remote HOST:PORT]... [options]

  --listen TCP:UDP   accept connections on TCP port TCP, for local UDP port UDP
  --remote HOST:PORT carry datagrams sent to HOST:PORT over connections to it
  --remote-file PATH as --remote, for each HOST:PORT of the lines of PATH
  --interface NAME   interface to work on, those of the main table's default routes if none
  --keepalive SECS   silence after which clients probe their server, 5 by default
  --timeout SECS     silence after which a connection is given up, 15 by default
  --idle SECS        time without datagrams after which clients close, 180 by default
  --per-source N     connections a server keeps from an address or IPv6 /64, 8 by default
  --mark MARK        firewall mark of the segments rustytun sends itself, 0 by default
  --offload-checksum leave segments' checksums to the card, which only some get right
```

On a server whose WireGuard listens on UDP 51820, taking connections on TCP 1337:

```sh
rustytun --listen 1337:51820
```

Its firewall must let the clients' datagrams reach UDP 51820: segments become
datagrams before netfilter sees them, so TCP 1337 needs no rule there, but a firewall
in front of the host, such as a cloud provider's, must let it through.

On a client, WireGuard's endpoint is the server, at the TCP port:

```sh
rustytun --remote 203.0.113.7:1337
wg set wg0 peer <server key> endpoint 203.0.113.7:1337 persistent-keepalive 25
```

Every local UDP port sending to a remote gets its own connection, from its own TCP
port: several WireGuard interfaces can share a server.

**MTU.** Segments are 12 bytes larger than datagrams. Over IPv4, WireGuard's MTU can be
at most 1428 on a 1500-byte link, as with phantun; 1408 also fits IPv6. Datagrams too
large for the interface once segments are dropped, and the daemon says so.

**Checksum offload.** `--offload-checksum` leaves the segments' checksums to the card,
as WireGuard does its datagrams': on a virtio VM of one vCPU, 4 to 6 % more gets
through once that vCPU is full (see Checksums above). Only cards that sum from where
told and store where told get them right, and only if nothing rewrites the segments
before the hypervisor computes them, such as its NAT: the peer would then drop every
datagram, silently. Between Hetzner's x86 VMs it worked; between its arm64 ones
(Neoverse-N1, Helsinki), the host stored the sum 16 bytes past where it starts, where
a TCP header's would be, in WireGuard's counter, and nothing got through. After
turning it on, check that the link still carries traffic and that
`nstat -az UdpInCsumErrors` on the peer does not grow.

**Requirements.** Linux 6.6 or later, for tcx. Ethernet interfaces. `CAP_BPF`,
`CAP_NET_ADMIN` and `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` to listen below 1024.

**Limits.**

- rustytun must work where packets leave the host, after the host's own NAT if any.
  Started inside a network namespace (a container) that the host masquerades, its
  segments would reach the host's NAT with their checksum still to be computed, in a
  way that NAT does not expect: run it on the host instead, which carries the
  container's datagrams like any other, or turn checksum offload off on the interface
  it works on (`ethtool -K eth0 tx off`), so that the kernel computes the checksum
  before the NAT, in software.
- Datagrams sent with UDP segmentation offload (`UDP_SEGMENT`), IPv4 datagrams without
  a checksum, empty datagrams, fragments, IPv4 options and IPv6 extension headers are
  not carried. WireGuard sends none of these.
- Segments carry no options beyond the SYN's: middleboxes that strip or require TCP
  timestamps are not handled.

### Logs

Logs go to stderr; `RUSTYTUN_LOG=error|warn|info|debug` sets the level (`info` by
default). Under systemd, levels are passed to the journal. Every minute, each
connection that carried anything says how much, and counters of dropped packets that
grew say why.

```
203.0.113.7:1337: connecting, for UDP port 51820
203.0.113.7:1337: connected from port 41755, in 8 ms
203.0.113.7:1337 (UDP port 51820): 4310 kbit/s up, 21780 kbit/s down
203.0.113.7:1337: nothing heard for 15 s, connecting again
```

## Running

### NixOS

```nix
{
  inputs.rustytun.url = "git+https://gitea.theo546.cloud/docker/rustytun.git";
  inputs.rustytun.inputs.nixpkgs.follows = "nixpkgs";

  outputs = { nixpkgs, rustytun, ... }: {
    nixosConfigurations.edge = nixpkgs.lib.nixosSystem {
      modules = [
        rustytun.nixosModules.default
        {
          services.rustytun = {
            enable = true;
            listen = [ { port = 1337; udpPort = 51820; } ];
            openFirewall = true;
          };
        }
      ];
    };
  };
}
```

A client sets `remotes = [ "203.0.113.7:1337" ];` instead, or `remoteFiles` to keep
the addresses out of the Nix store: files of `host:port` lines, such as secrets,
loaded as credentials. The module runs the daemon with a dynamic user, the
capabilities above and a system call filter, and restarts it a second after it stops,
for as long as it takes: until a route, an interface or a remote file is there.
`openFirewall` opens the UDP ports of `listen`.

### Docker

```sh
docker build -t rustytun .
docker run -d --name rustytun --network host \
  --cap-add BPF --cap-add NET_ADMIN --cap-add NET_RAW rustytun --listen 1337:51820
```

## Performance

Between two Hetzner VMs with four vCPUs each (EPYC Genoa, 8 GB, Debian 13, Linux
6.12), 3 ms apart, with WireGuard (MTU 1408) alone, over phantun 0.8.1, over mimic
0.7.0 (Debian's, with its kernel module), and over rustytun; both hosts with 8 MB UDP
buffers, BBR and `fq_codel`. `iperf3` for 15 s through WireGuard, UDP sent as fast as
it goes, three rounds, Mbit/s:

| Link | TCP up | TCP down | UDP up, 1200 B | UDP down, 1200 B |
|---|---|---|---|---|
| WireGuard alone | 1043-1097 | 1974-2070 | 1214-1325 | 1408-1488 |
| WireGuard over phantun | 598-643 | 732-754 | 791-926 | 712-746 |
| WireGuard over mimic | 953-1026 | 1448-1501 | 1172-1217 | 975-1091 |
| WireGuard over rustytun | 1104-1135 | 1866-2041 | 1099-1210 | 1285-1353 |

WireGuard encrypts on every vCPU, but sends a peer's packets one after the other from
one, which also runs the egress program. rustytun keeps within the rounds' spread of
WireGuard alone in TCP. UDP sent as fast as it goes fills that vCPU, and what rustytun
adds there on a packet shows, the program's 280 to 350 ns and the checksum the kernel
then computes (see Checksums above): about 9 % less gets through, WireGuard dropping
what its queue for the peer cannot take, 4 to 11 % of UDP down against 1 to 3 % alone.
mimic keeps within 8 % but down, where it gets a quarter less through; phantun a third
to two thirds of it. TCP down varies most from one hour to the next: WireGuard alone
gave 1620 to 1674 Mbit/s in a later run; in another, UDP up got as much through over
rustytun as alone, 1248 to 1279 Mbit/s against 1253 to 1300, and 1189 to 1212 against
1245 to 1313 with the client on one vCPU. On two VMs of one shared vCPU each, which
WireGuard's encryption filled, rustytun kept within the rounds' spread of WireGuard
alone but for UDP down, about 5 % less.

At a fixed rate, the CPU each VM spends, kernel included, in % of its four vCPUs,
server then client: rustytun's is WireGuard alone's within a point, phantun's up to
four times as much.

| Load | WireGuard alone | over phantun | over mimic | over rustytun |
|---|---|---|---|---|
| TCP up, 300 Mbit/s | 8-9 %, 11 % | 26-30 %, 43-45 % | 9 %, 14-15 % | 8-9 %, 11-12 % |
| TCP down, 300 Mbit/s | 4-5 %, 17-18 % | 17-22 %, 48-53 % | 6-7 %, 20 % | 5 %, 17 % |
| UDP up, 300 B × 20 000/s | 9-10 %, 25-26 % | 19-22 %, 37-38 % | 10 %, 26-27 % | 10 %, 24-26 % |
| UDP down, 300 B × 20 000/s | 10 %, 22-24 % | 16 %, 41-48 % | 11-12 %, 23-25 % | 10-11 %, 22-23 % |

mimic runs only during its own measurements: its XDP program, native on these virtio
cards, turns their receive offloads off for the whole interface, which the other
links would pay for.

Between two Hetzner arm64 VMs with two vCPUs each (Neoverse-N1, 4 GB, Debian 13, Linux
6.12), 1 ms apart, the same way, but with every link's WireGuard peer sending from the
same vCPU. WireGuard sends a peer's packets from the CPU of the peer's rank among the
host's peers, modulo the CPUs online, and on these VMs that vCPU alone changed what
UDP sent as fast as it goes got through by 15 to 20 %, whatever the link: `setup.sh`
now gives the links the same one. The numbers above were measured with each link
sending from its own vCPU: the 9 % less they show over rustytun is to be measured
again. Mbit/s:

| Link | TCP up | TCP down | UDP up, 1200 B | UDP down, 1200 B |
|---|---|---|---|---|
| WireGuard alone | 1487-1513 | 1496-1528 | 1635-1660 | 1682-1691 |
| WireGuard over phantun | 525-567 | 555-591 | 537-580 | 484-493 |
| WireGuard over mimic | 1507-1571 | 1431-1455 | 1675-1697 | 1604-1687 |
| WireGuard over rustytun | 1487-1549 | 1484-1566 | 1582-1631 | 1635-1684 |

rustytun keeps within the rounds' spread of WireGuard alone in TCP, and gets 1 to 3 %
less through in UDP. Its programs cost less than on x86, 164 ns a datagram and 139 ns
a segment, and the checksum the kernel computes for its segments next to nothing:
WireGuard alone, its checksums computed the same way (`ethtool -K eth0 tx off`), spent
as many cycles a packet, within 0.5 %. At a fixed rate, rustytun's CPU is WireGuard
alone's within a point, and phantun's two to three times as much: TCP up at
300 Mbit/s, server then client, in % of the two vCPUs, 28 % and 18-19 % alone, 28 %
and 19 % over rustytun, 67-68 % and 53-54 % over phantun.

Recovery, a client pinging its server through WireGuard 5 times a second, two rounds:

| Event | Pings lost for |
|---|---|
| Server restarted | 1.2-2.1 s, until it was back |
| Link cut both ways for 30 s | 30.8-31.8 s: silence noticed after 15 s, connected again within 2 s of the link's return, its SYNs a second apart |

[`bench/`](bench) holds the scripts behind these numbers: `setup.sh` prepares the two
VMs, `compare.sh` and `recovery.sh` measure, `teardown.sh` cleans up.

Measured by hand on the same VMs: over IPv6, side by side with IPv4 through the same
rustytun, with packets of 1500 bytes once wrapped, throughput stayed within 14 % of
IPv4's, TCP and UDP both ways, while WireGuard alone's differed by up to 22 % between
the two; no checksum error, and the same recovery from a restarted server, 1.6 s, and
from a 20 s outage, 21.3 s.
With the client in a network namespace behind a NAT that tracks TCP windows and drops
what it finds invalid (`nf_conntrack_tcp_be_liberal = 0`, `ct state invalid drop`),
checksum offload off on its interface as the limits above say, 1189 Mbit/s up, 1646
down, and 30 s of UDP at 400 Mbit/s each way without loss, nothing found invalid. When
that NAT lost its state, pings stopped for 15.3 s if it did not pick up connections
midway (`nf_conntrack_tcp_loose = 0`): silence noticed, connected again in 6 ms; not
at all if it did, as Linux does by default. The first ping through a fresh WireGuard
handshake, over a connection opening for it, came back in 12 ms.

Floods, on the server VM, from a network namespace through a veth pair, their sources
forged in 10.200.0.0/16, the client VM's rustytun restarting meanwhile: offered
200,000 SYNs a second, the VM took them all in, the program answered them all, the
daemon idle, and the client was back in 0.25 s; likewise for acknowledgments of
nothing, 207,000 resets a second. The program spends about 335 ns on each, SipHash
included. One address replaying the acknowledgments of 200 cookies, 300,000 a second,
got its 8 connections and no more, the daemon idle and no event lost.

## Development

```sh
nix develop          # or any Rust >= 1.88
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The tests that load the programs need `CAP_BPF` and `CAP_NET_ADMIN`; without them,
they say so and pass. As root, they run the programs on packets made up for them,
through `BPF_PROG_TEST_RUN`: datagrams of every length, IPv4 and IPv6, become segments
with valid checksums and come back unchanged; SYN-ACKs and resets are, byte for byte,
the segments userspace builds, and cookies the standard library's SipHash. The
kernel checks programs harder without `CAP_PERFMON`, as the service runs: run them so
too, with `capsh --drop=cap_sys_admin,cap_perfmon -- -c 'cargo test'`.

`nix flake check` also boots a client behind a strict NAT router and a server, runs
WireGuard between them over rustytun, and checks that the first handshake gets
through at once, that Linux's TCP takes the server's SYN-ACKs, that bulk traffic never
looks invalid to the router, and that the client connects again after the server
restarts and after the router loses its state.

The programs are written out in [`src/bpf/prog.rs`](src/bpf/prog.rs), through a small
assembler, rather than built with a compiler toolchain and loaded by a library: 707
instructions out, 2329 in, SipHash among them.

## License

GNU Affero General Public License v3.0 only, see [LICENSE](LICENSE).
