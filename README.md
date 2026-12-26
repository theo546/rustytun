# rustytun

UDP over fake TCP connections, for links where UDP fares badly, as
[phantun](https://github.com/dndx/phantun) does, but without the packets leaving the
kernel: eBPF programs rewrite datagrams into TCP segments as they leave the host, and
segments back into datagrams as they arrive, before the network stack sees them.
WireGuard over rustytun runs as fast as WireGuard alone; it loses up to 10 % only when
the CPU sending its packets is full.

```
        client                                      server
┌─────────────────────┐                     ┌─────────────────────┐
│      WireGuard      │                     │      WireGuard      │
│          │ UDP      │                     │          ▲ UDP      │
│          ▼          │      fake TCP       │          │          │
│ egress:  UDP → TCP  │ ═══════ NAT ══════► │ ingress: TCP → UDP  │
└─────────────────────┘                     └─────────────────────┘
```

Answers come back the same way: each host runs both programs.

- IPv4 and IPv6, any number of servers and clients; one daemon per host serves both
  roles.
- Connections look like TCP to the middleboxes on the way: three-way handshake, Linux's
  SYN options but timestamps, sequence and acknowledgment numbers that track what was
  sent, window scaling, valid checksums. Home routers that drop invalid TCP let them
  through.
- Keepalives: a client probes a silent server each second until answered, and connects
  again from a new port when it stays silent, resets the connection or restarts.
  Servers forget silent clients.
- Datagrams sent while a connection opens go once it is open: WireGuard's first
  handshake does not wait for its retry.
- No TUN interface, routes or NAT rules: WireGuard's endpoint is the server itself.
- One static binary of about 600 KB, `libc` as only dependency.

## How it works

The daemon loads two programs at the interfaces' traffic control hooks (tcx) and fills
the maps they read:

- **Egress** turns a UDP datagram of an established connection into a TCP segment: 14
  bytes of room after the IP header, and the 8-byte UDP header becomes a 20-byte TCP
  header, ACK and PSH, with the connection's next sequence number and the last one
  received, then 2 bytes of data ahead of the datagram (see Checksums). The payload
  never moves. PSH keeps receive offloads from merging segments, which could not be
  split back into datagrams.
- **Ingress** turns a data segment back into a datagram, whose checksum goes where
  those 2 bytes were, and advances the connection's acknowledgment number. The UDP
  checksum follows from the TCP one without reading the payload: a segment damaged on
  the way becomes a datagram the kernel drops. A segment the card or GRO verified
  becomes a datagram taken as verified, with those 2 bytes left as its checksum (see
  Limits).
- **Segments of no connection** to a listening port are answered by ingress, as by a
  Linux TCP using SYN cookies: a SYN-ACK, or a reset. An acknowledged cookie goes to the
  daemon, which opens the connection.
- **Everything else**, handshakes, keepalives and resets, goes to the daemon through a
  ring buffer and is dropped: the kernel's TCP never sees it, so never resets
  connections it does not know. The daemon sends its own segments through raw sockets.

**Checksums.** WireGuard leaves its UDP checksum to the card (`CHECKSUM_PARTIAL`), which
stores it 6 bytes after where the UDP header started: in the 2 bytes of data ahead of
the datagram. Seeded with the sum of the pseudo-header and of the TCP header's first 14
bytes, they make the segment's checksum right. Without them, the sum would land in the
urgent pointer, nonzero though URG is not set, which some hosts' DDoS filters drop: no
seed could make it zero, as the kernel, when it sums in software, stores 0xffff for
zero. Segments are also marked encapsulated, as a tunnel's packets, so that drivers
that find the checksum's place by themselves (Realtek `r8169`, Intel `i40e`, `ice`,
Mellanox `mlx5`, ...) do not misplace it. Cards that do not offload the checksums of
encapsulated packets, virtio's among them, then leave them to the kernel, in software:
about 440 ns a segment on a Ryzen 9 5900X with an RTL8125, 160 ns on the x86 VMs below,
4 to 6 % of their throughput on one vCPU. `--offload-checksum` drops the mark (see
Usage).

**SYN floods.** Servers answer SYNs with cookies, SipHash-2-4 of the addresses, the
ports and a period of about 69 s under a key drawn at start, and keep nothing until the
handshake completes. Floods of SYNs and of stray segments are answered by the program,
once each, as Linux's TCP would, and never reach the daemon. Completed handshakes reach
it at most 10 a second from one source, an IPv4 address or an IPv6 /64, which keeps 8
connections at most (`--per-source`), shared by the hosts behind one NAT: enough for 4
WireGuard links, each connecting again meanwhile. A connection hands the daemon at most
8 segments a second that are not its data, enough for its probes. It takes 512 sources
with real addresses to fill the table's 4096 connections, after which no other host
connects until they go.

**Resets.** A reset or a FIN ends a connection only at the sequence number expected
next, which data moves only when it acknowledges what was sent, and a SYN gets a
challenge ACK (RFC 5961): ending a connection takes guessing both its numbers, not only
its ports.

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

Segments become datagrams before netfilter sees them: the server's firewall must let
UDP 51820 in and needs no rule for TCP 1337, but a firewall in front of the host, such
as a cloud provider's, must let TCP 1337 through.

On a client, WireGuard's endpoint is the server, at the TCP port:

```sh
rustytun --remote 203.0.113.7:1337
wg set wg0 peer <server key> endpoint 203.0.113.7:1337 persistent-keepalive 25
```

Each local UDP port sending to a remote gets its own connection: several WireGuard
interfaces can share a server.

**MTU.** Segments are 14 bytes larger than datagrams: on a 1500-byte link, WireGuard's
MTU can be at most 1426 over IPv4 and 1406 over IPv6. Datagrams too large once wrapped
are dropped, and the daemon says so.

**Checksum offload.** `--offload-checksum` leaves the segments' checksums to the card
without the encapsulation mark, as WireGuard does its datagrams': 4 to 6 % more
throughput on a virtio VM of one full vCPU. Only cards that sum and store where told
get them right, and only if nothing rewrites the segments before they are summed, such
as a hypervisor's NAT: otherwise the peer silently drops every datagram. It worked
between Hetzner's x86 VMs, not between its arm64 ones (Neoverse-N1, Helsinki), whose
host stores the sum where a TCP header's would be, in WireGuard's counter. After
turning it on, check that the link still carries traffic and that
`nstat -az UdpInCsumErrors` on the peer does not grow.

**Requirements.** Linux 6.6 or later, for tcx. Ethernet interfaces. `CAP_BPF`,
`CAP_NET_ADMIN` and `CAP_NET_RAW`, and `CAP_NET_BIND_SERVICE` to listen below 1024.

**Limits.**

- rustytun must run where packets leave the host, after the host's own NAT if any: in a
  container the host masquerades, that NAT would break the segments' checksums. Run it
  on the host instead, or turn checksum offload off on its interface
  (`ethtool -K eth0 tx off`).
- Datagrams are for the host and its containers. Forwarded to another machine, as by a
  router to a WireGuard behind it, those of segments the card or GRO verified, nearly
  all, carry a checksum that machine refuses.
- Not carried: datagrams sent with UDP segmentation offload (`UDP_SEGMENT`), IPv4
  datagrams without a checksum, empty datagrams, fragments, IPv4 options and IPv6
  extension headers. WireGuard sends none of these.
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

Run the same version at both ends: the format of the segments can change from one to
the next.

### NixOS

```nix
{
  inputs.rustytun.url = "github:theo546/rustytun";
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

A client sets `remotes = [ "203.0.113.7:1337" ];` instead, or `remoteFiles`, files of
`host:port` lines loaded as credentials, to keep the addresses out of the Nix store.
The service runs with a dynamic user, the capabilities above and a system call filter,
and restarts a second after it stops, until a route, an interface or a remote file is
there. `openFirewall` opens the UDP ports of `listen`.

### Docker

```sh
docker run -d --name rustytun --network host --restart unless-stopped \
  --cap-add BPF --cap-add NET_ADMIN --cap-add NET_RAW \
  ghcr.io/theo546/rustytun --listen 1337:51820
```

- The image is for x86_64 and arm64. `latest` follows the main branch, and each release
  has its own, such as `ghcr.io/theo546/rustytun:0.1.0`. `docker build -t rustytun .`
  builds it.
- It holds only the static binary. Each
  [release](https://github.com/theo546/rustytun/releases) has it too, for both CPUs, to
  run without Docker: as root, or with the capabilities above.

## Performance

WireGuard (MTU 1408) alone, over phantun 0.8.1, over mimic 0.7.0 (Debian's, with its
kernel module) and over rustytun, between two Hetzner VMs (Debian 13, Linux 6.12, 8 MB
UDP buffers, BBR, `fq_codel`). `iperf3` for 15 s through WireGuard, three rounds; UDP
in datagrams of 1200 bytes, sent as fast as it goes.

Throughput, the middle of each link's three rounds, in % of WireGuard alone's.

**x86**, two VMs of 4 vCPUs (EPYC Genoa), 3 ms apart:

| Link | TCP up | TCP down | UDP up | UDP down |
|---|---|---|---|---|
| WireGuard alone, Mbit/s | 1070 | 2020 | 1270 | 1450 |
| over rustytun | 105 % | 97 % | 91 % | 91 % |
| over mimic | 92 % | 73 % | 94 % | 71 % |
| over phantun | 58 % | 37 % | 68 % | 50 % |

**arm64**, two VMs of 2 vCPUs (Neoverse-N1), 1 ms apart:

| Link | TCP up | TCP down | UDP up | UDP down |
|---|---|---|---|---|
| WireGuard alone, Mbit/s | 1500 | 1510 | 1650 | 1690 |
| over rustytun | 101 % | 101 % | 98 % | 98 % |
| over mimic | 103 % | 95 % | 102 % | 98 % |
| over phantun | 36 % | 38 % | 34 % | 29 % |

The three rounds of WireGuard alone, and of rustytun, differ by up to 10 % on x86 and
5 % on arm64.

- rustytun matches WireGuard alone in TCP. UDP sent as fast as it goes fills the one
  CPU WireGuard sends a peer's packets from, which also runs the egress program, and
  there rustytun gets 2 % less through on arm64, 9 % on x86. On x86 VMs of one vCPU, it
  kept up but for UDP down, 5 % less.
- The x86 numbers, that 9 % among them, are to be measured again: each link sent from
  its own vCPU, and on the arm64 VMs, that vCPU alone changed UDP's throughput by 15 to
  20 %, whatever the link. `bench/setup.sh` now makes every link send from the same one.
- On a datagram, the egress program spends 280 to 350 ns on the x86 VMs, 164 ns on the
  arm64 ones. These tables predate the 2 bytes ahead of the datagram (see Checksums):
  between two VMs of 4 vCPUs on one Ryzen 9 5900X (KVM, virtio, Debian 13), they
  changed neither egress nor the CPU spent at fixed rates, took 9 to 46 ns off ingress,
  then 125 to 220 ns a segment over IPv4 and IPv6, and the four tests at full speed got
  1 to 4 % more through, within the rounds' spread. On segments left unverified, by
  cards that hand over complete sums (`CHECKSUM_COMPLETE`) or with GRO off, ingress
  instead took 27 to 115 ns more: it fetches those 2 bytes from the packet's pages.
- mimic runs only during its own rounds: its XDP program turns the interface's receive
  offloads off, which the other links would pay for.

CPU each x86 VM spends at a fixed rate, kernel included, in % of its four vCPUs, server
/ client, the middle of three rounds; TCP at 300 Mbit/s, UDP at 20,000 datagrams of 300
bytes a second:

| Link | TCP up | TCP down | UDP up | UDP down |
|---|---|---|---|---|
| WireGuard alone | 9 / 11 | 5 / 18 | 10 / 26 | 10 / 23 |
| over rustytun | 9 / 12 | 5 / 17 | 10 / 25 | 11 / 23 |
| over mimic | 9 / 15 | 7 / 20 | 10 / 27 | 12 / 24 |
| over phantun | 28 / 44 | 20 / 51 | 21 / 38 | 16 / 45 |

On the arm64 VMs, TCP up at 300 Mbit/s took 28 / 19 % of the two vCPUs over rustytun,
as much as alone, and 68 / 54 % over phantun.

Recovery, a client pinging its server through WireGuard 5 times a second, two rounds:

| Event | Pings lost for |
|---|---|
| Server restarted | 1.2-2.1 s, until it was back |
| Link cut both ways for 30 s | 30.8-31.8 s: silence noticed after 15 s, connected again within 2 s of the link's return |

Measured by hand on the x86 VMs:

- **IPv6**, beside IPv4 through the same rustytun, with packets of 1500 bytes once
  wrapped: throughput within 14 % of IPv4's (WireGuard alone's differed by up to 22 %),
  no checksum error, the same recovery (1.6 s after a server restart, 21.3 s for a 20 s
  outage).
- **Strict NAT**: the client in a network namespace behind a NAT that drops invalid TCP
  (`nf_conntrack_tcp_be_liberal = 0`, `ct state invalid drop`), checksum offload off as
  the limits say: 1189 Mbit/s up, 1646 down, 30 s of UDP at 400 Mbit/s each way without
  loss, nothing found invalid. When the NAT lost its state, pings stopped for 15.3 s
  with `nf_conntrack_tcp_loose = 0`, until the silence was noticed, and not at all with
  Linux's default.
- **Floods** on the server from a network namespace, sources forged in a /16, the
  client's rustytun restarting meanwhile: 200,000 SYNs a second, all answered by the
  program, the daemon idle, the client back in 0.25 s; likewise for acknowledgments of
  nothing, answered by 207,000 resets a second. About 335 ns a packet, SipHash
  included. One address replaying 200 cookies' acknowledgments, 300,000 a second, got
  its 8 connections and no more.

[`bench/`](bench) holds the scripts behind these numbers: `setup.sh` prepares the two
VMs, `compare.sh` and `recovery.sh` measure, `teardown.sh` cleans up.

## Development

```sh
nix develop          # or any Rust >= 1.99
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The tests that load the programs need `CAP_BPF` and `CAP_NET_ADMIN`; without them, they
say so and pass. They run the programs on packets made up for them
(`BPF_PROG_TEST_RUN`): datagrams of every length, IPv4 and IPv6, become segments with
valid checksums and no urgent pointer, and come back unchanged, or, taken as verified,
with the checksum ingress leaves them; SYN-ACKs and resets are, byte for byte, those
userspace builds, and cookies the standard library's SipHash.
The verifier is stricter without `CAP_PERFMON`, as the service runs: test so too, with
`capsh --drop=cap_sys_admin,cap_perfmon -- -c 'cargo test'`.

`nix flake check` also boots a server and a client behind a strict NAT router, which
drops segments with an urgent pointer but no URG as some hosts' DDoS filters do, runs
WireGuard between them over rustytun, and checks that the first handshake gets through
at once, that Linux's TCP takes the server's SYN-ACKs, that bulk traffic never looks
invalid to the router, and that the client connects again after the server restarts
and after the router loses its state.

The programs are written out in [`src/bpf/prog.rs`](src/bpf/prog.rs) through a small
assembler, without a compiler toolchain or loader library: 715 instructions out, 2405
in, SipHash among them.

## License

GNU Affero General Public License v3.0 only, see [LICENSE](LICENSE).
