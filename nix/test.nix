# Boots a client behind a NAT router and a server, and runs WireGuard between them over
# rustytun, the client on the interface of its main table's default route, not on that
# of another table's. The router tracks TCP windows, drops what it finds invalid and
# never picks up connections midway, as the strictest home routers do, and drops
# segments with an urgent pointer but no URG flag, as some hosts' DDoS filters do.
# Checks that the first handshake gets through at once, that Linux's TCP takes the
# server's SYN-ACKs, that bulk traffic both ways never looks invalid, and that the
# client connects again after the server restarts and after the router loses its state;
# and that a router picking connections up midway, as Linux does by default, loses
# nothing when it loses its state.
#
# The test driver numbers nodes alphabetically and gives node N the address
# 192.168.V.N on each of its VLANs V.
{ pkgs, module }:

let
  wireguard = {
    environment.systemPackages = [
      pkgs.iperf3
      pkgs.wireguard-tools
    ];
  };
in
pkgs.testers.runNixOSTest {
  name = "rustytun";

  nodes = {
    client = {
      imports = [
        module
        wireguard
      ];
      virtualisation.vlans = [ 1 ];
      networking.defaultGateway = {
        address = "192.168.1.2";
        interface = "eth1";
      };
      # Its interface is that of the main table's default route.
      services.rustytun = {
        enable = true;
        # Written by the test, root's only, as a secret would be.
        remoteFiles = [ "/run/rustytun-server" ];
      };
    };

    router = {
      virtualisation.vlans = [
        1
        2
      ];
      environment.systemPackages = [
        pkgs.conntrack-tools
        pkgs.netcat
      ];
      networking.firewall.enable = false;
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      networking.nftables = {
        enable = true;
        tables.router = {
          family = "inet";
          content = ''
            chain forward {
              type filter hook forward priority filter;
              ct state invalid counter drop
              tcp flags & urg == 0 @th,144,16 != 0 counter drop
            }
            chain postrouting {
              type nat hook postrouting priority srcnat;
              oifname "eth2" masquerade
            }
          '';
        };
      };
    };

    server = {
      imports = [
        module
        wireguard
      ];
      virtualisation.vlans = [ 2 ];
      services.rustytun = {
        enable = true;
        listen = [
          {
            port = 1337;
            udpPort = 51820;
          }
        ];
        interfaces = [ "eth1" ];
        openFirewall = true;
      };
      # iperf3 through the tunnel.
      networking.firewall.trustedInterfaces = [ "wg0" ];
    };
  };

  testScript = ''
    start_all()
    router.wait_for_unit("nftables.service")
    # Once nftables loaded conntrack, whose settings these are.
    router.succeed(
        "sysctl -w net.netfilter.nf_conntrack_tcp_be_liberal=0 net.netfilter.nf_conntrack_tcp_loose=0"
    )
    server.wait_for_unit("rustytun.service")
    client.wait_for_unit("multi-user.target")

    keys = {}
    for machine in (client, server):
        keys[machine.name] = machine.succeed(
            "umask 077; wg genkey > /etc/wg.key; wg pubkey < /etc/wg.key"
        ).strip()
    server.succeed(
        "ip link add wg0 type wireguard",
        f"wg set wg0 listen-port 51820 private-key /etc/wg.key peer {keys['client']} allowed-ips 10.0.0.1/32",
        "ip address add 10.0.0.2/24 dev wg0",
        "ip link set wg0 up",
    )
    server.succeed("iperf3 -s -D")
    client.succeed(
        "ip link add wg0 type wireguard",
        f"wg set wg0 private-key /etc/wg.key peer {keys['server']} endpoint 192.168.2.3:1337 allowed-ips 10.0.0.2/32",
        "ip address add 10.0.0.1/24 dev wg0",
        "ip link set wg0 up",
    )

    with subtest("the interfaces are those of the main table's default routes"):
        # As on a host whose VPN bridges route through WireGuard by policy: default
        # routes of another table, through an interface that is not Ethernet.
        client.succeed(
            "ip route add default dev wg0 table 242",
            "ip -6 route add default dev wg0 table 242",
        )
        # The main table's through a nexthop object, which routes only name by its id
        # without nexthop_compat_mode.
        client.succeed(
            "sysctl -w net.ipv4.nexthop_compat_mode=0",
            "ip nexthop add id 41 via 192.168.1.2 dev eth1",
            "ip route replace default nhid 41",
        )
        # Until then, the client's service fails and tries again.
        client.succeed("umask 077; echo 192.168.2.3:1337 > /run/rustytun-server")
        client.wait_until_succeeds("journalctl -u rustytun -o cat | grep -q '^on '", timeout=30)
        client.wait_for_unit("rustytun.service")
        # The test driver's interface, eth0, may have a default route of the main table
        # too.
        line = client.succeed("journalctl -u rustytun -o cat | grep '^on '").strip()
        interfaces = line.removeprefix("on ").split(", ")
        assert "eth1" in interfaces and "wg0" not in interfaces, line

    with subtest("the first handshake gets through at once"):
        # Without the datagrams kept while connecting, WireGuard would retry its
        # handshake 5 s later.
        client.succeed("ping -c 1 -W 3 10.0.0.2")
        router.succeed("conntrack -L -p tcp | grep 'dport=1337' | grep ESTABLISHED | grep -q ASSURED")

    with subtest("Linux's TCP takes the server's SYN-ACKs"):
        # Its own connection, which the server opens as any other.
        router.succeed("nc -z -w 5 192.168.2.3 1337")
        server.wait_until_succeeds("journalctl -u rustytun | grep -q '192.168.2.2:[0-9]*: connected'", timeout=10)

    with subtest("bulk traffic both ways never looks invalid"):
        client.succeed("iperf3 -c 10.0.0.2 -t 5")
        client.succeed("iperf3 -c 10.0.0.2 -t 5 -R")
        client.succeed("iperf3 -c 10.0.0.2 -t 5 -u -b 100m -R")
        rules = router.succeed("nft list chain inet router forward")
        assert rules.count("counter packets 0 bytes 0") == 2, rules

    with subtest("a restarted server is connected to again"):
        server.systemctl("restart rustytun")
        server.wait_for_unit("rustytun.service")
        client.wait_until_succeeds("ping -c 1 -W 1 10.0.0.2", timeout=30)

    with subtest("a router that lost its state is got through again"):
        router.succeed("conntrack -F")
        client.wait_until_succeeds("journalctl -u rustytun | grep -q 'nothing heard'", timeout=60)
        client.wait_until_succeeds("ping -c 1 -W 1 10.0.0.2", timeout=30)

    with subtest("a router picking connections up midway loses nothing"):
        router.succeed("sysctl -w net.netfilter.nf_conntrack_tcp_loose=1", "conntrack -F")
        client.succeed("ping -c 50 -i 0.2 -W 1 10.0.0.2 | grep -q ' 0% packet loss'")

    with subtest("stopping resets the peer"):
        client.systemctl("stop rustytun")
        server.wait_until_succeeds("journalctl -u rustytun | grep -q 'closed by the client'", timeout=10)
  '';
}
