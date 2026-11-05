{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.rustytun;
  args =
    lib.concatMap (listen: [
      "--listen"
      "${toString listen.port}:${toString listen.udpPort}"
    ]) cfg.listen
    ++ lib.concatMap (remote: [
      "--remote"
      remote
    ]) cfg.remotes
    ++ lib.concatLists (
      lib.imap0 (i: _: [
        "--remote-file"
        "%d/remote-${toString i}"
      ]) cfg.remoteFiles
    )
    ++ lib.concatMap (name: [
      "--interface"
      name
    ]) cfg.interfaces
    ++ [
      "--keepalive"
      (toString cfg.keepalive)
      "--timeout"
      (toString cfg.timeout)
      "--idle"
      (toString cfg.idle)
      "--per-source"
      (toString cfg.perSource)
      "--mark"
      (toString cfg.mark)
    ]
    ++ lib.optional cfg.offloadChecksum "--offload-checksum";
  # Its maps and programs, attaching them, and the raw sockets that send what
  # userspace sends; low ports for those a server keeps.
  capabilities = [
    "CAP_BPF"
    "CAP_NET_ADMIN"
    "CAP_NET_RAW"
  ]
  ++ lib.optional (lib.any (listen: listen.port < 1024) cfg.listen) "CAP_NET_BIND_SERVICE";
in
{
  options.services.rustytun = {
    enable = lib.mkEnableOption "rustytun, UDP over fake TCP rewritten in the kernel by eBPF";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ./package.nix { };
      defaultText = lib.literalExpression "pkgs.callPackage ./package.nix { }";
      description = "The rustytun package to use.";
    };

    listen = lib.mkOption {
      type = lib.types.listOf (
        lib.types.submodule {
          options = {
            port = lib.mkOption {
              type = lib.types.port;
              description = "TCP port accepting connections.";
            };
            udpPort = lib.mkOption {
              type = lib.types.port;
              description = "Local UDP port whose datagrams its connections carry, such as WireGuard's.";
            };
          };
        }
      );
      default = [ ];
      example = [
        {
          port = 1337;
          udpPort = 51820;
        }
      ];
      description = "As a server: the TCP ports clients connect to.";
    };

    remotes = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "203.0.113.7:1337" ];
      description = ''
        As a client: the servers, as `host:port`, resolved at start. Datagrams sent to
        one of them leave as TCP segments of a connection to it, one per local UDP
        port: WireGuard's endpoint is the server itself.
      '';
    };

    remoteFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "/run/agenix/rustytun-server" ];
      description = ''
        As a client: more servers, one `host:port` per line of each file, read at
        start: for addresses kept out of the Nix store, such as in secrets. The files
        are loaded as credentials, so they may be readable by root only; until they
        all exist, the service tries again every second.
      '';
    };

    interfaces = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "eth0" ];
      description = ''
        Ethernet interfaces the segments go through; if empty, those of the default
        routes of the main routing table, IPv4 and IPv6, which must be Ethernet too.
        Default routes of other tables, such as a VPN's by policy, do not count.
      '';
    };

    keepalive = lib.mkOption {
      type = lib.types.ints.positive;
      default = 5;
      description = "Seconds of silence after which a client probes its server.";
    };

    timeout = lib.mkOption {
      type = lib.types.ints.positive;
      default = 15;
      description = ''
        Seconds of silence after which a connection is given up: a client connects
        again, a server forgets it. On a server, longer than its clients' keepalive.
      '';
    };

    idle = lib.mkOption {
      type = lib.types.ints.positive;
      default = 180;
      description = "Seconds without datagrams after which a client closes its connection.";
    };

    perSource = lib.mkOption {
      type = lib.types.ints.positive;
      default = 8;
      description = ''
        Connections a server keeps from one source, an address or an IPv6 /64, which
        the hosts behind one NAT share: two per WireGuard link while it reconnects.
      '';
    };

    mark = lib.mkOption {
      type = lib.types.ints.u32;
      default = 0;
      description = "Firewall mark of the segments rustytun sends itself, for hosts that route by it.";
    };

    offloadChecksum = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Leave the segments' checksums to the network card, as WireGuard does its
        datagrams': 4 to 6 % more through a full vCPU of a virtio VM. Right only on
        cards that sum from where told, as virtio's, and if nothing rewrites the
        segments before they are summed, such as the hypervisor's NAT: otherwise the
        peer drops every datagram, silently. See the README's "Checksum offload".
      '';
    };

    openFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Open the UDP ports of `listen`, which the clients' datagrams reach from their
        own addresses. The TCP ports need no rule, their segments becoming datagrams
        before the firewall sees them; a firewall in front of the host, such as a
        cloud provider's, must still let them through.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.listen != [ ] || cfg.remotes != [ ] || cfg.remoteFiles != [ ];
        message = "services.rustytun: set listen, remotes or remoteFiles.";
      }
      {
        assertion = cfg.keepalive < cfg.timeout;
        message = "services.rustytun: keepalive must be shorter than timeout.";
      }
    ];

    networking.firewall.allowedUDPPorts = lib.mkIf cfg.openFirewall (
      map (listen: listen.udpPort) cfg.listen
    );

    systemd.services.rustytun = {
      description = "rustytun, UDP over fake TCP";
      wantedBy = [ "multi-user.target" ];
      # The default routes tell the interfaces, unless given.
      wants = [ "network-online.target" ];
      after = [ "network-online.target" ];
      # Waiting for a route, an interface or a remote file can take more than the
      # five quick tries systemd allows by default.
      startLimitIntervalSec = 0;
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} ${lib.escapeShellArgs args}";
        LoadCredential = lib.imap0 (i: file: "remote-${toString i}:${file}") cfg.remoteFiles;
        Restart = "always";
        RestartSec = 1;

        # Also implies NoNewPrivileges, ProtectSystem=strict, PrivateTmp,
        # RestrictSUIDSGID and RemoveIPC.
        DynamicUser = true;
        AmbientCapabilities = capabilities;
        CapabilityBoundingSet = capabilities;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        PrivateDevices = true;
        ProtectHome = true;
        ProtectProc = "invisible";
        # AF_UNIX for nscd, through which NixOS resolves host names; AF_NETLINK for the
        # default routes, without interfaces.
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ]
        ++ lib.optional (cfg.interfaces == [ ]) "AF_NETLINK";
        RestrictNamespaces = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@privileged"
          "bpf"
        ];
      };
    };
  };
}
