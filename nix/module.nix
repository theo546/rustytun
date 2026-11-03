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
      "--mark"
      (toString cfg.mark)
    ];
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

    interfaces = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "eth0" ];
      description = "Ethernet interfaces the segments go through; those of the default routes if empty.";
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

    mark = lib.mkOption {
      type = lib.types.ints.u32;
      default = 0;
      description = "Firewall mark of the segments rustytun sends itself, for hosts that route by it.";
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
        assertion = cfg.listen != [ ] || cfg.remotes != [ ];
        message = "services.rustytun: set listen, remotes, or both.";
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
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} ${lib.escapeShellArgs args}";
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
        # AF_UNIX for nscd, through which NixOS resolves host names.
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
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
