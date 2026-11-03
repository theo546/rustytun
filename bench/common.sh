# shellcheck shell=bash disable=SC2034 # what the scripts sourcing this use
# Sourced by the scripts here: the two VMs and the links between them.
set -euo pipefail

: "${SERVER:?set SERVER to the public IPv4 address of the server VM}"
: "${CLIENT:?set CLIENT to the public IPv4 address of the client VM}"

# What setup.sh installs lives here; its units, interfaces and tables are rtbench too.
OPT=/opt/rtbench

on() { # host command
  local host=$1
  shift
  ssh -o BatchMode=yes "root@$host" "$@"
}

# The server's address through WireGuard over each link.
declare -A VIA=([wireguard]=10.78.0.1 [phantun]=10.79.0.1 [mimic]=10.80.0.1 [rustytun]=10.77.0.1)
LINKS=(wireguard phantun mimic rustytun)

# mimic runs only for its own link's measurements: its XDP program turns the
# virtio cards' offloads off, for every link.
link_up() { # link
  [[ $1 == mimic ]] || return 0
  on "$SERVER" "systemd-run -q --unit rtbench-mimic mimic run -f local=$SERVER:51903 \$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')"
  on "$CLIENT" "systemd-run -q --unit rtbench-mimic mimic run -f remote=$SERVER:51903 \$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')"
  # Until its connection is up: datagrams leave as plain UDP meanwhile, and a SYN
  # sent before the server's program was attached waits 5 s for its retry.
  if ! on "$CLIENT" "since=\$(date +%s.%N)
    for _ in \$(seq 30); do
      ping -q -c 1 -W 1 ${VIA[mimic]} >/dev/null
      journalctl -u rtbench-mimic --since @\$since -o cat | grep -q 'connection established' && exit
      sleep 1
    done
    exit 1"; then
    echo "mimic: no connection after 30 s" >&2
    return 1
  fi
}

link_down() { # link
  [[ $1 == mimic ]] || return 0
  for host in "$SERVER" "$CLIENT"; do
    on "$host" "systemctl stop rtbench-mimic; systemctl reset-failed rtbench-mimic 2>/dev/null; true"
  done
}
