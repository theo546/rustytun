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
declare -A VIA=([wireguard]=10.78.0.1 [phantun]=10.79.0.1 [rustytun]=10.77.0.1)
LINKS=(wireguard phantun rustytun)
