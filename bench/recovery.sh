#!/usr/bin/env bash
# How long the client's pings through WireGuard over rustytun go unanswered when the
# server's rustytun restarts, and when the fake TCP is cut both ways for CUT seconds
# (30). The cut drops segments after the programs made them, with a tc filter: an
# nftables rule would see datagrams.
# shellcheck source=bench/common.sh
source "$(dirname "$0")/common.sh"

gaps() { # ping log on the client: the silences longer than half a second
  on "$CLIENT" "awk '/bytes from/ { split(\$1, t, \"[][]\"); if (p && t[2] - p > 0.5) printf \"  no answer for %.1f s\n\", t[2] - p; p = t[2] }' $OPT/ping.log"
}

ping_start() {
  on "$CLIENT" "nohup ping -i 0.2 -D ${VIA[rustytun]} > $OPT/ping.log 2>&1 & echo \$! > $OPT/ping.pid"
  sleep 3
}

ping_stop() {
  sleep "${1:-10}"
  on "$CLIENT" "kill \$(cat $OPT/ping.pid)"
}

echo "server restarted:"
ping_start
on "$SERVER" "systemctl restart rtbench-rustytun"
ping_stop
gaps

echo "cut both ways for ${CUT:-30} s:"
ping_start
on "$SERVER" "tc qdisc add dev eth0 clsact 2>/dev/null; tc filter add dev eth0 egress protocol ip u32 \
  match ip dst $CLIENT/32 match ip protocol 6 0xff match ip sport 4567 0xffff action drop"
on "$CLIENT" "tc qdisc add dev eth0 clsact 2>/dev/null; tc filter add dev eth0 egress protocol ip u32 \
  match ip dst $SERVER/32 match ip protocol 6 0xff match ip dport 4567 0xffff action drop"
sleep "${CUT:-30}"
for host in "$SERVER" "$CLIENT"; do on "$host" "tc filter del dev eth0 egress"; done
ping_stop 15
gaps
on "$CLIENT" "journalctl -u rtbench-rustytun --no-pager -o cat --since -2min | grep -v kbit"
