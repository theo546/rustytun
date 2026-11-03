#!/usr/bin/env bash
# iperf3 from the client through each link, ROUNDS times (2 by default) for T seconds
# (15): as fast as it goes, then at fixed rates; with the CPU each VM spends meanwhile,
# kernel included, in % of all its CPUs.
# shellcheck source=bench/common.sh
source "$(dirname "$0")/common.sh"

busy() { # host: busy and total ticks
  on "$1" "awk '/^cpu / {print \$2 + \$3 + \$4 + \$7 + \$8, \$2 + \$3 + \$4 + \$5 + \$6 + \$7 + \$8 + \$9}' /proc/stat"
}

percent() { # before after
  awk -v a="$1" -v b="$2" 'BEGIN { split(a, x); split(b, y); printf "%3d %%", 100 * (y[1] - x[1]) / (y[2] - x[2]) }'
}

run() { # label iperf3-arguments
  local s0 c0 s1 c1 got
  s0=$(busy "$SERVER") c0=$(busy "$CLIENT")
  got=$(on "$CLIENT" "iperf3 -c $2 -J | python3 -c '
import json, sys
run = json.load(sys.stdin)
if \"error\" in run:
    sys.exit(print(\"failed:\", run[\"error\"]))
end = run[\"end\"]
sum = end.get(\"sum_received\") or end[\"sum\"]
lost = \", %4.1f %% lost\" % sum[\"lost_percent\"] if \"lost_percent\" in sum else \"\"
print(\"%5d Mbit/s%s\" % (sum[\"bits_per_second\"] / 1e6, lost))'")
  s1=$(busy "$SERVER") c1=$(busy "$CLIENT")
  printf '%-38s %-26s CPU server %s, client %s\n' "$1" "$got" "$(percent "$s0" "$s1")" "$(percent "$c0" "$c1")"
}

t=${T:-15}
for _ in $(seq "${ROUNDS:-2}"); do
  for link in "${LINKS[@]}"; do
    ip=${VIA[$link]}
    link_up "$link"
    run "$link TCP up" "$ip -t $t"
    run "$link TCP down" "$ip -t $t -R"
    run "$link UDP up, 1200 B at 1 Gbit/s" "$ip -t $t -u -l 1200 -b 1000m"
    run "$link UDP down, 1200 B at 1 Gbit/s" "$ip -t $t -u -l 1200 -b 1000m -R"
    link_down "$link"
  done
  for link in "${LINKS[@]}"; do
    ip=${VIA[$link]}
    link_up "$link"
    run "$link TCP up, 300 Mbit/s" "$ip -t $t -b 300m"
    run "$link TCP down, 300 Mbit/s" "$ip -t $t -b 300m -R"
    run "$link UDP up, 300 B x 20000/s" "$ip -t $t -u -l 300 -b 48m"
    run "$link UDP down, 300 B x 20000/s" "$ip -t $t -u -l 300 -b 48m -R"
    link_down "$link"
  done
done
