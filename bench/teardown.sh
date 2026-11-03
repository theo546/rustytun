#!/usr/bin/env bash
# Removes what setup.sh installed. The sysctls stay in effect until the next reboot.
# shellcheck source=bench/common.sh
source "$(dirname "$0")/common.sh"
for host in "$SERVER" "$CLIENT"; do
  on "$host" "for unit in \$(systemctl list-units --all --plain --no-legend 'rtbench-*' \
      | cut -d' ' -f1); do systemctl stop \$unit; systemctl reset-failed \$unit 2>/dev/null; done
    for link in rtwg rtph rtmi rttun; do ip link del \$link 2>/dev/null; done
    nft delete table inet rtbench 2>/dev/null
    tc filter del dev eth0 egress 2>/dev/null
    rm -rf $OPT /etc/sysctl.d/90-rtbench.conf; true"
done
