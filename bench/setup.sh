#!/usr/bin/env bash
# Prepares two Debian VMs with four WireGuard links from client to server: alone, over
# phantun, over mimic, and over rustytun; and an iperf3 server on the server.
# usage: setup.sh RUSTYTUN, a static build for the VMs' CPU (see the main README's
# Docker build)
# shellcheck source=bench/common.sh
source "$(dirname "$0")/common.sh"
binary=${1:?usage: setup.sh RUSTYTUN}
# phantun's releases, and their checksums by the VMs' CPU.
phantun=https://github.com/dndx/phantun/releases/download/v0.8.1
declare -A phantun_sha256=(
  [x86_64]=0cf40f0ac48411f8ced94ce0afd617105c6b9a69ad8db137c3b1e4d184d6fcdb
  [aarch64]=e3f2336b5173df071c8931b5e0e3d44c57453da0456007ed459ed369610c91fa
)

# phantun's sockets keep the default buffers, which overflow; forwarding for its TUN.
sysctls='net.core.rmem_default = 8388608
net.core.wmem_default = 8388608
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.netdev_max_backlog = 5000
net.core.default_qdisc = fq_codel
net.ipv4.tcp_congestion_control = bbr
net.ipv4.ip_forward = 1'

declare -A key
for host in "$SERVER" "$CLIENT"; do
  arch=$(on "$host" uname -m)
  on "$host" "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y \
      curl iperf3 nftables python3 wireguard-tools linux-headers-\$(uname -r) >/dev/null
    DEBIAN_FRONTEND=noninteractive apt-get install -qq -y mimic mimic-dkms >/dev/null
    modprobe mimic
    mkdir -p $OPT && echo '$sysctls' > /etc/sysctl.d/90-rtbench.conf
    sysctl -q -p /etc/sysctl.d/90-rtbench.conf
    tc qdisc replace dev \$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+') root fq_codel
    cd $OPT && curl -sSfL -o phantun.zip $phantun/phantun_$arch-unknown-linux-musl.zip
    echo '${phantun_sha256[$arch]:?no phantun for $arch}  phantun.zip' | sha256sum -c --quiet
    python3 -I -m zipfile -e phantun.zip . && chmod +x phantun_* && rm phantun.zip"
  scp -q "$binary" "root@$host:$OPT/rustytun"
  key[$host]=$(on "$host" "umask 077 && wg genkey > $OPT/wg.key && wg pubkey < $OPT/wg.key")
done

# link name port address: a WireGuard interface, MTU 1408 as over phantun.
wg_link() {
  echo "ip link add $1 type wireguard && wg set $1 listen-port $2 private-key $OPT/wg.key
    ip address add $3/24 dev $1 && ip link set $1 mtu 1408 up"
}

# link peer-arguments: the link's peer, then as many throwaway peers as the host has
# CPUs but one. WireGuard sends a peer's packets from one CPU: the peer's rank among
# those the host created, modulo the CPUs online. Depending on the CPU, 15 to 20 % more
# got through on 2 vCPUs, UDP as fast as it goes: the links all send from the same one.
wg_peer() {
  echo "wg set $*
    for _ in \$(seq 2 \$(nproc)); do
      k=\$(wg genkey | wg pubkey); wg set $1 peer \$k; wg set $1 peer \$k remove
    done"
}

on "$SERVER" "set -e
  ext=\$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
  $(wg_link rtwg 51900 10.78.0.1)
  $(wg_peer rtwg peer "${key[$CLIENT]}" endpoint "$CLIENT:51900" allowed-ips 10.78.0.2/32)
  $(wg_link rtph 51901 10.79.0.1)
  $(wg_peer rtph peer "${key[$CLIENT]}" allowed-ips 10.79.0.2/32)
  $(wg_link rtmi 51903 10.80.0.1)
  $(wg_peer rtmi peer "${key[$CLIENT]}" allowed-ips 10.80.0.2/32)
  $(wg_link rttun 51820 10.77.0.1)
  $(wg_peer rttun peer "${key[$CLIENT]}" allowed-ips 10.77.0.2/32)
  systemd-run -q --unit rtbench-phantun $OPT/phantun_server --local 4568 \
    --remote 127.0.0.1:51901 --tun rtpts --tun-local 192.168.201.1 --tun-peer 192.168.201.2 --ipv4-only
  systemd-run -q --unit rtbench-rustytun $OPT/rustytun --listen 4567:51820
  systemd-run -q --unit rtbench-iperf iperf3 -s
  nft -f - <<EOT
table inet rtbench {
  chain prerouting {
    type nat hook prerouting priority dstnat;
    iifname \$ext tcp dport 4568 dnat ip to 192.168.201.2
  }
}
EOT"

on "$CLIENT" "set -e
  ext=\$(ip route get 1.1.1.1 | grep -oP 'dev \K\S+')
  $(wg_link rtwg 51900 10.78.0.2)
  $(wg_peer rtwg peer "${key[$SERVER]}" endpoint "$SERVER:51900" allowed-ips 10.78.0.1/32)
  $(wg_link rtph 51901 10.79.0.2)
  $(wg_peer rtph peer "${key[$SERVER]}" endpoint 127.0.0.1:4568 allowed-ips 10.79.0.1/32 persistent-keepalive 25)
  $(wg_link rtmi 51903 10.80.0.2)
  $(wg_peer rtmi peer "${key[$SERVER]}" endpoint "$SERVER:51903" allowed-ips 10.80.0.1/32 persistent-keepalive 25)
  $(wg_link rttun 51820 10.77.0.2)
  $(wg_peer rttun peer "${key[$SERVER]}" endpoint "$SERVER:4567" allowed-ips 10.77.0.1/32 persistent-keepalive 25)
  systemd-run -q --unit rtbench-phantun $OPT/phantun_client --local 127.0.0.1:4568 \
    --remote $SERVER:4568 --tun rtptc --tun-local 192.168.200.1 --tun-peer 192.168.200.2 --ipv4-only
  systemd-run -q --unit rtbench-rustytun $OPT/rustytun --remote $SERVER:4567
  nft -f - <<EOT
table inet rtbench {
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip saddr 192.168.200.2 oifname \$ext masquerade
  }
}
EOT"

sleep 5
for link in "${LINKS[@]}"; do
  link_up "$link"
  echo "$link: $(on "$CLIENT" "ping -q -c 5 -i 0.3 ${VIA[$link]} | tail -1")"
  link_down "$link"
done
