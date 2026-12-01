#!/bin/sh
set -eu
umask 077
grep -qw 'switchyard-scale=isolated' /proc/cmdline
test "$(id -u)" -eq 0
test "$(cat /etc/alpine-release)" = 3.24.4
media=/mnt/switchyard
work=/run/swy-scale
mode=$1
node=$2
case "$node" in node-[0-9][0-9]) ;; *) exit 2 ;; esac

if [ "$mode" = setup ]; then
  test "$(ls /sys/class/net)" = lo
  mkdir "$work"
  apk verify "$media"/*.apk
  apk add --no-network --no-progress --force-non-repository --repositories-file /dev/null "$media"/*.apk
  uname -r
  nft --version
  ip -Version
  for endpoint in sender receiver; do
    ip netns add "$endpoint"
    ip -n "$endpoint" link set lo up
  done
  ip link add lan type veth peer name client netns sender
  ip link add chosen type veth peer name server netns receiver
  ip link set lan up
  ip link set chosen up
  ip -n sender link set client up
  ip -n receiver link set server up
  ip addr add 192.0.2.1/24 dev lan
  ip -6 addr add 2001:db8:1::1/64 dev lan nodad
  ip addr add 198.51.100.1/24 dev chosen
  ip -6 addr add 2001:db8:2::1/64 dev chosen nodad
  for role in $(seq 2 51); do
    ip -n sender addr add "192.0.2.$role/24" dev client
    ip -n sender -6 addr add "2001:db8:1::$role/64" dev client nodad
  done
  ip -n sender addr add 192.0.2.99/24 dev client
  ip -n sender -6 addr add 2001:db8:1::99/64 dev client nodad
  ip -n sender route add default via 192.0.2.1 dev client
  ip -n sender -6 route add default via 2001:db8:1::1 dev client
  ip -n receiver addr add 198.51.100.80/24 dev server
  ip -n receiver -6 addr add 2001:db8:2::80/64 dev server nodad
  ip -n receiver addr add 198.51.100.81/24 dev server
  ip -n receiver -6 addr add 2001:db8:2::81/64 dev server nodad
  ip -n receiver route add default via 198.51.100.1 dev server
  ip -n receiver -6 route add default via 2001:db8:2::1 dev server
  echo 1 > /proc/sys/net/ipv4/ip_forward
  echo 1 > /proc/sys/net/ipv6/conf/all/forwarding
  for link in all lan chosen; do echo 0 > "/proc/sys/net/ipv4/conf/$link/rp_filter"; done
  for family in -4 -6; do
    ip "$family" rule add priority 100 fwmark 0x12/0xff table 101
    ip "$family" rule add priority 110 fwmark 0x12/0xff type unreachable
  done
  cat > "$work/bird.conf" <<'BIRD'
log stderr all;
router id 192.0.2.1;
ipv4 table leased4;
ipv6 table leased6;
protocol device { scan time 1; }
protocol static default4 { ipv4 { table leased4; }; route 0.0.0.0/0 via 198.51.100.80; }
protocol static default6 { ipv6 { table leased6; }; route ::/0 via 2001:db8:2::80; }
protocol kernel export4 { kernel table 101; ipv4 { table leased4; import none; export all; }; scan time 1; }
protocol kernel export6 { kernel table 101; ipv6 { table leased6; import none; export all; }; scan time 1; }
BIRD
  bird() { "$media/birdlib/ld-linux-x86-64.so.2" --library-path "$media/birdlib" "$media/birdlib/bird" "$@"; }
  bird --version
  bird -p -c "$work/bird.conf"
  bird -f -s "$work/bird.ctl" -P "$work/bird.pid" -c "$work/bird.conf" > "$work/bird.log" 2>&1 &
  for family in -4 -6; do
    for attempt in $(seq 1 50); do
      if ip "$family" route show table 101 2>/dev/null | grep -q 'default .*proto bird'; then break; fi
      sleep .1
    done
    if ! ip "$family" route show table 101 2>/dev/null | grep -q 'default .*proto bird'; then cat "$work/bird.log" >&2; exit 1; fi
  done
  nft -f - <<'NFT'
add table inet scale_data
add chain inet scale_data classify { type filter hook prerouting priority mangle; policy accept; }
add chain inet scale_data guard { type filter hook forward priority 0; policy accept; }
add chain inet scale_data managed_pre { comment "switchyard:classify"; }
add chain inet scale_data managed_guard { comment "switchyard:guard"; }
add rule inet scale_data classify jump managed_pre
add rule inet scale_data guard jump managed_guard
NFT
  GOMAXPROCS=1 "$media/routedscale" install "$work" "$node" compile
  ip netns exec receiver env GOMAXPROCS=1 "$media/routedscale" serve > "$work/server.log" 2>&1 &
  for attempt in $(seq 1 50); do
    if grep -qx ready "$work/server.log"; then break; fi
    sleep .1
  done
  grep -qx ready "$work/server.log"
  printf 'SCALE_READY={"node":"%s","planHash":"%s","roles":50,"routes":100,"mtu":1500}\n' "$node" "$(cat "$work/plan-hash")"
  exit
fi

trial=$3
installation=$4
test -s "$work/plan-hash"
test "$(ls /sys/class/net | paste -sd ' ')" = 'chosen lan lo'
case "$installation" in baseline|product) ;; *) exit 2 ;; esac
if [ "$mode" = prepare ]; then
  nft -f - <<'NFT'
flush chain inet scale_data managed_guard
flush chain inet scale_data managed_pre
NFT
  if [ -d "$work/journal" ]; then mv "$work/journal" "$work/journal-$trial"; fi
  GOMAXPROCS=1 "$media/routedscale" install "$work" "$node" "$installation" > "$work/install.json"
  native=$(nft list table inet scale_data | sha256sum | cut -d ' ' -f 1)
  if [ "$installation" = baseline ] && [ ! -e "$work/baseline-native" ]; then
    printf '%s\n' "$native" > "$work/baseline-native"
  fi
  test "$(cat "$work/baseline-native")" = "$native"
  ip netns exec sender env GOMAXPROCS=1 "$media/routedscale" verify
  printf '%s %s %s\n' "$trial" "$installation" "$native" > "$work/prepared"
  exit
fi

test "$mode" = measure
duration=$5
read -r prepared_trial prepared_installation native < "$work/prepared"
test "$prepared_trial" = "$trial" && test "$prepared_installation" = "$installation"
cpu() { awk 'NR==1 {for(i=2;i<=9;i++) sum+=$i; print sum "," $5+$6}' /proc/stat; }
memory() { awk '/^MemTotal:/ {total=$2} /^MemAvailable:/ {available=$2} END {print total "," available}' /proc/meminfo; }
packets() { tr '\n' ',' < /sys/class/net/chosen/statistics/tx_packets; cat /sys/class/net/chosen/statistics/rx_packets; }
cpu_before=$(cpu)
memory_before=$(memory)
packets_before=$(packets)
traffic=$(ip netns exec sender env GOMAXPROCS=1 "$media/routedscale" measure "$duration")
cpu_after=$(cpu)
memory_after=$(memory)
packets_after=$(packets)
receipt=null
if [ "$installation" = product ]; then receipt=$(cat "$work/install.json"); fi
printf 'SCALE_SAMPLE={"node":"%s","trial":%s,"installation":"%s","nativeRulesSha256":"%s","cpuBefore":[%s],"cpuAfter":[%s],"memoryBeforeKiB":[%s],"memoryAfterKiB":[%s],"packetsBefore":[%s],"packetsAfter":[%s],"receipt":%s,"traffic":%s}\n' \
  "$node" "$trial" "$installation" "$native" "$cpu_before" "$cpu_after" "$memory_before" "$memory_after" "$packets_before" "$packets_after" "$receipt" "$traffic"
