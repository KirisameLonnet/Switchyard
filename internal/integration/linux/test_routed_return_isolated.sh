#!/bin/sh
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/linux-return.test" ./internal/platform/linuxroute
  unshare --user --map-root-user --net "$root/internal/integration/linux/test_routed_return_isolated.sh" \
    --inside "$work/linux-return.test" "$(readlink /proc/self/ns/net)"
  exit
fi
test "$#" -eq 3
test "$(id -u)" = 0
test "$(readlink /proc/self/ns/net)" != "$3"
test "$(ip -o link show | wc -l)" -eq 1
awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map
printf '1\n' > /proc/sys/net/ipv4/ip_forward
printf '1\n' > /proc/sys/net/ipv6/conf/all/forwarding
printf '0\n' > /proc/sys/net/ipv4/conf/all/rp_filter
printf '0\n' > /proc/sys/net/ipv4/conf/default/rp_filter
printf '1\n' > /proc/sys/net/ipv6/conf/default/addr_gen_mode
ip link set lo up
ip link add swy-lan type veth peer name swy-lan-peer
ip link add swy-wan type veth peer name swy-wan-peer
for link in swy-lan swy-lan-peer swy-wan swy-wan-peer; do ip link set "$link" up; done
ip addr add 198.51.101.1/29 dev swy-lan
ip addr add 198.51.100.1/24 dev swy-wan
ip -6 addr add 2001:db8:11::1/64 dev swy-lan nodad
ip -6 addr add 2001:db8:2::1/64 dev swy-wan nodad
ip route add 192.0.2.0/24 via 198.51.101.2 dev swy-lan
ip -6 route add 2001:db8:1::/64 via 2001:db8:11::2 dev swy-lan
verify() {
  printf '%s\n' "$1"
  SWITCHYARD_ROUTED_RETURN_PARENT_NS="$3" SWITCHYARD_ROUTED_RETURN_CASE="$1" "$2" -test.v -test.run '^TestInspectRoutedReturnProgramIsolated$'
}
for mode in ready wrong-v4-hop wrong-v6-prefix wrong-table legacy-refuse-gateway; do verify "$mode" "$2" "$3"; done
ip addr add 198.51.101.2/32 dev swy-lan
verify gateway-local "$2" "$3"
ip addr del 198.51.101.2/32 dev swy-lan
ip route del 192.0.2.0/24
ip route del 198.51.101.0/29 dev swy-lan
ip route add 192.0.2.0/24 via 198.51.101.2 dev swy-lan onlink
verify onlink-bypass "$2" "$3"
ip route del 192.0.2.0/24
ip route add 198.51.101.0/29 dev swy-lan proto kernel scope link src 198.51.101.1
ip route add 192.0.2.0/24 via 198.51.101.2 dev swy-lan
ip route add 192.0.2.20/32 via 198.51.101.3 dev swy-lan
verify middle-specific "$2" "$3"
ip route del 192.0.2.20/32
ip -6 route add blackhole 2001:db8:1::20/128
verify v6-blackhole "$2" "$3"
ip -6 route del blackhole 2001:db8:1::20/128
ip rule add priority 50 from 198.51.100.2 lookup 100
verify source-selector "$2" "$3"
ip rule del priority 50
ip route replace 192.0.2.0/24 nexthop via 198.51.101.2 dev swy-lan nexthop via 198.51.101.3 dev swy-lan
verify multipath "$2" "$3"
ip route replace 192.0.2.0/24 via 198.51.101.2 dev swy-lan
ip route del 192.0.2.0/24
ip -6 route del 2001:db8:1::/64
ip route add default via 198.51.101.2 dev swy-lan
ip -6 route add default via 2001:db8:11::2 dev swy-lan
verify default "$2" "$3"
ip route del default
ip -6 route del default
ip route add 192.0.2.0/24 via 198.51.101.2 dev swy-lan
ip -6 route add 2001:db8:1::/64 via 2001:db8:11::2 dev swy-lan
ip -6 addr add fe80::10/64 dev swy-lan nodad
ip -6 addr add fe80::20/64 dev swy-wan nodad
ip -6 route replace 2001:db8:1::/64 via fe80::100 dev swy-lan
verify link-local "$2" "$3"
ip -6 addr add fe80::100/64 dev swy-wan nodad
verify link-local-other-device-local "$2" "$3"
ip -6 addr del fe80::100/64 dev swy-wan
ip -6 addr add fe80::100/64 dev swy-lan nodad
verify link-local-owned "$2" "$3"
ip -6 addr del fe80::100/64 dev swy-lan
ip -6 route replace 2001:db8:1::/64 via 2001:db8:11::2 dev swy-lan
verify ready "$2" "$3"
ip link set swy-lan down
verify missing-link "$2" "$3"
