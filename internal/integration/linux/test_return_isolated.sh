#!/bin/sh
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/linux-return.test" ./internal/platform/linuxroute
  unshare --user --map-root-user --net "$root/internal/integration/linux/test_return_isolated.sh" \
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
for link in swy-lan swy-lan-peer swy-wan swy-wan-peer; do
  ip link set "$link" up
done
ip addr add 192.0.2.1/24 dev swy-lan
ip addr add 198.51.100.1/24 dev swy-wan
ip -6 addr add 2001:db8:1::1/64 dev swy-lan nodad
ip -6 addr add 2001:db8:2::1/64 dev swy-wan nodad

verify() {
  printf '%s\n' "$1"
  SWITCHYARD_RETURN_PARENT_NS="$3" SWITCHYARD_RETURN_CASE="$1" "$2" -test.v -test.run '^TestInspectReturnProgramIsolated$'
}

verify ready "$2" "$3"
verify wrong-namespace "$2" "$3"
verify wrong-table "$2" "$3"

ip route del 192.0.2.0/24 dev swy-lan
ip route add 192.0.2.0/24 via 192.0.2.100 dev swy-lan onlink
verify ipv4-gateway "$2" "$3"
ip route del 192.0.2.0/24 dev swy-lan
ip route add 192.0.2.0/24 dev swy-lan proto kernel scope link src 192.0.2.1

ip -6 route add 2001:db8:1::10/128 dev swy-lan
verify ipv6-specific "$2" "$3"
ip -6 route del 2001:db8:1::10/128 dev swy-lan

ip route add 192.0.2.20/32 dev swy-lan
verify middle-more-specific "$2" "$3"
ip route del 192.0.2.20/32 dev swy-lan

ip rule add priority 50 from 198.51.100.2 lookup 100
verify source-selector "$2" "$3"
ip rule del priority 50

ip route add 192.0.2.10/32 nexthop via 192.0.2.100 dev swy-lan onlink \
  nexthop via 192.0.2.101 dev swy-lan onlink
verify multipath "$2" "$3"
ip route del 192.0.2.10/32

verify ready "$2" "$3"
ip link set swy-lan down
verify missing-link "$2" "$3"
