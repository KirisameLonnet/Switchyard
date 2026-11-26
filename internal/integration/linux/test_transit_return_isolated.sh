#!/bin/sh
set -eu
if [ "${1:-}" != --inside ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/linux-transit.test" ./internal/platform/linuxroute
  unshare --user --map-root-user --net "$root/internal/integration/linux/test_transit_return_isolated.sh" \
    --inside "$work/linux-transit.test" "$(readlink /proc/self/ns/net)"
  exit
fi

test "$#" -eq 3
test "$(id -u)" = 0
test "$(readlink /proc/self/ns/net)" != "$3"
test "$(ip -o link show | wc -l)" -eq 1
awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map

printf '0\n' > /proc/sys/net/ipv4/conf/all/rp_filter
printf '0\n' > /proc/sys/net/ipv4/conf/default/rp_filter
printf '1\n' > /proc/sys/net/ipv6/conf/default/addr_gen_mode
ip link set lo up
ip link add pf-link type veth peer name pf-peer
ip link add lan-out type veth peer name lan-peer
for link in pf-link pf-peer lan-out lan-peer; do
  ip link set "$link" up
done
printf '1\n' > /proc/sys/net/ipv4/ip_forward
printf '1\n' > /proc/sys/net/ipv6/conf/all/forwarding
ip addr add 198.51.100.1/24 dev pf-link
ip addr add 192.0.2.1/24 dev lan-out
ip -6 addr add 2001:db8:20::1/64 dev pf-link nodad
ip -6 addr add 2001:db8:10::1/64 dev lan-out nodad
ip -6 addr add 2001:db8:30::1/64 dev lan-out nodad
ip route add 203.0.113.0/24 via 192.0.2.2 dev lan-out
ip -6 route add 2001:db8:40::/64 via 2001:db8:30::2 dev lan-out

verify() {
  printf 'Linux transit PrepareReturn: %s\n' "$1"
  SWITCHYARD_TRANSIT_PARENT_NS="$3" SWITCHYARD_TRANSIT_CASE="$1" "$2" -test.v -test.run '^TestInspectTransitReturnProgramIsolated$'
}

verify ready "$2" "$3"
verify wrong-table "$2" "$3"
verify wrong-namespace "$2" "$3"

ip route replace 203.0.113.0/24 via 192.0.2.3 dev lan-out
verify changed-gateway "$2" "$3"
ip route replace 203.0.113.0/24 via 192.0.2.2 dev lan-out

ip -6 route add 2001:db8:10::2/128 dev lan-out
verify wrong-prefix "$2" "$3"
ip -6 route del 2001:db8:10::2/128 dev lan-out

ip route add 192.0.2.2/32 dev lan-out
verify gateway-adjacency "$2" "$3"
ip route del 192.0.2.2/32 dev lan-out

ip rule add priority 50 from 198.51.100.40 lookup 100
verify source-selector "$2" "$3"
ip rule del priority 50

printf '0\n' > /proc/sys/net/ipv6/conf/pf-link/forwarding
verify router-disabled "$2" "$3"
printf '1\n' > /proc/sys/net/ipv6/conf/pf-link/forwarding

ip link set lan-out mtu 1300
verify mtu "$2" "$3"
ip link set lan-out mtu 1500
verify ready "$2" "$3"
