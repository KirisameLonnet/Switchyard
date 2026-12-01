#!/bin/sh
# Compiled scoped return proofs and actual TCP across two private Linux routers.
# No host interfaces, named namespaces, Docker, virtual machines or production
# configuration are used. This does not exercise Work or a PF installation.
set -eu
umask 077
if [ "${1:-}" != --network ]; then
  test "$#" -eq 1
  test "$(id -u)" -ne 0
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  fixture=$(CDPATH= cd -- "$1" && pwd)
  work=$(mktemp -d /tmp/swy-linux-return.XXXXXX)
  finish() {
    result=$?
    if [ "$result" -ne 0 ] || [ "${SWITCHYARD_KEEP_TEST_LOGS:-0}" = 1 ]; then
      printf 'Private Linux return fixture files at %s\n' "$work"
    else
      rm -rf -- "$work"
    fi
  }
  trap finish EXIT
  trap 'exit 1' HUP INT TERM
  for file in ingress.json transit.json plan-hash tenant; do cp "$fixture/$file" "$work/$file"; done
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/returnprobe" ./internal/integration/linux/returnprobe
  GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/packets" ./internal/integration/linux/routedprobe
  unshare --user --map-root-user --net --pid --mount-proc --kill-child \
    "$root/internal/integration/linux/test_mixed_linux_return_isolated.sh" --network "$work" "$(readlink /proc/self/ns/net)"
  exit
fi

test "$#" -eq 3
work=$2
host_ns=$3
ingress_ns=$(readlink /proc/self/ns/net)
test "$(id -u)" -eq 0
test "$ingress_ns" != "$host_ns"
test "$(ip -o link show | wc -l)" -eq 1
awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map
printf '1\n' > /proc/sys/net/ipv6/conf/default/addr_gen_mode
nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null
IFS= read -r plan_hash < "$work/plan-hash"
IFS= read -r tenant < "$work/tenant"
case "$plan_hash" in *[!0-9a-f]*|'') exit 2 ;; esac
test "${#plan_hash}" -eq 64
test -n "$tenant"
children=''
reap() {
  for pid in $children; do kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; done
}
trap reap EXIT
trap 'exit 1' HUP INT TERM
start_namespace() {
  name=$1
  mkfifo "$work/$name.hold"
  unshare --net sh -ec 'touch "$1"; exec cat "$2"' sh "$work/$name.ready" "$work/$name.hold" &
  endpoint=$!
  children="$endpoint $children"
  for attempt in $(seq 1 60); do
    if [ -f "$work/$name.ready" ]; then break; fi
    kill -0 "$endpoint"
    sleep .05
  done
  test -f "$work/$name.ready"
  endpoint_ns=$(readlink "/proc/$endpoint/ns/net")
  test "$endpoint_ns" != "$host_ns"
  test "$endpoint_ns" != "$ingress_ns"
  test "$(nsenter -t "$endpoint" -n ip -o link show | wc -l)" -eq 1
  nsenter -t "$endpoint" -n sh -ec 'printf "1\n" > /proc/sys/net/ipv6/conf/default/addr_gen_mode'
  nsenter -t "$endpoint" -n ip link set lo up
}
start_namespace source
source_pid=$endpoint
start_namespace transit
transit_pid=$endpoint
start_namespace destination
destination_pid=$endpoint
in_source() { nsenter -t "$source_pid" -n "$@"; }
in_transit() { nsenter -t "$transit_pid" -n "$@"; }
in_destination() { nsenter -t "$destination_pid" -n "$@"; }

ip link set lo up
ip link add lan type veth peer name pf-link
ip link set pf-link netns "$transit_pid"
ip link add chosen type veth peer name destination-lan
ip link set destination-lan netns "$destination_pid"
in_transit ip link add lan-out type veth peer name source-lan
in_transit ip link set source-lan netns "$source_pid"
for link in lan chosen; do ip link set "$link" up; done
for link in pf-link lan-out; do in_transit ip link set "$link" up; done
in_source ip link set source-lan up
in_destination ip link set destination-lan up
for runner in '' in_transit; do
  $runner sh -ec '
    printf "0\n" > /proc/sys/net/ipv4/conf/all/rp_filter
    printf "0\n" > /proc/sys/net/ipv4/conf/default/rp_filter
    printf "1\n" > /proc/sys/net/ipv4/ip_forward
    printf "1\n" > /proc/sys/net/ipv6/conf/all/forwarding'
done
ip addr add 198.51.100.2/24 dev lan
ip -6 addr add 2001:db8:2::2/64 dev lan nodad
ip addr add 203.0.113.1/24 dev chosen
ip -6 addr add 2001:db8:3::1/64 dev chosen nodad
ip route add 192.0.2.0/24 via 198.51.100.1 dev lan
ip -6 route add 2001:db8:1::/64 via 2001:db8:2::1 dev lan
in_transit ip addr add 198.51.100.1/24 dev pf-link
in_transit ip -6 addr add 2001:db8:2::1/64 dev pf-link nodad
in_transit ip addr add 192.0.2.1/24 dev lan-out
in_transit ip -6 addr add 2001:db8:1::1/64 dev lan-out nodad
in_transit ip route add 203.0.113.0/24 via 198.51.100.2 dev pf-link
in_transit ip -6 route add 2001:db8:3::/64 via 2001:db8:2::2 dev pf-link
for host in 2 3; do
  in_source ip addr add "192.0.2.$host/24" dev source-lan
  in_source ip -6 addr add "2001:db8:1::$host/64" dev source-lan nodad
done
in_source ip route add default via 192.0.2.1 dev source-lan
in_source ip -6 route add default via 2001:db8:1::1 dev source-lan
in_destination ip addr add 203.0.113.80/24 dev destination-lan
in_destination ip -6 addr add 2001:db8:3::80/64 dev destination-lan nodad
in_destination ip route add default via 203.0.113.1 dev destination-lan
in_destination ip -6 route add default via 2001:db8:3::1 dev destination-lan

# Resolve each native IPv6 adjacency before the bounded TCP measurements.
# This uses normal neighbor discovery, without a static neighbor override.
for host in 2 3; do
  in_source ping -6 -n -c 1 -W 3 -I "2001:db8:1::$host" 2001:db8:1::1 >/dev/null
done
in_transit ping -6 -n -c 1 -W 3 -I pf-link 2001:db8:2::2 >/dev/null
ping -6 -n -c 1 -W 3 -I chosen 2001:db8:3::80 >/dev/null

# Native fixture ACLs expose a permitted port and keep another listening port
# denied. The compiled proof is checked independently; these are not installed
# by a Switchyard node and are not evidence for product policy execution.
install_fixture_acl() {
  input=$1 output=$2
  shift 2
  "$@" nft -f - <<NFT
table inet linux_return_fixture {
  counter send4 {}
  counter send6 {}
  counter reply4 {}
  counter reply6 {}
  chain forwarding {
    type filter hook forward priority filter; policy drop;
    iifname "$input" oifname "$output" ip saddr { 192.0.2.2, 192.0.2.3 } ip daddr 203.0.113.80 tcp dport 4443 counter name send4 accept
    iifname "$input" oifname "$output" ip6 saddr { 2001:db8:1::2, 2001:db8:1::3 } ip6 daddr 2001:db8:3::80 tcp dport 4443 counter name send6 accept
    iifname "$output" oifname "$input" ip saddr 203.0.113.80 ip daddr { 192.0.2.2, 192.0.2.3 } tcp sport 4443 counter name reply4 accept
    iifname "$output" oifname "$input" ip6 saddr 2001:db8:3::80 ip6 daddr { 2001:db8:1::2, 2001:db8:1::3 } tcp sport 4443 counter name reply6 accept
  }
}
NFT
}
install_fixture_acl lan chosen
install_fixture_acl lan-out pf-link in_transit
in_destination "$work/packets" echo tcp4 203.0.113.80:4443 tcp4 203.0.113.80:4444 \
  tcp6 '[2001:db8:3::80]:4443' tcp6 '[2001:db8:3::80]:4444' > "$work/listeners.log" 2>&1 &
listeners=$!
children="$listeners $children"
for attempt in $(seq 1 60); do
  if grep -qx ready "$work/listeners.log"; then break; fi
  kill -0 "$listeners"
  sleep .05
done
grep -qx ready "$work/listeners.log"

observe() {
  node=$1 expectation=$2
  if [ "$node" = transit ]; then
    in_transit "$work/returnprobe" "$work/transit.json" "$tenant" linux-transit ns "$plan_hash" "$host_ns" provider "$expectation"
  else
    "$work/returnprobe" "$work/ingress.json" "$tenant" linux-ingress ns "$plan_hash" "$host_ns" consumer "$expectation"
  fi
}
packets() {
  expected=$1 family=$2 host=$3 port=$4
  if [ "$family" = 4 ]; then source="192.0.2.$host"; target="203.0.113.80:$port"; else source="2001:db8:1::$host"; target="[2001:db8:3::80]:$port"; fi
  if [ "$expected" = allow ]; then
    in_source "$work/packets" roundtrip "tcp$family" "$target" 256 "$source"
  else
    if in_source "$work/packets" roundtrip "tcp$family" "$target" 256 "$source" > "$work/denied.out" 2> "$work/denied.err"; then
      echo 'native denied path unexpectedly passed' >&2; exit 1
    fi
    test ! -s "$work/denied.out"
    grep -q 'timeout' "$work/denied.err"
  fi
  printf 'TCP IPv%s source %s to %s: %s\n' "$family" "$source" "$target" "$expected"
}

observe ingress ready
observe transit ready
for family in 4 6; do
  packets allow "$family" 2 4443
  packets allow "$family" 3 4443
  packets deny "$family" 2 4444
done
for runner in '' in_transit; do
  $runner nft -j list counters table inet linux_return_fixture | jq -e \
    '[.nftables[] | .counter? | select(.name == "send4" or .name == "send6" or .name == "reply4" or .name == "reply6") | .packets] | length == 4 and all(. > 0)' >/dev/null
done

# A more-specific provider return path breaks only the selected family/source.
in_transit ip route add 192.0.2.2/32 via 192.0.2.254 dev lan-out
observe transit return
observe ingress ready
packets deny 4 2 4443
packets allow 6 2 4443
packets allow 4 3 4443
in_transit ip route del 192.0.2.2/32 via 192.0.2.254 dev lan-out
in_transit ip -6 route add 2001:db8:1::2/128 via 2001:db8:1::bad dev lan-out
observe transit return
observe ingress ready
packets deny 6 2 4443
packets allow 4 2 4443
packets allow 6 3 4443
in_transit ip -6 route del 2001:db8:1::2/128 via 2001:db8:1::bad dev lan-out

# The consumer must preserve the exact frozen gateway and prefix.
ip route replace 192.0.2.0/24 via 198.51.100.254 dev lan
observe ingress return
observe transit ready
packets deny 4 2 4443
packets allow 6 2 4443
ip route replace 192.0.2.0/24 via 198.51.100.1 dev lan
ip route add 192.0.2.2/32 via 198.51.100.1 dev lan
observe ingress return
ip route del 192.0.2.2/32 via 198.51.100.1 dev lan

in_transit ip link set lan-out mtu 1300
observe transit scope
in_transit ip link set lan-out mtu 1500
observe ingress ready
observe transit ready
for family in 4 6; do packets allow "$family" 2 4443; packets deny "$family" 2 4444; done
printf 'Compiled Linux-origin return projections and two native Linux routers verified IPv4/IPv6 return faults and recovery.\n'
