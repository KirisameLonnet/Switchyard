#!/bin/sh
# A private IPv4 and IPv6 route, main fallback and two real BIRD exports.
set -eu
if [ "${1:-}" != --inside ]; then
  mode=${1:-observe}
  case "$mode" in observe|compile|range|egress) ;; *) exit 2 ;; esac
  : "${SWITCHYARD_BIRD_ROOT:?set SWITCHYARD_BIRD_ROOT to the verified BIRD toolkit prefix}"
  [ -x "$SWITCHYARD_BIRD_ROOT/usr/bin/bird" ]
  [ -x "$SWITCHYARD_BIRD_ROOT/usr/bin/birdc" ]
  [ -x "$SWITCHYARD_BIRD_ROOT/usr/bin/tcpdump" ]
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/switchyard" ./cmd/switchyard
  if [ "$mode" = range ]; then
    GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/route-stability-test" ./internal/inventory
  elif [ "$mode" = egress ]; then
    GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/egress-test" ./internal/platform/linuxroute
  fi
  unshare --user --map-root-user --net --mount --propagation private "$root/internal/integration/linux/test_bird_route_isolated.sh" \
    --inside "$work" "$(readlink /proc/self/ns/net)" "$SWITCHYARD_BIRD_ROOT" "$mode"
  exit
fi

work=$2
parent_ns=$3
bird_root=$4
mode=$5
umask 077
if [ "$(id -u)" != 0 ] || [ "$(readlink /proc/self/ns/net)" = "$parent_ns" ] ||
   ! awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map ||
   [ "$(ip -j link show | jq -r 'map(.ifname) | join(",")')" != lo ] ||
   ! nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null; then
  echo 'private route fixture preconditions failed' >&2
  exit 1
fi

children=''
bird_pid=''
capture_pid=''
cleanup() {
  for pid in "$capture_pid" "$bird_pid" $children; do
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; fi
  done
}
trap cleanup EXIT HUP INT TERM
start_endpoint() {
  name=$1
  mkfifo "$work/$name.fifo"
  unshare --net sh -c 'touch "$1"; exec cat "$2"' sh "$work/$name.ready" "$work/$name.fifo" &
  endpoint=$!
  children="$children $endpoint"
  for attempt in $(seq 1 60); do
    if [ -f "$work/$name.ready" ]; then break; fi
    sleep .05
  done
  endpoint_ns=$(readlink "/proc/$endpoint/ns/net")
  if [ ! -f "$work/$name.ready" ] || [ "$endpoint_ns" = "$parent_ns" ] ||
     [ "$endpoint_ns" = "$(readlink /proc/self/ns/net)" ]; then
    echo 'private route endpoint failed to start' >&2
    return 1
  fi
  ip link add "$name" type veth peer name "peer_$name"
  ip link set "peer_$name" netns "$endpoint"
  ip link set "$name" up
  nsenter -t "$endpoint" -n ip link set lo up
  nsenter -t "$endpoint" -n ip link set "peer_$name" up
}
start_endpoint lan
sender=$endpoint
start_endpoint chosen
chosen=$endpoint
start_endpoint fallback
fallback=$endpoint

ip addr add 192.0.2.1/24 dev lan
ip -6 addr add 2001:db8:1::1/64 dev lan nodad
nsenter -t "$sender" -n ip addr add 192.0.2.2/24 dev peer_lan
nsenter -t "$sender" -n ip addr add 192.0.2.3/24 dev peer_lan
nsenter -t "$sender" -n ip -6 addr add 2001:db8:1::2/64 dev peer_lan nodad
nsenter -t "$sender" -n ip -6 addr add 2001:db8:1::3/64 dev peer_lan nodad
nsenter -t "$sender" -n ip route add default via 192.0.2.1
nsenter -t "$sender" -n ip -6 route add default via 2001:db8:1::1

configure_egress() {
  device=$1
  endpoint=$2
  router4=$3
  host4=$4
  router6=$5
  host6=$6
  ip addr add "$router4/30" dev "$device"
  ip -6 addr add "$router6/64" dev "$device" nodad
  nsenter -t "$endpoint" -n ip addr add "$host4/30" dev "peer_$device"
  nsenter -t "$endpoint" -n ip -6 addr add "$host6/64" dev "peer_$device" nodad
  nsenter -t "$endpoint" -n ip addr add 203.0.113.80/32 dev lo
  nsenter -t "$endpoint" -n ip -6 addr add 2001:db8:80::1/128 dev lo nodad
  nsenter -t "$endpoint" -n ip route add 192.0.2.0/24 via "$router4"
  nsenter -t "$endpoint" -n ip -6 route add 2001:db8:1::/64 via "$router6"
}
configure_egress chosen "$chosen" 198.51.100.1 198.51.100.2 2001:db8:2::1 2001:db8:2::2
configure_egress fallback "$fallback" 198.51.100.5 198.51.100.6 2001:db8:3::1 2001:db8:3::2
ip route add default via 198.51.100.6 dev fallback
ip -6 route add default via 2001:db8:3::2 dev fallback
printf '1\n' > /proc/sys/net/ipv4/ip_forward
printf '1\n' > /proc/sys/net/ipv6/conf/all/forwarding
for scope in all lan chosen fallback; do
  printf '0\n' > "/proc/sys/net/ipv4/conf/$scope/rp_filter"
done

for family in -4 -6; do
  ip "$family" rule add priority 100 fwmark 0x12/0xff table 101
  ip "$family" rule add priority 110 fwmark 0x12/0xff type unreachable
done
nft -f - <<'EOF_NFT'
add table inet route_fixture
add counter inet route_fixture preferred4
add counter inet route_fixture preferred6
add counter inet route_fixture leak4
add counter inet route_fixture leak6
add chain inet route_fixture pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet route_fixture observed { type filter hook forward priority 0; policy accept; }
add rule inet route_fixture pre iifname "lan" meta mark set 0x1000
add rule inet route_fixture pre iifname "lan" ip saddr 192.0.2.2 meta mark set (meta mark & 0xffffff00) | 0x12
add rule inet route_fixture pre iifname "lan" ip6 saddr 2001:db8:1::2 meta mark set (meta mark & 0xffffff00) | 0x12
add rule inet route_fixture observed oifname "chosen" ip saddr 192.0.2.2 meta mark 0x1012 counter name preferred4
add rule inet route_fixture observed oifname "chosen" ip6 saddr 2001:db8:1::2 meta mark 0x1012 counter name preferred6
add rule inet route_fixture observed oifname "fallback" ip saddr 192.0.2.2 counter name leak4
add rule inet route_fixture observed oifname "fallback" ip6 saddr 2001:db8:1::2 counter name leak6
EOF_NFT

cat > "$work/bird.conf" <<'EOF_BIRD'
log stderr all;
router id 192.0.2.1;
ipv4 table leased4;
ipv6 table leased6;
protocol device { scan time 1; }
protocol static target4 { ipv4 { table leased4; }; route 0.0.0.0/0 via 198.51.100.2; }
protocol static target6 { ipv6 { table leased6; }; route ::/0 via 2001:db8:2::2; }
protocol kernel leased_kernel4 { kernel table 101; ipv4 { table leased4; import none; export all; }; scan time 1; }
protocol kernel leased_kernel6 { kernel table 101; ipv6 { table leased6; import none; export all; }; scan time 1; }
EOF_BIRD
bird() { LD_LIBRARY_PATH="$bird_root/usr/lib" "$bird_root/usr/bin/bird" "$@"; }
birdc() { LD_LIBRARY_PATH="$bird_root/usr/lib" "$bird_root/usr/bin/birdc" -s "$work/bird.ctl" "$@"; }
bird --version
bird -p -c "$work/bird.conf"
start_bird() {
  LD_LIBRARY_PATH="$bird_root/usr/lib" "$bird_root/usr/bin/bird" -f -s "$work/bird.ctl" -P "$work/bird.pid" -c "$work/bird.conf" > "$work/bird.log" 2>&1 &
  bird_pid=$!
}
start_bird

wait_for_exports() {
  for attempt in $(seq 1 70); do
    v4=$(ip -4 -j route show table 101 2>/dev/null | jq -r '[.[] | select(.dst=="default" and .protocol=="bird")] | length')
    v6=$(ip -6 -j route show table 101 2>/dev/null | jq -r '[.[] | select(.dst=="default" and .protocol=="bird")] | length')
    if [ "${v4:-0}" = "$1" ] && [ "${v6:-0}" = "$1" ]; then return; fi
    if ! kill -0 "$bird_pid" 2>/dev/null; then break; fi
    sleep .1
  done
  echo "BIRD exports did not reach expected count $1 for both families" >&2
  tail -n 15 "$work/bird.log" >&2
  return 1
}
wait_for_exports 1
if [ "$mode" = egress ]; then
  source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  . "$source_dir/egress_bird_fixture.sh"
  exercise_bird_egress
  exit
fi
set -- $(stat -Lc '%d %i' /proc/self/ns/net)
jq -n --argjson dev "$1" --argjson inode "$2" '{
  namespaceDevice:$dev, namespaceInode:$inode, ingress:"lan", egress:"chosen",
  mark:18, mask:255, table:101, lookupPriority:100, terminalPriority:110,
  packets:[
    {source:"192.0.2.2",destination:"203.0.113.80",gateway:"198.51.100.2"},
    {source:"2001:db8:1::2",destination:"2001:db8:80::1",gateway:"2001:db8:2::2"}
  ]}' > "$work/lease.json"
inspect() { "$work/switchyard" node-route-inspect --config "$work/lease.json"; }
expect_rejected() {
  if "$work/switchyard" node-route-inspect --config "${2:-$work/lease.json}" > "$work/inspect-rejected" 2>&1 ||
     ! grep -qx "$1" "$work/inspect-rejected"; then
    cat "$work/inspect-rejected" >&2
    return 1
  fi
}
if ! inspect > "$work/initial.json"; then
  ip -4 -j rule show >&2
  ip -6 -j rule show >&2
  exit 1
fi
jq -e '.families == ["ipv4","ipv6"] and .table == 101 and .ingressIfIndex != .egressIfIndex' "$work/initial.json" >/dev/null
jq '.namespaceInode=1' "$work/lease.json" > "$work/wrong-namespace.json"
expect_rejected 'route inspection namespace or interface does not match' "$work/wrong-namespace.json"
jq '.packets[0].gateway="198.51.100.6"' "$work/lease.json" > "$work/wrong-gateway.json"
expect_rejected 'leased BIRD path could not be verified' "$work/wrong-gateway.json"
ip -4 rule add priority 105 fwmark 0x12/0xff table main
expect_rejected 'leased RPDB lookup and terminal rule could not be verified'
ip -4 rule del priority 105 fwmark 0x12/0xff table main
if [ "$mode" = range ]; then
  jq '.packets[0].destination = "203.0.113.72" | .packets[0].destinationLast = "203.0.113.88" |
    .packets[1].destinationLast = "2001:db8:80::fe"' "$work/lease.json" > "$work/range-lease.json"
  inspect_range() { "$work/switchyard" node-route-inspect --config "$work/range-lease.json"; }
  if ! inspect_range > "$work/range-observation.json"; then
    ip -4 details route show table 101 >&2
    ip -6 details route show table 101 >&2
    exit 1
  fi
  jq -e '.verifiedDestinationRanges == 2 and .families == ["ipv4","ipv6"]' "$work/range-observation.json" >/dev/null
  jq '.packets[0].destinationLast = null' "$work/range-lease.json" > "$work/malformed-range.json"
  expect_rejected 'invalid private node route configuration' "$work/malformed-range.json"
  ip -4 route add blackhole 203.0.113.81/32 table 101
  inspect >/dev/null
  expect_rejected 'leased BIRD path does not cover the destination range' "$work/range-lease.json"
  ip -4 route del blackhole 203.0.113.81/32 table 101
  ip -6 route add prohibit 2001:db8:80::48/128 table 101
  inspect >/dev/null
  expect_rejected 'leased BIRD path does not cover the destination range' "$work/range-lease.json"
  ip -6 route del prohibit 2001:db8:80::48/128 table 101
  ip -4 addr add 203.0.113.82/32 dev lo
  expect_rejected 'leased BIRD path does not cover the destination range' "$work/range-lease.json"
  ip -4 addr del 203.0.113.82/32 dev lo
  ip -4 route add default table 101 metric 9000 nexthop via 198.51.100.2 dev chosen nexthop via 198.51.100.6 dev fallback
  expect_rejected 'leased BIRD path does not cover the destination range' "$work/range-lease.json"
  ip -4 route del default table 101 metric 9000
  inspect_range | jq -e '.verifiedDestinationRanges == 2' >/dev/null
  SWITCHYARD_STABILITY_PARENT_NS="$parent_ns" "$work/route-stability-test" -test.run '^TestIsolatedRouteChangesInvalidateStableRead$' -test.v
  printf '%s\n' 'official inspector proved both ranges and rejected interior IPv4/IPv6 exceptions, a local address and ECMP'
  exit
fi
if [ "$mode" = compile ]; then
  source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  . "$source_dir/host_route_fixture.sh"
  install_compiled_route_fixture
fi

probe() {
  exit_status=0
  nsenter -t "$sender" -n ping -I "$2" -c 1 -W 2 "$3" > "$work/ping.log" 2>&1 || exit_status=$?
  if [ "$exit_status" -ne "$4" ]; then
    cat "$work/ping.log" >&2
    return 1
  fi
  printf '%s %s -> %s exit=%s\n' "$1" "$2" "$3" "$exit_status"
}
counter() { nft -j list counter inet route_fixture "$1" | jq -er '[.nftables[] | .counter | select(. != null)][0].packets'; }
LD_LIBRARY_PATH="$bird_root/usr/lib" "$bird_root/usr/bin/tcpdump" -Z root -ni fallback -U -w "$work/leak.pcap" \
  '(src host 192.0.2.2 and dst host 203.0.113.80) or (src host 2001:db8:1::2 and dst host 2001:db8:80::1)' \
  > "$work/capture.log" 2>&1 &
capture_pid=$!
for attempt in $(seq 1 50); do
  if grep -q 'listening on fallback' "$work/capture.log"; then break; fi
  if ! kill -0 "$capture_pid" 2>/dev/null; then break; fi
  sleep .1
done
if ! grep -q 'listening on fallback' "$work/capture.log"; then cat "$work/capture.log" >&2; exit 1; fi
probe selected 192.0.2.2 203.0.113.80 0
probe selected 2001:db8:1::2 2001:db8:80::1 0
[ "$(counter preferred4)" -gt 0 ]
[ "$(counter preferred6)" -gt 0 ]
[ "$(counter leak4)" -eq 0 ]
[ "$(counter leak6)" -eq 0 ]
if [ "$mode" = compile ]; then
  for endpoint in "$chosen" "$fallback"; do
    nsenter -t "$endpoint" -n ip addr add 203.0.113.81/32 dev lo
    nsenter -t "$endpoint" -n ip -6 addr add 2001:db8:80::2/128 dev lo nodad
  done
  probe outside-proof 192.0.2.2 203.0.113.81 1
  probe outside-proof 2001:db8:1::2 2001:db8:80::2 1
  probe outside-proof-unrelated 192.0.2.3 203.0.113.81 0
  probe outside-proof-unrelated 2001:db8:1::3 2001:db8:80::2 0
  nft add rule inet route_fixture observed ip saddr 192.0.2.2 ip daddr 203.0.113.80 drop
  acl_handle=$(nft -a -j list chain inet route_fixture observed | jq -er '.nftables[-1].rule.handle')
  probe downstream-deny 192.0.2.2 203.0.113.80 1
  nft delete rule inet route_fixture observed handle "$acl_handle"
fi

birdc disable target4
birdc disable target6
wait_for_exports 0
expect_rejected 'leased BIRD path could not be verified'
probe withdrawn 192.0.2.2 203.0.113.80 1
probe withdrawn 2001:db8:1::2 2001:db8:80::1 1
probe unrelated 192.0.2.3 203.0.113.80 0
probe unrelated 2001:db8:1::3 2001:db8:80::1 0
[ "$(counter leak4)" -eq 0 ]
[ "$(counter leak6)" -eq 0 ]

for family in -4 -6; do ip "$family" rule del priority 110 fwmark 0x12/0xff type unreachable; done
expect_rejected 'leased RPDB lookup and terminal rule could not be verified'
if [ "$mode" = compile ]; then
  probe removed-control 192.0.2.2 203.0.113.80 1
  probe removed-control 2001:db8:1::2 2001:db8:80::1 1
  expected_leaks=0
else
  probe removed-control 192.0.2.2 203.0.113.80 0
  probe removed-control 2001:db8:1::2 2001:db8:80::1 0
  expected_leaks=1
fi
[ "$(counter leak4)" -eq "$expected_leaks" ]
[ "$(counter leak6)" -eq "$expected_leaks" ]
for family in -4 -6; do ip "$family" rule add priority 110 fwmark 0x12/0xff type unreachable; done
birdc enable target4
birdc enable target6
wait_for_exports 1
inspect > "$work/restored.json"
cmp "$work/initial.json" "$work/restored.json"
probe restored 192.0.2.2 203.0.113.80 0
probe restored 2001:db8:1::2 2001:db8:80::1 0

ip link set chosen down
expect_rejected 'route inspection namespace or interface does not match'
probe link-down 192.0.2.2 203.0.113.80 1
probe link-down 2001:db8:1::2 2001:db8:80::1 1
ip link set chosen up
ip -6 addr replace 2001:db8:2::1/64 dev chosen nodad
wait_for_exports 1
inspect > "$work/link-restored.json"
cmp "$work/initial.json" "$work/link-restored.json"

kill "$bird_pid"
wait "$bird_pid"
bird_pid=''
wait_for_exports 0
expect_rejected 'leased BIRD path could not be verified'
probe daemon-down 192.0.2.2 203.0.113.80 1
probe daemon-down 2001:db8:1::2 2001:db8:80::1 1
probe unrelated 192.0.2.3 203.0.113.80 0
probe unrelated 2001:db8:1::3 2001:db8:80::1 0
start_bird
wait_for_exports 1
inspect > "$work/daemon-restored.json"
cmp "$work/initial.json" "$work/daemon-restored.json"
probe daemon-restored 192.0.2.2 203.0.113.80 0
probe daemon-restored 2001:db8:1::2 2001:db8:80::1 0

kill -INT "$capture_pid"
wait "$capture_pid"
capture_pid=''
LD_LIBRARY_PATH="$bird_root/usr/lib" "$bird_root/usr/bin/tcpdump" -n -r "$work/leak.pcap" > "$work/observed-packets" 2> "$work/read-capture.log"
[ "$(wc -l < "$work/observed-packets")" -eq "$((2 * expected_leaks))" ]
[ "$(counter leak4)" -eq "$expected_leaks" ]
[ "$(counter leak6)" -eq "$expected_leaks" ]
if [ "$mode" = compile ]; then
  echo 'compiler forward protection blocked every managed fallback packet and preserved the downstream ACL'
else
  echo 'fallback packet capture saw only the two deliberate negative-control leaks with both terminal rules removed'
fi
echo 'BIRD route admission and native terminal guard verified for IPv4/IPv6'
