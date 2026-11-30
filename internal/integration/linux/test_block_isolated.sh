#!/bin/sh
# Exercise only a disposable network namespace and two child namespaces.
set -eu
if [ "${1:-}" != '--inside' ]; then
  mode=${1:-prepare}
  case "$mode" in prepare|apply|quorum|scope|binding) ;; *) exit 2;; esac
  root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
  work=$(mktemp -d)
  trap 'rm -rf -- "$work"' EXIT HUP INT TERM
  parent_net=$(readlink /proc/self/ns/net)
  cd "$root"
  GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/switchyard" ./cmd/switchyard
  if [ "$mode" = binding ]; then
    GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c -o "$work/binding-test" ./internal/agent
  fi
  if [ "$mode" != prepare ] && [ "$mode" != binding ]; then
    : "${SWITCHYARD_ETCD_TEST_ARCHIVE:?set SWITCHYARD_ETCD_TEST_ARCHIVE to the official etcd v3.6.17 linux/amd64 tarball}"
    archive_digest=$(sha256sum < "$SWITCHYARD_ETCD_TEST_ARCHIVE" | cut -d ' ' -f 1)
    [ "$archive_digest" = '5c6365e03d0c81f605458f3f9a115f6daaebca08d1fb42d3ab0f1a38fd30909c' ]
    for program in etcd etcdctl; do
      tar -xOzf "$SWITCHYARD_ETCD_TEST_ARCHIVE" "etcd-v3.6.17-linux-amd64/$program" > "$work/$program"
      chmod 0755 "$work/$program"
    done
  fi
  unshare --user --map-root-user --net --mount --propagation private \
    "$root/internal/integration/linux/test_block_isolated.sh" --inside "$work" "$parent_net" "$mode"
  exit
fi

work=$2
parent_net=$3
mode=$4
sender=''
receiver=''
test_etcd_processes=''
test_apply=''
test_waiter=''
cleanup() {
  for process in "$test_waiter" "$test_apply" $test_etcd_processes; do
    if [ -n "$process" ]; then kill -KILL "$process" 2>/dev/null || :; wait "$process" 2>/dev/null || :; fi
  done
  if [ -n "$sender" ]; then kill "$sender" 2>/dev/null || :; fi
  if [ -n "$receiver" ]; then kill "$receiver" 2>/dev/null || :; fi
  if [ -n "$sender" ]; then wait "$sender" 2>/dev/null || :; fi
  if [ -n "$receiver" ]; then wait "$receiver" 2>/dev/null || :; fi
}
trap cleanup EXIT HUP INT TERM
if [ "$(id -u)" != 0 ] || [ "$(readlink /proc/self/ns/net)" = "$parent_net" ] ||
   ! awk 'NR==1 {ok=($1==0 && $2!=0 && $3==1)} END {exit !(NR==1 && ok)}' /proc/self/uid_map ||
   [ "$(ip -j link show | jq -r 'map(.ifname) | join(",")')" != lo ] ||
   ! nft -j list ruleset | jq -e '.nftables | all(has("metainfo"))' >/dev/null; then
  echo 'isolated nftables preconditions failed' >&2
  exit 1
fi

mkfifo "$work/from.hold" "$work/to.hold"
unshare --net /bin/sh -c 'touch "$1"; exec cat "$2"' sh "$work/from.ready" "$work/from.hold" &
sender=$!
unshare --net /bin/sh -c 'touch "$1"; exec cat "$2"' sh "$work/to.ready" "$work/to.hold" &
receiver=$!
ready=0
for i in $(seq 1 80); do
  if [ -f "$work/from.ready" ] && [ -f "$work/to.ready" ]; then ready=1; break; fi
  sleep .05
done
if [ "$ready" != 1 ] || [ "$(readlink "/proc/$sender/ns/net")" = "$parent_net" ] ||
   [ "$(readlink "/proc/$receiver/ns/net")" = "$parent_net" ] ||
   [ "$(readlink "/proc/$sender/ns/net")" = "$(readlink "/proc/$receiver/ns/net")" ] ||
   [ "$(readlink "/proc/$sender/ns/net")" = "$(readlink /proc/self/ns/net)" ] ||
   [ "$(readlink "/proc/$receiver/ns/net")" = "$(readlink /proc/self/ns/net)" ]; then
  echo 'isolated endpoint namespaces did not start' >&2
  exit 1
fi

ip link add router_in type veth peer name endpoint_in
ip link add router_out type veth peer name endpoint_out
ip link set endpoint_in netns "$sender"
ip link set endpoint_out netns "$receiver"
ip addr add 192.0.2.1/24 dev router_in
ip addr add 198.51.100.1/24 dev router_out
ip -6 addr add 2001:db8:1::1/64 dev router_in nodad
ip -6 addr add 2001:db8:2::1/64 dev router_out nodad
ip link set router_in up
ip link set router_out up
printf '1\n' > /proc/sys/net/ipv4/ip_forward
printf '1\n' > /proc/sys/net/ipv6/conf/all/forwarding

nsenter --target "$sender" --net ip link set endpoint_in up
nsenter --target "$sender" --net ip addr add 192.0.2.2/24 dev endpoint_in
nsenter --target "$sender" --net ip addr add 192.0.2.3/24 dev endpoint_in
nsenter --target "$sender" --net ip -6 addr add 2001:db8:1::2/64 dev endpoint_in nodad
nsenter --target "$sender" --net ip -6 addr add 2001:db8:1::3/64 dev endpoint_in nodad
nsenter --target "$sender" --net ip route add default via 192.0.2.1
nsenter --target "$sender" --net ip -6 route add default via 2001:db8:1::1

nsenter --target "$receiver" --net ip link set endpoint_out up
nsenter --target "$receiver" --net ip addr add 198.51.100.2/24 dev endpoint_out
nsenter --target "$receiver" --net ip -6 addr add 2001:db8:2::2/64 dev endpoint_out nodad
nsenter --target "$receiver" --net ip route add default via 198.51.100.1
nsenter --target "$receiver" --net ip -6 route add default via 2001:db8:2::1

if [ "$mode" = scope ] || [ "$mode" = binding ]; then
  for suffix in 10 20 30; do
    nsenter --target "$receiver" --net ip addr add "198.51.100.$suffix/24" dev endpoint_out
    nsenter --target "$receiver" --net ip -6 addr add "2001:db8:2::$suffix/64" dev endpoint_out nodad
  done
  ip addr add 203.0.113.1/24 dev router_out
  ip -6 addr add 2001:db8:3::1/64 dev router_out nodad
  nsenter --target "$receiver" --net ip addr add 203.0.113.2/24 dev endpoint_out
  nsenter --target "$receiver" --net ip -6 addr add 2001:db8:3::2/64 dev endpoint_out nodad
fi

nft -f - <<'NFT'
add table inet switchyard_test
add chain inet switchyard_test installed_forward { type filter hook forward priority 0; policy accept; }
add chain inet switchyard_test tenant_a { comment "switchyard:test-tenant-a"; }
add chain inet switchyard_test unrelated
add rule inet switchyard_test installed_forward jump tenant_a
add rule inet switchyard_test unrelated ip saddr 203.0.113.0/24 drop
NFT
if [ "$mode" = scope ] || [ "$mode" = binding ]; then
  nft -f - <<'NFT'
add chain inet switchyard_test native_forward { type filter hook forward priority 10; policy accept; }
add rule inet switchyard_test native_forward ip daddr 198.51.100.30 drop
add rule inet switchyard_test native_forward ip6 daddr 2001:db8:2::30 drop
NFT
fi
nft -j list chain inet switchyard_test unrelated > "$work/unrelated-before"
if [ "$mode" = binding ]; then
  SWITCHYARD_BINDING_WORK="$work" SWITCHYARD_BINDING_SENDER="$sender" \
    "$work/binding-test" -test.v -test.run '^TestIsolatedRoleBindingInstallation$'
  exit
fi
digest=$(nft -j list chain inet switchyard_test tenant_a | sha256sum | cut -d ' ' -f 1)
nft_version=$(nft --version | awk '{print $2}')
cat > "$work/intent.json" <<'JSON'
{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}
JSON
cat > "$work/inventory.json" <<'JSON'
{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"tenant-a","subjectId":"managed","nodeId":"router","namespaceId":"test-router","interface":"router_in","sources":["192.0.2.2/32","2001:db8:1::2/128"]},{"tenantId":"tenant-b","subjectId":"unmanaged","nodeId":"router","namespaceId":"test-router","interface":"router_in","sources":["192.0.2.3/32","2001:db8:1::3/128"]}]}
JSON
cat > "$work/capabilities.json" <<JSON
{"schemaVersion":"switchyard.compile-capabilities.v1","nodes":[{"nodeId":"router","namespaceId":"test-router","platform":"linux","nftVersion":"$nft_version","inetForward":true,"ownerTenant":"tenant-a","leaseId":"test-tenant-a","table":"switchyard_test","chain":"tenant_a","baseDigest":"$digest"}]}
JSON
cat > "$work/rule-sources.json" <<'JSON'
{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}
JSON
compiler_version=isolated-test
if [ "$mode" = scope ]; then
  compiler_version=switchyard.linux-block-scoped.release.v1
  jq '.schemaVersion="switchyard.compile-scoped-inventory.v1" | .scope={schemaVersion:"switchyard.linux-block-scope.v1",internetDestinations:["198.51.100.0/24","2001:db8:2::/64"],internalDestinations:["198.51.100.10/32","198.51.100.30/32","2001:db8:2::10/128","2001:db8:2::30/128"],managementDestinations:["198.51.100.20/32","2001:db8:2::20/128"]}' "$work/inventory.json" > "$work/scoped-inventory.json"
  mv "$work/scoped-inventory.json" "$work/inventory.json"
  jq '.schemaVersion="switchyard.compile-scoped-capabilities.v1"' "$work/capabilities.json" > "$work/scoped-capabilities.json"
  mv "$work/scoped-capabilities.json" "$work/capabilities.json"
fi
compile() {
  "$work/switchyard" compile --tenant tenant-a --compiler-version "$compiler_version" \
    --intent "$work/intent.json" --intent-version intent-v1 \
    --inventory "$work/inventory.json" --inventory-version inventory-v1 \
    --capabilities "$work/capabilities.json" --capabilities-version capabilities-v1 \
    --rule-sources "$work/rule-sources.json" --rule-sources-version sources-v1
}
compile > "$work/plan.json"
compile > "$work/plan-repeat.json"
cmp "$work/plan.json" "$work/plan-repeat.json"
echo 'independent compile processes produced identical plan bytes'
jq -e --arg base "$digest" '.nativePlans | length == 1 and .[0].program.expectedBaseDigest == $base and (.[0].program.drop | length == 2)' "$work/plan.json" >/dev/null
jq -ce '.nativePlans[0].nftBatch' "$work/plan.json" > "$work/plan.nft.json"

nft_path=$(command -v nft)
ns_device=$(stat -Lc '%d' /proc/self/ns/net)
ns_inode=$(stat -Lc '%i' /proc/self/ns/net)
plan_hash=$(jq -er .planHash "$work/plan.json")
umask 077
cat > "$work/node.json" <<JSON
{"nftPath":"$nft_path","planHash":"$plan_hash","lease":{"tenantId":"tenant-a","nodeId":"router","namespaceId":"test-router","namespaceDevice":$ns_device,"namespaceInode":$ns_inode,"leaseId":"test-tenant-a","table":"switchyard_test","chain":"tenant_a","hookChain":"installed_forward","hookPriority":0}}
JSON
"$work/switchyard" node-prepare --config "$work/node.json" --plan "$work/plan.json" > "$work/prepared.json"
jq -e --arg hash "$plan_hash" --arg base "$digest" '.planHash == $hash and .baseDigest == $base and .generation > 0' "$work/prepared.json" >/dev/null
jq '.nativePlans[0].program.drop[0].source = "192.0.2.3/32"' "$work/plan.json" > "$work/mutated-plan.json"
if "$work/switchyard" node-prepare --config "$work/node.json" --plan "$work/mutated-plan.json" > "$work/rejection" 2>&1 || ! grep -qx 'invalid native plan' "$work/rejection"; then
  echo 'node accepted a changed compiled artifact' >&2
  exit 1
fi
jq '.lease.namespaceInode += 1' "$work/node.json" > "$work/wrong-namespace.json"
if "$work/switchyard" node-prepare --config "$work/wrong-namespace.json" --plan "$work/plan.json" > "$work/rejection" 2>&1 || ! grep -qx 'nftables forward chain lease could not be verified' "$work/rejection"; then
  echo 'node accepted an incompatible namespace lease' >&2
  exit 1
fi
nft insert rule inet switchyard_test installed_forward counter
if "$work/switchyard" node-prepare --config "$work/node.json" --plan "$work/plan.json" > "$work/rejection" 2>&1 || ! grep -qx 'nftables forward chain lease could not be verified' "$work/rejection"; then
  echo 'node accepted a changed forward hook' >&2
  exit 1
fi
handle=$(nft -j list chain inet switchyard_test installed_forward | jq -er '[.nftables[] | .rule | select(. != null and .expr[0].counter != null)][0].handle')
nft delete rule inet switchyard_test installed_forward handle "$handle"
nft add rule inet switchyard_test tenant_a ip saddr 203.0.113.1 drop
if "$work/switchyard" node-prepare --config "$work/node.json" --plan "$work/plan.json" > "$work/rejection" 2>&1 || ! grep -qx 'nftables ruleset changed before the transaction' "$work/rejection"; then
  echo 'node accepted an outdated chain base' >&2
  exit 1
fi
nft flush chain inet switchyard_test tenant_a
echo 'node preparation verified actual namespace and attachment, and rejected plan tampering, hook drift and stale base'

probe() {
  phase=$1
  source=$2
  destination=$3
  expected=$4
  status=0
  nsenter --target "$sender" --net ping -I "$source" -c 1 -W 3 "$destination" > "$work/probe.log" 2>&1 || status=$?
  if [ "$status" != "$expected" ]; then
    cat "$work/probe.log" >&2
    echo "unexpected ping exit $status during $phase" >&2
    ip -br addr >&2
    ip -6 route show >&2
    ip neigh show >&2
    nsenter --target "$sender" --net ip -6 route show >&2
    nsenter --target "$receiver" --net ip -6 route show >&2
    exit 1
  fi
  printf '%s %s -> %s exit=%s\n' "$phase" "$source" "$destination" "$status"
}
probe before 192.0.2.2 198.51.100.2 0
probe before 192.0.2.3 198.51.100.2 0
probe before 2001:db8:1::2 2001:db8:2::2 0
probe before 2001:db8:1::3 2001:db8:2::2 0
scope_probes() {
  scope_phase=$1
  probe "$scope_phase-internal" 192.0.2.2 198.51.100.10 0
  probe "$scope_phase-management" 192.0.2.2 198.51.100.20 0
  probe "$scope_phase-native-deny" 192.0.2.2 198.51.100.30 1
  probe "$scope_phase-outside" 192.0.2.2 203.0.113.2 0
  probe "$scope_phase-internal" 2001:db8:1::2 2001:db8:2::10 0
  probe "$scope_phase-management" 2001:db8:1::2 2001:db8:2::20 0
  probe "$scope_phase-native-deny" 2001:db8:1::2 2001:db8:2::30 1
  probe "$scope_phase-outside" 2001:db8:1::2 2001:db8:3::2 0
}
if [ "$mode" = scope ]; then scope_probes before; fi
if [ "$(nft -j list chain inet switchyard_test tenant_a | sha256sum | cut -d ' ' -f 1)" != "$digest" ]; then
  echo 'isolated native chain changed before apply' >&2
  exit 1
fi
if [ "$mode" != prepare ]; then
  root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
  . "$root/block_authority_fixture.sh"
  exercise_block_activation
else
  nft -j -f "$work/plan.nft.json"
fi
probe after 192.0.2.2 198.51.100.2 1
probe after 192.0.2.3 198.51.100.2 0
probe after 2001:db8:1::2 2001:db8:2::2 1
probe after 2001:db8:1::3 2001:db8:2::2 0
if [ "$mode" = scope ]; then scope_probes after; fi
nft -j list chain inet switchyard_test unrelated > "$work/unrelated-after"
cmp "$work/unrelated-before" "$work/unrelated-after"
echo 'isolated nftables syntax, IPv4/IPv6 scope and unrelated chain verified'
