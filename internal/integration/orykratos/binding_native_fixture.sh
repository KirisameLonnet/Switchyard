#!/bin/sh
# Real inventory, persistent binding watcher and packets in network-none lab.
prepare_binding_native() {
  start_native_node binding
  native_ip=/tmp/native-toolkit/ip
  native_nft=/tmp/native-toolkit/nft
  binding_resource=role-binding-$(printf '%s' '{"tenantId":"tenant-a","nodeId":"native-node","ingressPointId":"point-a","subjectId":"role-a"}' | sha256sum | cut -d ' ' -f 1)
  docker exec -i "$node" /bin/sh -se -- "$binding_resource" > "$work/binding-native-input.json" <<'SETUP'
test "$(ls -1 /sys/class/net)" = lo
ip=/tmp/native-toolkit/ip
nft=/tmp/native-toolkit/nft
test -z "$("$nft" list ruleset)"
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1
"$ip" link add bind_in type veth peer name client_a
"$ip" link add bind_other type veth peer name client_b
"$ip" link add bind_out type veth peer name destination
for interface in bind_in bind_other bind_out; do "$ip" link set "$interface" up; done
"$ip" addr add 192.0.2.1/24 dev bind_in
"$ip" addr add 192.0.3.1/24 dev bind_other
"$ip" addr add 198.51.100.1/24 dev bind_out
"$ip" -6 addr add 2001:db8:1::1/64 dev bind_in nodad
"$ip" -6 addr add 2001:db8:3::1/64 dev bind_other nodad
"$ip" -6 addr add 2001:db8:2::1/64 dev bind_out nodad
mkdir -m 0700 /tmp/inventory-journal /tmp/binding-journal
"$nft" -f - <<NFT
add table inet binding_fixture
add chain inet binding_fixture forward { type filter hook forward priority 0; policy accept; }
add chain inet binding_fixture binding_a { comment "switchyard:$1"; }
add chain inet binding_fixture untouched
add rule inet binding_fixture forward jump binding_a
add rule inet binding_fixture untouched ip saddr 203.0.113.0/24 drop
add chain inet binding_fixture native_forward { type filter hook forward priority 10; policy accept; }
add rule inet binding_fixture native_forward ip daddr 198.51.100.30 drop
add rule inet binding_fixture native_forward ip6 daddr 2001:db8:2::30 drop
NFT
"$nft" -j list chain inet binding_fixture untouched > /tmp/binding-unrelated-before
printf '{"namespaceDevice":%s,"namespaceInode":%s,"nftVersion":"%s","baseDigest":"%s","leaseId":"%s"}\n' \
  "$(stat -Lc '%d' /proc/self/ns/net)" "$(stat -Lc '%i' /proc/self/ns/net)" \
  "$("$nft" --version | awk '{print $2}')" "$("$nft" -j list chain inet binding_fixture binding_a | sha256sum | cut -d ' ' -f 1)" "$1"
SETUP
  start_routed_peer client_a
  sender=$peer_container
  docker exec -d "$sender" /bin/sh -ec 'echo "$$" > /tmp/binding-peer-b.pid; exec tail -f /dev/null'
  binding_peer_b_pid=
  for attempt in $(seq 1 40); do
    binding_peer_b_pid=$(docker exec "$sender" cat /tmp/binding-peer-b.pid 2>/dev/null) && break
    sleep .1
  done
  case "$binding_peer_b_pid" in ''|*[!0-9]*) return 1;; esac
  docker exec "$node" "$native_ip" link set client_b netns "$binding_peer_b_pid"
  docker exec "$sender" "$native_ip" link set client_b up
  start_routed_peer destination
  binding_destination=$peer_container
  docker exec "$sender" "$native_ip" addr add 192.0.2.2/24 dev client_a
  docker exec "$sender" "$native_ip" addr add 192.0.3.2/24 dev client_b
  docker exec "$sender" "$native_ip" -6 addr add 2001:db8:1::2/64 dev client_a nodad
  docker exec "$sender" "$native_ip" -6 addr add 2001:db8:3::2/64 dev client_b nodad
  docker exec "$sender" "$native_ip" route add default via 192.0.2.1
  docker exec "$sender" "$native_ip" -6 route add default via 2001:db8:1::1
  docker exec "$sender" "$native_ip" route add default via 192.0.3.1 dev client_b table 110
  docker exec "$sender" "$native_ip" rule add from 192.0.3.2 table 110 priority 100
  docker exec "$sender" "$native_ip" -6 route add default via 2001:db8:3::1 dev client_b table 110
  docker exec "$sender" "$native_ip" -6 rule add from 2001:db8:3::2 table 110 priority 100
  for suffix in 2 10 20 30; do
    docker exec "$binding_destination" "$native_ip" addr add "198.51.100.$suffix/24" dev destination
    docker exec "$binding_destination" "$native_ip" -6 addr add "2001:db8:2::$suffix/64" dev destination nodad
  done
  docker exec "$binding_destination" "$native_ip" route add default via 198.51.100.1
  docker exec "$binding_destination" "$native_ip" -6 route add default via 2001:db8:2::1
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - binding-native-input.json | docker cp - "$ory:/tmp"
}

binding_probe() {
  binding_exit=0
  docker exec "$sender" /tmp/native-toolkit/ping -n -I "$2" -c 1 -W 3 "$3" > "$work/binding-probe.log" 2>&1 || binding_exit=$?
  if [ "$binding_exit" != "$4" ]; then
    cat "$work/binding-probe.log" >&2
    echo "unexpected binding packet during $1: exit $binding_exit" >&2
    return 1
  fi
  printf '%s %s -> %s exit=%s\n' "$1" "$2" "$3" "$binding_exit"
}

binding_copy_fixture() {
  rm -rf -- "$work/binding-native-fixture"
  docker cp "$ory:/tmp/binding-native-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - binding-native-fixture | docker cp - "$node:/tmp"
}

binding_start_watch() {
  docker exec -d -e GOMAXPROCS=2 "$node" /bin/sh -ec '
    printf "%s\n" "$$" > /tmp/binding-watch.pid
    exec /tmp/switchyard node-binding-watch --config /tmp/binding-native-fixture/watch.json > /tmp/binding-watch.log 2>&1
  '
}

binding_stop_watch() {
  docker exec "$node" /bin/sh -ec 'IFS= read -r pid < /tmp/binding-watch.pid; test "$(cat "/proc/$pid/comm")" = switchyard; kill "-$1" "$pid"' sh "${1:-TERM}"
}

binding_wait_watch() {
  for attempt in $(seq 1 140); do
    if docker exec "$node" grep -Fq "$1" /tmp/binding-watch.log 2>/dev/null; then return 0; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  docker exec "$node" cat /tmp/binding-watch.log >&2 || :
  return 1
}

binding_export_chain() {
  docker exec "$node" "$native_nft" -j list chain inet binding_fixture binding_a > "$work/$1.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "$1.json" | docker cp - "$ory:/tmp"
}

exercise_binding_native() {
  wait_published_node_marker binding-native-collect
  binding_copy_fixture
  for point in a b; do
    docker exec -e GOMAXPROCS=2 "$node" /tmp/switchyard node-linux-inventory --config "/tmp/binding-native-fixture/$point.json" --sign-key /tmp/binding-native-fixture/node.seed > "$work/binding-inventory-$point.json"
    tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "binding-inventory-$point.json" | docker cp - "$ory:/tmp"
  done
  docker exec --user 10000 "$ory" touch /tmp/binding-native-collected
  wait_published_node_marker binding-native-watch-ready
  binding_copy_fixture
  binding_start_watch
  binding_wait_watch '"state":"waiting"'
  binding_probe before-a-v4 192.0.2.2 198.51.100.2 0
  binding_probe before-a-v6 2001:db8:1::2 2001:db8:2::2 0
  docker exec --user 10000 "$ory" touch /tmp/binding-native-watching
  wait_published_node_marker binding-native-bound 300
  binding_export_chain binding-installed
  for family in v4 v6; do
    case "$family" in v4) source=192.0.2.2; other=192.0.3.2; target=198.51.100.;; v6) source=2001:db8:1::2; other=2001:db8:3::2; target=2001:db8:2::;; esac
    binding_probe "bound-$family" "$source" "${target}2" 1
    binding_probe "other-point-$family" "$other" "${target}2" 0
    binding_probe "internal-$family" "$source" "${target}10" 0
    binding_probe "management-$family" "$source" "${target}20" 0
    binding_probe "native-deny-$family" "$source" "${target}30" 1
  done
  binding_stop_watch KILL
  binding_start_watch
  binding_wait_watch '"state":"receipt-confirmed"'
  binding_wait_watch '"state":"native-observation-recorded"'
  docker exec "$node" "$native_nft" -j list chain inet binding_fixture binding_a | cmp - "$work/binding-installed.json"
  docker exec --user 10000 "$ory" touch /tmp/binding-native-restarted
  wait_published_node_marker binding-native-drift-ready
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add rule inet binding_fixture binding_a ip saddr 203.0.113.0/24 drop comment "external-binding-test"
NFT
  binding_export_chain binding-conflicted
  docker exec --user 10000 "$ory" touch /tmp/binding-native-drifted
  wait_published_node_marker binding-native-conflict-seen 300
  docker exec "$node" "$native_nft" -j list chain inet binding_fixture binding_a | cmp - "$work/binding-conflicted.json"
  handle=$(jq -er '[.nftables[] | .rule | select(.comment? == "external-binding-test")] | select(length==1) | .[0].handle' "$work/binding-conflicted.json")
  docker exec "$node" "$native_nft" delete rule inet binding_fixture binding_a handle "$handle"
  docker exec "$node" "$native_nft" -j list chain inet binding_fixture binding_a | cmp - "$work/binding-installed.json"
  docker exec --user 10000 "$ory" touch /tmp/binding-native-restored
  wait_published_node_marker binding-native-cleared 400
  binding_export_chain binding-cleared
  binding_probe cleared-a-v4 192.0.2.2 198.51.100.2 0
  binding_probe cleared-a-v6 2001:db8:1::2 2001:db8:2::2 0
  binding_probe cleared-b-v4 192.0.3.2 198.51.100.2 0
  binding_probe cleared-b-v6 2001:db8:3::2 2001:db8:2::2 0
  binding_probe cleared-native-v4 192.0.2.2 198.51.100.30 1
  binding_probe cleared-native-v6 2001:db8:1::2 2001:db8:2::30 1
  docker exec "$node" "$native_nft" -j list chain inet binding_fixture untouched > "$work/binding-unrelated-after"
  docker exec "$node" cat /tmp/binding-unrelated-before | cmp - "$work/binding-unrelated-after"
  binding_stop_watch
  docker exec --user 10000 "$ory" touch /tmp/binding-native-done
  echo 'real node inventory, permanent watcher, mTLS signed installation/health, dual-stack access isolation, restart, external drift and native restoration passed in network-none lab'
}
