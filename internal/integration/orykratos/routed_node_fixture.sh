#!/bin/sh
# Sourced after starting the disposable Docker network. All network calls run
# inside the CAP_NET_ADMIN fixture, which has no bind mounts or outside link.

prepare_routed_node() {
  start_native_node routed
  docker exec -i "$node" /bin/sh -se <<'SETUP'
test "$(ls -1 /sys/class/net)" = lo
nft=/tmp/native-toolkit/nft
ip=/tmp/native-toolkit/ip
test -z "$("$nft" list ruleset)"
"$ip" link add lan type veth peer name lan-peer
"$ip" link add chosen type veth peer name peer_chosen
for link in lan lan-peer chosen peer_chosen; do "$ip" link set "$link" up; done
"$ip" addr add 192.0.2.1/24 dev lan
"$ip" -6 addr add 2001:db8:1::1/64 dev lan nodad
"$ip" addr add 198.51.100.1/30 dev chosen
"$ip" -6 addr add 2001:db8:2::1/64 dev chosen nodad
test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
test "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1
for scope in all lan chosen; do test "$(cat "/proc/sys/net/ipv4/conf/$scope/rp_filter")" = 0; done
for family in -4 -6; do
  "$ip" "$family" rule add priority 100 fwmark 0x12/0xff table 101
  "$ip" "$family" rule add priority 110 fwmark 0x12/0xff type unreachable
done
"$nft" -f - <<'NFT'
add table inet route_fixture
add chain inet route_fixture pre { type filter hook prerouting priority mangle; policy accept; }
add chain inet route_fixture forward_guard { type filter hook forward priority 0; policy accept; }
add chain inet route_fixture managed_classification { comment "switchyard:classified"; }
add chain inet route_fixture managed_forwarding { comment "switchyard:guarded"; }
add chain inet route_fixture untouched
add rule inet route_fixture pre jump managed_classification
add rule inet route_fixture forward_guard jump managed_forwarding
add rule inet route_fixture untouched ip saddr 203.0.113.0/24 drop
NFT
cat > /tmp/bird.conf <<'BIRD'
log stderr all;
router id 192.0.2.1;
ipv4 table leased4;
ipv6 table leased6;
protocol device { scan time 1; }
protocol static target4 { ipv4 { table leased4; }; route 0.0.0.0/0 via 198.51.100.2; }
protocol static target6 { ipv6 { table leased6; }; route ::/0 via 2001:db8:2::2; }
protocol kernel leased_kernel4 { kernel table 101; ipv4 { table leased4; import none; export all; }; scan time 1; }
protocol kernel leased_kernel6 { kernel table 101; ipv6 { table leased6; import none; export all; }; scan time 1; }
BIRD
SETUP
  native_nft=/tmp/native-toolkit/nft
  native_ip=/tmp/native-toolkit/ip
  bird_loader=/tmp/native-toolkit/ld-linux-x86-64.so.2
  native_bird_binary bird --version
  native_bird_binary bird -p -c /tmp/bird.conf
  docker exec -d "$node" "$bird_loader" --library-path /tmp/native-toolkit /tmp/native-toolkit/bird \
    -f -s /tmp/bird.ctl -P /tmp/bird.pid -c /tmp/bird.conf
  wait_routed_export -4 yes
  wait_routed_export -6 yes
  docker exec "$node" "$native_nft" -j list ruleset > "$work/routed-baseline"
  class_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | sha256sum | cut -d ' ' -f 1)
  guard_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)
  write_host_route_compile_inputs "$class_base" "$guard_base" "$(docker exec "$node" "$native_nft" --version | awk '{print $2}')"
  docker exec "$node" stat -Lc '{"device":%d,"inode":%i}' /proc/self/ns/net > "$work/routed-native-scope.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - routed-native-scope.json | docker cp - "$ory:/tmp"
}

native_bird_binary() {
  bird_command=$1
  shift
  docker exec "$node" "$bird_loader" --library-path /tmp/native-toolkit "/tmp/native-toolkit/$bird_command" "$@"
}

wait_routed_export() {
  for attempt in $(seq 1 80); do
    if docker exec "$node" "$native_ip" "$1" route show table 101 2>/dev/null | grep -q 'default .*proto bird'; then
      [ "$2" = yes ] && return 0
    else
      [ "$2" = no ] && return 0
    fi
    sleep .1
  done
  echo 'the native BIRD kernel export did not reach the expected state' >&2
  return 1
}

run_routed_preflight() {
  docker exec "$node" /tmp/switchyard node-routed-prepare --config "/tmp/switchyard-routed-fixture/$1.json"
}

reject_routed_preflight() {
  if run_routed_preflight "$1" > "$work/routed-rejection" 2>&1 || ! grep -Fq "$2" "$work/routed-rejection"; then
    printf 'routed preflight did not report %s\n' "$2" >&2
    cat "$work/routed-rejection" >&2
    return 1
  fi
}

exercise_routed_preflight() {
  wait_published_node_marker routed-preflight-ready
  docker cp "$ory:/tmp/switchyard-routed-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - switchyard-routed-fixture | docker cp - "$node:/tmp"
  if ! run_routed_preflight node > "$work/routed-preparation.json"; then
    docker exec "$node" "$native_ip" -4 route get fibmatch 203.0.113.80 from 192.0.2.2 iif lan mark 0x12 || :
    docker exec "$node" "$native_ip" -6 route get fibmatch 2001:db8:80::1 from 2001:db8:1::2 iif lan mark 0x12 || :
    docker exec "$node" "$native_ip" -4 route get fibmatch 192.0.2.2 from 203.0.113.80 iif chosen || :
    docker exec "$node" "$native_ip" -6 route get fibmatch 2001:db8:1::2 from 2001:db8:80::1 iif chosen || :
    return 1
  fi
  jq -e --arg pre "$class_base" --arg guard "$guard_base" '
    .nodeFence == 1 and .revision == 1 and (.planHash | test("^[a-f0-9]{64}$")) and
    .nft.preroutingBaseDigest == $pre and .nft.forwardingBaseDigest == $guard and
    .routes.pairCount == 2 and (.routes.observationSha256 | test("^[a-f0-9]{64}$"))' "$work/routed-preparation.json" >/dev/null
  docker exec "$node" "$native_nft" -j list ruleset | cmp - "$work/routed-baseline"
  echo 'official routed preflight obtained the current mTLS permit and observed both leased BIRD/RPDB paths and nftables chains without writing'
  reject_routed_preflight wrong-scope 'routed assignment is stale or not authorized'
  reject_routed_preflight wrong-inode 'nftables forward chain lease could not be verified'
  docker exec "$node" "$native_nft" add rule inet route_fixture managed_forwarding ip saddr 192.0.2.55 drop
  reject_routed_preflight node 'nftables ruleset changed before the transaction'
  docker exec "$node" "$native_nft" flush chain inet route_fixture managed_forwarding
  docker exec "$node" "$native_ip" -4 rule del priority 110 fwmark 0x12/0xff type unreachable
  reject_routed_preflight node 'leased RPDB lookup and terminal rule could not be verified'
  docker exec "$node" "$native_ip" -4 rule add priority 110 fwmark 0x12/0xff type unreachable
  native_bird_binary birdc -s /tmp/bird.ctl disable target6
  wait_routed_export -6 no
  reject_routed_preflight node 'leased BIRD path could not be verified'
  native_bird_binary birdc -s /tmp/bird.ctl enable target6
  wait_routed_export -6 yes
  docker exec "$node" "$native_ip" -6 addr del 2001:db8:1::1/64 dev lan
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -6 addr add 2001:db8:1::1/64 dev lan nodad
  run_routed_preflight node > "$work/routed-recovered.json"
  jq -e --slurpfile initial "$work/routed-preparation.json" '
    .planHash == $initial[0].planHash and .routes.pairCount == 2 and .nft.generation != $initial[0].nft.generation' \
    "$work/routed-recovered.json" >/dev/null
  docker exec "$node" "$native_nft" -j list ruleset | cmp - "$work/routed-baseline"
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-done
  wait_published_node_marker routed-preflight-stale
  reject_routed_preflight node 'routed assignment is stale or not authorized'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-denied
  echo 'native preflight rejected independent nft, RPDB, BIRD, return path, namespace and stale-observation failures, and recovered when the genuine native paths returned'
}
