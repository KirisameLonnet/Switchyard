#!/bin/sh
# Sourced after starting the disposable Docker network. All network calls run
# inside the CAP_NET_ADMIN fixture, which has no bind mounts or outside link.

prepare_routed_node() {
  start_native_node routed
  configure_routed_node lo routed-native-scope
}

configure_routed_node() {
  docker exec -i "$node" /bin/sh -se -- "$1" <<'SETUP'
test "$(ls -1 /sys/class/net | tr '\n' ' ')" = "$1 "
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
  case "$mode" in serve-routed-apply|serve-routed-upgrade|serve-routed-work|serve-routed-transport|serve-routed-range|serve-routed-choice|serve-routed-source|serve-routed-source-upgrade|serve-routed-import|serve-routed-watch|serve-routed-deps|serve-routed-schedule|serve-routed-late-receipt|serve-routed-drift|serve-routed-conflict|serve-routed-hold|serve-routed-held-upgrade|serve-routed-held-restore-upgrade|serve-routed-nat) prepare_routed_peers ;; esac
  docker exec "$node" "$native_nft" -j list ruleset > "$work/routed-baseline"
  class_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | sha256sum | cut -d ' ' -f 1)
  guard_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)
  write_host_route_compile_inputs "$class_base" "$guard_base" "$(docker exec "$node" "$native_nft" --version | awk '{print $2}')"
  docker exec "$node" stat -Lc '{"device":%d,"inode":%i}' /proc/self/ns/net > "$work/$2.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "$2.json" | docker cp - "$ory:/tmp"
}

start_routed_peer() {
  peer_link=$1
  shift
  peer_container=$(docker create --pull=never --network none --pid "container:$node" --user 0 \
    --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --sysctl 'net.ipv4.ping_group_range=0 0' \
    --pids-limit 24 --memory 64m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m \
    "$@" --entrypoint /usr/bin/tail "$pgimage" -f /dev/null)
  case "$peer_container" in *[!0-9a-f]*|'') echo 'invalid routed peer container id' >&2; return 1 ;; esac
  route_peers="$route_peers $peer_container"
  docker inspect "$peer_container" | jq -e --arg pid "container:$node" '
    .[0] as $peer | $peer.HostConfig as $host |
    $host.NetworkMode == "none" and $host.PidMode == $pid and $host.Privileged == false and
    ($peer.Mounts | length) == 0 and ($host.Binds | length) == 0 and ($host.PortBindings | length) == 0 and
    ([$host.CapAdd[] | sub("^CAP_"; "")]) == ["NET_ADMIN"] and
    ([$host.CapDrop[] | sub("^CAP_"; "")]) == ["ALL"]' >/dev/null || {
      echo 'routed peer container failed its isolation check' >&2; return 1;
    }
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - native-toolkit | docker cp - "$peer_container:/tmp"
  docker start "$peer_container" >/dev/null
  test "$(docker exec "$peer_container" ls -1 /sys/class/net)" = lo || {
    echo 'routed peer network must start with loopback only' >&2; return 1;
  }
  docker exec -d "$peer_container" /bin/sh -ec 'echo "$$" > /tmp/netns-pid; exec tail -f /dev/null'
  for attempt in $(seq 1 25); do
    peer_pid=$(docker exec "$peer_container" cat /tmp/netns-pid 2>/dev/null || :)
    if [ -n "$peer_pid" ]; then break; fi
    sleep .1
  done
  case "$peer_pid" in *[!0-9]*|'') echo 'missing peer network namespace process' >&2; return 1 ;; esac
  node_ns=$(docker exec "$node" readlink /proc/self/ns/net)
  peer_ns=$(docker exec "$peer_container" readlink /proc/self/ns/net)
  if [ "$peer_ns" = "$node_ns" ] || [ "$(docker exec "$node" readlink "/proc/$peer_pid/ns/net")" != "$peer_ns" ]; then
    echo 'routed peer network identity could not be resolved in the private PID namespace' >&2
    return 1
  fi
  if [ -n "$peer_link" ]; then
    docker exec "$node" "$native_ip" link set "$peer_link" netns "$peer_pid"
    docker exec "$peer_container" "$native_ip" link set "$peer_link" mtu 2000 up
  fi
}

prepare_routed_peers() {
  docker exec "$node" "$native_ip" link add fallback type veth peer name peer_fallback
  docker exec "$node" "$native_ip" link set fallback mtu 2000 up
  docker exec "$node" "$native_ip" link set chosen mtu 2000
  docker exec "$node" "$native_ip" link set lan mtu 2000
  start_routed_peer lan-peer
  sender=$peer_container
  if [ "$mode" = serve-routed-nat ]; then
    start_routed_peer peer_chosen --sysctl net.ipv4.ip_forward=1
  else
    start_routed_peer peer_chosen
  fi
  chosen=$peer_container
  start_routed_peer peer_fallback
  fallback=$peer_container
  docker exec "$sender" "$native_ip" addr add 192.0.2.2/24 dev lan-peer
  docker exec "$sender" "$native_ip" addr add 192.0.2.3/24 dev lan-peer
  docker exec "$sender" "$native_ip" -6 addr add 2001:db8:1::2/64 dev lan-peer nodad
  docker exec "$sender" "$native_ip" -6 addr add 2001:db8:1::3/64 dev lan-peer nodad
  if [ "$mode" = serve-routed-upgrade ]; then
    docker exec "$sender" "$native_ip" -6 addr add 2001:db8:1::4/64 dev lan-peer nodad
  fi
  docker exec "$sender" "$native_ip" -4 route add default via 192.0.2.1
  docker exec "$sender" "$native_ip" -6 route add default via 2001:db8:1::1
  docker exec "$node" "$native_ip" -4 addr add 198.51.100.5/30 dev chosen
  docker exec "$node" "$native_ip" -4 addr add 198.51.100.9/30 dev fallback
  docker exec "$node" "$native_ip" -6 addr add 2001:db8:3::1/64 dev fallback nodad
  configure_routed_peer "$chosen" peer_chosen 198.51.100.2/30 2001:db8:2::2/64 198.51.100.1 2001:db8:2::1
  configure_routed_peer "$fallback" peer_fallback 198.51.100.10/30 2001:db8:3::2/64 198.51.100.9 2001:db8:3::1
  docker exec "$chosen" "$native_ip" -4 addr add 198.51.100.6/30 dev peer_chosen
  docker exec "$chosen" "$native_ip" -6 addr add 2001:db8:2::3/64 dev peer_chosen nodad
  docker exec "$node" "$native_ip" -4 route add default via 198.51.100.10
  docker exec "$node" "$native_ip" -6 route add default via 2001:db8:3::2
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add counter inet route_fixture via_chosen
add counter inet route_fixture managed_leaks
add counter inet route_fixture via_fallback
add chain inet route_fixture foreign_mark { type filter hook prerouting priority -160; policy accept; }
add rule inet route_fixture foreign_mark iifname "lan" meta mark set 0x1000
add rule inet route_fixture forward_guard oifname "chosen" ip saddr 192.0.2.2 meta mark 0x1012 counter name via_chosen
add rule inet route_fixture forward_guard oifname "chosen" ip6 saddr 2001:db8:1::2 meta mark 0x1012 counter name via_chosen
add rule inet route_fixture forward_guard oifname "fallback" ip saddr 192.0.2.2 counter name managed_leaks
add rule inet route_fixture forward_guard oifname "fallback" ip6 saddr 2001:db8:1::2 counter name managed_leaks
add rule inet route_fixture forward_guard oifname "fallback" ip saddr 192.0.2.3 counter name via_fallback
add rule inet route_fixture forward_guard oifname "fallback" ip6 saddr 2001:db8:1::3 counter name via_fallback
NFT
  docker exec -i "$node" /bin/sh -se <<'SETUP'
mkdir -m 0700 /tmp/native-routed-journal
cat > /tmp/routed-nft-readback <<'WRAPPER'
#!/bin/sh
set -eu
case "${7:-}" in
  managed_forwarding) step=guard ;;
  managed_classification) step=classifier ;;
  *) exec /tmp/native-toolkit/nft "$@" ;;
esac
if [ "$*" != "-j -- list chain inet route_fixture $7" ] || [ ! -f "/tmp/route-stop-$step" ]; then
  exec /tmp/native-toolkit/nft "$@"
fi
observed=$(/tmp/native-toolkit/nft "$@")
if IFS= read -r stage < "/tmp/route-stop-$step"; then
  trigger=false
  case "$stage" in
    hold)
      case "$observed" in
        *2001:db8:80::1*|*2001:db8:80::2*) ;;
        *'"return":'*) trigger=true ;;
      esac ;;
    changed)
      case "$observed" in *2001:db8:80::2*) trigger=true ;; esac ;;
    source-hold)
      case "$observed" in *192.0.2.44*8445*) trigger=true ;; esac ;;
    source-change)
      case "$observed" in *8445,\ 8446*|*8445,8446*) trigger=true ;; esac ;;
    dependency-hold)
      case "$observed" in *'"return":'*) ;; *'"drop":'*) trigger=true ;; esac ;;
    *)
      case "$observed" in *'"return":'*) trigger=true ;; esac ;;
  esac
  if [ "$trigger" = true ]; then
    kill -STOP "$PPID"
    printf '%s\n' "$PPID" > "/tmp/route-paused-$step"
  fi
fi
printf '%s\n' "$observed"
WRAPPER
chmod 0700 /tmp/routed-nft-readback
SETUP
}

configure_routed_peer() {
  docker exec "$1" "$native_ip" -4 addr add "$3" dev "$2"
  docker exec "$1" "$native_ip" -6 addr add "$4" dev "$2" nodad
  docker exec "$1" "$native_ip" -4 addr add 203.0.113.80/32 dev lo
  docker exec "$1" "$native_ip" -4 addr add 203.0.113.81/32 dev lo
  docker exec "$1" "$native_ip" -6 addr add 2001:db8:80::1/128 dev lo nodad
  docker exec "$1" "$native_ip" -6 addr add 2001:db8:80::2/128 dev lo nodad
  docker exec "$1" "$native_ip" -4 route add 192.0.2.0/24 via "$5"
  docker exec "$1" "$native_ip" -6 route add 2001:db8:1::/64 via "$6"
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
  copy_routed_node_config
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

copy_routed_node_config() {
  wait_published_node_marker routed-preflight-ready
  docker cp "$ory:/tmp/switchyard-routed-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - switchyard-routed-fixture | docker cp - "$node:/tmp"
}

run_routed_apply() {
  routed_apply_config=$1
  shift
  docker exec "$node" /tmp/switchyard node-routed-apply --config "/tmp/switchyard-routed-fixture/$routed_apply_config.json" "$@"
}

reject_routed_apply() {
  if run_routed_apply "$1" > "$work/routed-rejection" 2>&1 || ! grep -Fq "$2" "$work/routed-rejection"; then
    printf 'routed apply did not report %s\n' "$2" >&2
    cat "$work/routed-rejection" >&2
    return 1
  fi
}

pause_routed_apply() {
  docker exec "$node" /bin/sh -ec 'printf "%s\n" "$2" > "/tmp/route-stop-$1"' sh "$1" "${3:-initial}"
  docker exec -d -e GOMAXPROCS=2 "$node" /bin/sh -ec '
    exec /tmp/switchyard node-routed-apply --config "/tmp/switchyard-routed-fixture/$2.json" > "/tmp/route-writer-$1.log" 2>&1
  ' sh "$1" "${2:-node}"
  for attempt in $(seq 1 100); do
    writer_pid=$(docker exec "$node" cat "/tmp/route-paused-$1" 2>/dev/null || :)
    if [ -n "$writer_pid" ]; then break; fi
    sleep .1
  done
  case "$writer_pid" in
    *[!0-9]*|'')
      printf 'routed writer did not pause after %s\n' "$1" >&2
      docker exec "$node" cat "/tmp/route-writer-$1.log" >&2 || :
      docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding >&2 || :
      return 1 ;;
  esac
  test "$(docker exec "$node" cat "/proc/$writer_pid/comm")" = switchyard
  docker exec "$node" grep -Eq '^State:[[:space:]]+T' "/proc/$writer_pid/status"
}

kill_routed_apply() {
  docker exec "$node" rm "/tmp/route-stop-$1" "/tmp/route-paused-$1"
  docker exec "$node" /bin/sh -ec 'test "$(cat "/proc/$1/comm")" = switchyard; kill -KILL "$1"' sh "$writer_pid"
}

routed_ping() {
  label=$1
  source=$2
  destination=$3
  expected=$4
  shift 4
  code=0
  docker exec "$sender" /tmp/native-toolkit/ping -I "$source" -c 1 -W 1 "$@" "$destination" > "$work/routed-ping" 2>&1 || code=$?
  if [ "$code" -ne "$expected" ]; then
    printf 'routed traffic %s with %s to %s expected %s, got %s\n' "$label" "$source" "$destination" "$expected" "$code" >&2
    cat "$work/routed-ping" >&2
    return 1
  fi
}

routed_counter() {
  docker exec "$node" "$native_nft" -j list counter inet route_fixture "$1" |
    jq -er '[.nftables[] | .counter | select(. != null)][0].packets'
}

exercise_routed_apply() {
  copy_routed_node_config
  journal=/tmp/native-routed-journal/routed.json
  run_routed_preflight node > "$work/routed-preparation.json"
  jq -e '.routes.pairCount == 2' "$work/routed-preparation.json" >/dev/null
  docker exec "$node" "$native_nft" -j list chain inet route_fixture untouched > "$work/routed-untouched"
  reject_routed_apply wrong-scope 'routed assignment is stale or not authorized'
  reject_routed_apply wrong-inode 'nftables forward chain lease could not be verified'
  docker exec "$node" "$native_nft" -j list ruleset | cmp - "$work/routed-baseline"
  docker exec "$node" test ! -e "$journal"

  pause_routed_apply guard
  docker exec "$node" cat "$journal" | jq -e '.guardAttemptGeneration > 0 and (has("guardDigest") | not)' >/dev/null
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification |
    jq -e '[.nftables[] | .rule | select(. != null)] | length == 0' >/dev/null
  reject_routed_apply node 'node block journal is locked by another operation'
  routed_ping guard-only 192.0.2.2 203.0.113.80 1
  routed_ping guard-only 2001:db8:1::2 2001:db8:80::1 1
  routed_ping guard-only-unrelated 192.0.2.3 203.0.113.80 0
  routed_ping guard-only-unrelated 2001:db8:1::3 2001:db8:80::1 0
  kill_routed_apply guard
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-guard-killed
  wait_published_node_marker routed-preflight-renewed
  copy_routed_operation renewal
  reject_routed_apply node 'routed assignment is stale or not authorized'

  pause_routed_apply classifier renewal
  docker exec "$node" cat "$journal" | jq -e '.guardGeneration > 0 and
    .permit.nodeFence == 2 and (.guardDigest | length) == 64 and .classifierAttemptGeneration > 0 and
    (has("classifierDigest") | not)' >/dev/null
  routed_ping classifier-active 192.0.2.2 203.0.113.80 0
  routed_ping classifier-active 2001:db8:1::2 2001:db8:80::1 0
  kill_routed_apply classifier
  run_routed_apply renewal > "$work/routed-receipt.json"
  jq -e --slurpfile pre "$work/routed-preparation.json" '
    .planHash == $pre[0].planHash and .nodeFence == 2 and .targetRevision == 1 and .reconciled == true and
    .routeObservationSha256 == $pre[0].routes.observationSha256 and
    (.workId | test("^work-[a-f0-9]{64}$")) and
    (.guardDigest | test("^[a-f0-9]{64}$")) and (.classifierDigest | test("^[a-f0-9]{64}$"))' "$work/routed-receipt.json" >/dev/null
  run_routed_apply renewal | cmp - "$work/routed-receipt.json"
  echo 'formal routed apply recovered actual SIGKILL after both kernel steps, fenced the old permit, and serialized concurrent execution'

  [ "$(routed_counter via_chosen)" -ge 2 ]
  [ "$(routed_counter via_fallback)" -ge 2 ]
  routed_ping unmatched 192.0.2.2 203.0.113.81 1
  routed_ping unmatched 2001:db8:1::2 2001:db8:80::2 1
  routed_ping oversized 192.0.2.2 203.0.113.80 1 -M do -s 1500
  routed_ping oversized 2001:db8:1::2 2001:db8:80::1 1 -M do -s 1500

  native_bird_binary birdc -s /tmp/bird.ctl disable target4
  native_bird_binary birdc -s /tmp/bird.ctl disable target6
  wait_routed_export -4 no
  wait_routed_export -6 no
  routed_ping withdrawn 192.0.2.2 203.0.113.80 1
  routed_ping withdrawn 2001:db8:1::2 2001:db8:80::1 1
  for family in -4 -6; do docker exec "$node" "$native_ip" "$family" rule del priority 110 fwmark 0x12/0xff type unreachable; done
  routed_ping no-terminal 192.0.2.2 203.0.113.80 1
  routed_ping no-terminal 2001:db8:1::2 2001:db8:80::1 1
  for family in -4 -6; do docker exec "$node" "$native_ip" "$family" rule add priority 110 fwmark 0x12/0xff type unreachable; done
  docker exec "$node" "$native_ip" -4 route add table 101 default via 198.51.100.6 dev chosen
  docker exec "$node" "$native_ip" -6 route add table 101 default via 2001:db8:2::3 dev chosen
  docker exec "$node" "$native_ip" -4 route get fibmatch 203.0.113.80 from 192.0.2.2 iif lan mark 0x12 | grep -F 'via 198.51.100.6 dev chosen'
  docker exec "$node" "$native_ip" -6 route get fibmatch 2001:db8:80::1 from 2001:db8:1::2 iif lan mark 0x12 | grep -F 'via 2001:db8:2::3 dev chosen'
  routed_ping wrong-next-hop 192.0.2.2 203.0.113.80 1
  routed_ping wrong-next-hop 2001:db8:1::2 2001:db8:80::1 1
  reject_routed_apply renewal 'leased BIRD path could not be verified'
  docker exec "$node" "$native_ip" -4 route del table 101 default via 198.51.100.6 dev chosen
  docker exec "$node" "$native_ip" -6 route del table 101 default via 2001:db8:2::3 dev chosen
  native_bird_binary birdc -s /tmp/bird.ctl enable target4
  native_bird_binary birdc -s /tmp/bird.ctl enable target6
  wait_routed_export -4 yes
  wait_routed_export -6 yes
  routed_ping recovered 192.0.2.2 203.0.113.80 0
  routed_ping recovered 2001:db8:1::2 2001:db8:80::1 0
  run_routed_apply renewal | cmp - "$work/routed-receipt.json"
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  docker exec "$node" "$native_nft" -j list chain inet route_fixture untouched | cmp - "$work/routed-untouched"
  echo 'real dual-stack packets proved the default block, preserved unrelated mark bits, enforced length and next-hop checks, and recovered after BIRD withdrawal'

  docker exec "$node" "$native_nft" add rule inet route_fixture managed_classification ip saddr 192.0.2.55 counter
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification > "$work/routed-conflict"
  reject_routed_apply renewal 'node routed state requires reconciliation'
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | cmp - "$work/routed-conflict"

  docker exec "$node" "$native_nft" -j list ruleset > "$work/routed-before-forged"
  docker exec "$node" cat "$journal" > "$work/routed-journal-before-forged"
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-done
  wait_published_node_marker routed-preflight-forged
  copy_routed_operation forged
  reject_routed_apply forged 'routed assignment is stale or not authorized'
  docker exec "$node" "$native_nft" -j list ruleset | cmp - "$work/routed-before-forged"
  docker exec "$node" cat "$journal" | cmp - "$work/routed-journal-before-forged"
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-forged-denied
  echo 'the formal Linux installer rejected an injected path in the structured plan before writing its journal or touching nftables'
}

copy_routed_operation() {
  docker cp "$ory:/tmp/switchyard-routed-fixture/$1.json" "$work/$1.json"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$1.json" | docker cp - "$node:/tmp/switchyard-routed-fixture"
}

publish_routed_native_bases() {
  pre_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | sha256sum | cut -d ' ' -f 1)
  guard_base=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)
  jq -cn --arg prerouting "$pre_base" --arg forwarding "$guard_base" '$ARGS.named' > "$work/routed-upgrade-bases.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - routed-upgrade-bases.json | docker cp - "$ory:/tmp"
  docker exec --user 10000 "$ory" touch "/tmp/routed-preflight-$1-bases"
  wait_published_node_marker "routed-preflight-$1-ready"
  copy_routed_operation "$1"
}

stage_routed_signing_keys() {
  for key in routed-signing.seed routed-foreign.seed; do
    docker cp "$ory:/tmp/$key" "$work/$key"
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$key" | docker cp - "$node:/tmp"
  done
}

transfer_routed_receipt() {
  chmod 0600 "$work/$1.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - "$1.json" | docker cp - "$ory:/tmp"
}

exercise_routed_ip_source() {
  copy_routed_node_config
  stage_routed_signing_keys
  run_routed_apply node --sign-key /tmp/routed-signing.seed > "$work/routed-import-receipt.json"
  routed_ping imported-source-v4 192.0.2.2 203.0.113.80 0
  routed_ping imported-source-v6 2001:db8:1::2 2001:db8:80::1 0
  routed_ping unrelated-source-v4 192.0.2.3 203.0.113.80 0
  routed_ping unrelated-source-v6 2001:db8:1::3 2001:db8:80::1 0
  test "$(routed_counter via_chosen)" -ge 2
  test "$(routed_counter managed_leaks)" -eq 0
  test "$(routed_counter via_fallback)" -ge 2
  transfer_routed_receipt routed-import-receipt
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-ip-source-installed
  echo 'native dual-stack traffic matched the imported IP object and preserved the unrelated fallback traffic'
}

exercise_routed_upgrade() {
  copy_routed_node_config
  stage_routed_signing_keys
  journal=/tmp/native-routed-journal/routed.json
  transition=/tmp/native-routed-journal/routed-transition.json
  if run_routed_apply node --sign-key /tmp/routed-foreign.seed > "$work/routed-wrong-key.log" 2>&1; then
    echo 'the routed node accepted the other scope signing key' >&2
    return 1
  fi
  grep -q 'routed installation receipt is invalid or stale' "$work/routed-wrong-key.log"
  docker exec "$node" test ! -e "$journal"
  run_routed_apply node > "$work/upgrade-first-receipt.json"
  jq -e '.targetRevision == 1 and .nodeFence == 1 and .reconciled == false' "$work/upgrade-first-receipt.json" >/dev/null
  docker exec "$node" cat "$journal" > "$work/upgrade-first-journal"
  routed_ping old-v4 192.0.2.2 203.0.113.80 0
  routed_ping old-v6 2001:db8:1::2 2001:db8:80::1 0
  run_routed_apply node --sign-key /tmp/routed-signing.seed > "$work/routed-signed-first.json"
  run_routed_apply node --sign-key /tmp/routed-signing.seed | cmp - "$work/routed-signed-first.json"
  transfer_routed_receipt routed-signed-first
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-signed-first
  publish_routed_native_bases upgrade
  reject_routed_apply node 'routed assignment is stale or not authorized'
  docker exec "$node" mkdir -m 0700 /tmp/empty-routed-journal
  copy_routed_operation missing-watermark
  reject_routed_apply missing-watermark 'node routed state requires reconciliation'
  run_routed_preflight upgrade > "$work/upgrade-prepare.json"
  jq -e '.revision == 2 and .nodeFence == 2 and .routes.pairCount == 2' "$work/upgrade-prepare.json" >/dev/null

  pause_routed_apply guard upgrade hold
  docker exec "$node" cat "$transition" | jq -e '.steps[0].attemptGeneration > 0 and
    (.steps[0] | has("observedDigest") | not) and .steps[1] == {} and .steps[2] == {}' >/dev/null
  docker exec "$node" cat "$journal" | cmp - "$work/upgrade-first-journal"
  routed_ping hold-common 192.0.2.2 203.0.113.80 0
  routed_ping hold-retiring 2001:db8:1::2 2001:db8:80::1 1
  routed_ping hold-new 2001:db8:1::4 2001:db8:80::2 1
  routed_ping hold-unrelated 2001:db8:1::3 2001:db8:80::1 0
  kill_routed_apply guard

  pause_routed_apply classifier upgrade changed
  docker exec "$node" cat "$transition" | jq -e '(.steps[0].observedDigest | length) == 64 and
    .steps[1].attemptGeneration > 0 and (.steps[1] | has("observedDigest") | not) and .steps[2] == {}' >/dev/null
  docker exec "$node" cat "$journal" | cmp - "$work/upgrade-first-journal"
  routed_ping changed-common 192.0.2.2 203.0.113.80 0
  routed_ping changed-retiring 2001:db8:1::2 2001:db8:80::1 1
  routed_ping changed-new 2001:db8:1::4 2001:db8:80::2 1
  kill_routed_apply classifier

  pause_routed_apply guard upgrade changed
  docker exec "$node" cat "$transition" | jq -e '(.steps[1].observedDigest | length) == 64 and
    .steps[2].attemptGeneration > 0 and (.steps[2] | has("observedDigest") | not)' >/dev/null
  docker exec "$node" cat "$journal" | cmp - "$work/upgrade-first-journal"
  routed_ping final-common 192.0.2.2 203.0.113.80 0
  routed_ping final-new 2001:db8:1::4 2001:db8:80::2 0
  routed_ping final-new-unmatched 2001:db8:1::4 2001:db8:80::1 1
  kill_routed_apply guard

  run_routed_apply upgrade > "$work/upgrade-receipt.json"
  jq -e --slurpfile pre "$work/upgrade-prepare.json" '
    .targetRevision == 2 and .nodeFence == 2 and .reconciled == true and .planHash == $pre[0].planHash' \
    "$work/upgrade-receipt.json" >/dev/null
  run_routed_apply upgrade | cmp - "$work/upgrade-receipt.json"
  run_routed_apply upgrade --sign-key /tmp/routed-signing.seed > "$work/routed-signed-second.json"
  transfer_routed_receipt routed-signed-second
  docker exec "$node" cat "$transition" | jq -e 'all(.steps[]; .observedGeneration > 0 and (.observedDigest | length) == 64)' >/dev/null
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  echo 'the real second route revision preserved common traffic, blocked newly added and retiring sources through the transition, and recovered three native writes after SIGKILL'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-upgrade-done

  publish_routed_native_bases rollback
  reject_routed_apply upgrade 'routed assignment is stale or not authorized'
  run_routed_apply rollback > "$work/rollback-receipt.json"
  jq -e --slurpfile original "$work/upgrade-first-receipt.json" '
    .targetRevision == 3 and .nodeFence == 3 and .reconciled == false and .planHash != $original[0].planHash' \
    "$work/rollback-receipt.json" >/dev/null
  routed_ping rollback-common 192.0.2.2 203.0.113.80 0
  routed_ping rollback-restored 2001:db8:1::2 2001:db8:80::1 0
  routed_ping rollback-unmatched 2001:db8:1::2 2001:db8:80::2 1
  run_routed_apply rollback | jq -e '.targetRevision == 3 and .nodeFence == 3 and .reconciled == true' >/dev/null
  run_routed_apply rollback --sign-key /tmp/routed-signing.seed > "$work/routed-signed-third.json"
  transfer_routed_receipt routed-signed-third
  echo 'rollback restored the prior authorized routes as revision three and rejected the old revision-two writer'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-rollback-done
}
