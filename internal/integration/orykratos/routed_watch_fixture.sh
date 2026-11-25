#!/bin/sh
# Sourced only from the disposable routed Linux fixture.

start_routed_watch() {
  docker exec -d -e GOMAXPROCS=2 "$node" /bin/sh -ec '
    printf "%s\n" "$$" > "/tmp/watch-$1.pid"
    exec /tmp/switchyard node-routed-watch --config "/tmp/$2/watch.json" > "/tmp/watch-$1.log" 2>&1
  ' watch "$1" "${2:-switchyard-routed-fixture}"
}

wait_routed_watch_line() {
  for attempt in $(seq 1 120); do
    if docker exec "$node" grep -Fqx "$2" "/tmp/watch-$1.log" 2>/dev/null; then return 0; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  docker exec "$node" cat "/tmp/watch-$1.log" >&2 || :
  printf 'watch process did not report %s\n' "$2" >&2
  return 1
}

stop_routed_watch() {
  docker exec "$node" /bin/sh -ec '
    IFS= read -r pid < "/tmp/watch-$1.pid"
    test "$(cat "/proc/$pid/comm")" = switchyard
    kill "-$2" "$pid"
  ' watch "$1" "${2:-TERM}"
}

exercise_routed_watch() {
  copy_routed_node_config
  docker exec "$node" /bin/sh -ec 'printf "initial\n" > /tmp/route-stop-guard'
  start_routed_watch first
  wait_routed_watch_line first '{"state":"waiting"}'
  docker exec "$node" test ! -e /tmp/native-routed-journal/routed.json
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-watch-waiting
  for attempt in $(seq 1 120); do
    writer_pid=$(docker exec "$node" cat /tmp/route-paused-guard 2>/dev/null || :)
    if [ -n "$writer_pid" ]; then break; fi
    sleep .1
  done
  case "$writer_pid" in
    *[!0-9]*|'') docker exec "$node" cat /tmp/watch-first.log >&2; return 1 ;;
  esac
  test "$(docker exec "$node" cat /tmp/watch-first.pid)" = "$writer_pid"
  docker exec "$node" grep -Eq '^State:[[:space:]]+T' "/proc/$writer_pid/status"
  docker exec "$node" cat /tmp/native-routed-journal/routed.json | jq -e '
    .permit.operationId == "watch-routed" and .guardAttemptGeneration > 0 and .classifierDigest == null' >/dev/null
  kill_routed_apply guard
  routed_ping watch-crash-v4 192.0.2.2 203.0.113.80 1
  routed_ping watch-crash-v6 2001:db8:1::2 2001:db8:80::1 1
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-watch-killed
  echo 'the actual assignment watch woke a Linux node from an empty queue; SIGKILL after real guard activation left both families blocked'

  wait_published_node_marker routed-preflight-watch-resume
  start_routed_watch recovery
  confirm='{"state":"confirmed","operationId":"watch-routed","targetRevision":1}'
  wait_routed_watch_line recovery "$confirm"
  routed_ping watch-confirmed-v4 192.0.2.2 203.0.113.80 0
  routed_ping watch-confirmed-v6 2001:db8:1::2 2001:db8:80::1 0
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  docker exec "$node" cat /tmp/native-routed-journal/routed-receipt.json > "$work/watch-sealed.json"
  jq -e '.installation.permit.operationId == "watch-routed" and (.signature | length) == 86' "$work/watch-sealed.json" >/dev/null
  for chain in managed_forwarding managed_classification; do
    docker exec "$node" "$native_nft" -a -j list chain inet route_fixture "$chain" > "$work/watch-previous-$chain.json"
  done
  stop_routed_watch recovery KILL
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-watch-confirmed

  wait_published_node_marker routed-preflight-watch-replay
  start_routed_watch replay
  wait_routed_watch_line replay "$confirm"
  stop_routed_watch replay
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-watch-replayed
  wait_published_node_marker routed-preflight-watch-missing-history
  start_routed_watch stale
  wait_routed_watch_line stale '{"state":"receipt-rejected","operationId":"watch-routed","targetRevision":1}'
  stop_routed_watch stale
  for chain in managed_forwarding managed_classification; do
    docker exec "$node" "$native_nft" -a -j list chain inet route_fixture "$chain" | cmp - "$work/watch-previous-$chain.json"
  done
  docker exec "$node" cat /tmp/native-routed-journal/routed-receipt.json | cmp - "$work/watch-sealed.json"
  echo 'expired receipt replay from the node journal preserved both native chains and the sealed bytes; missing server history was rejected'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-watch-rejected
}
