#!/bin/sh
# Sourced from the disposable two-router scheduler fixture.

wait_routed_hold_stop() {
  held_stage=${3:-guard}
  for attempt in $(seq 1 "$2"); do
    writer_pid=$(docker exec "$node" cat "/tmp/route-paused-$held_stage" 2>/dev/null || :)
    if [ -n "$writer_pid" ]; then break; fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  case "$writer_pid" in
    *[!0-9]*|'') docker exec "$node" cat "/tmp/watch-$1.log" >&2 || :; return 1 ;;
  esac
  test "$(docker exec "$node" cat "/tmp/watch-$1.pid")" = "$writer_pid"
  docker exec "$node" grep -Eq '^State:[[:space:]]+T' "/proc/$writer_pid/status"
}

exercise_routed_hold() {
  journal=/tmp/native-routed-journal/routed.json
  node=$first_node
  operation=$(docker exec "$node" cat "$journal" | jq -er '.permit.operationId')
  wait_published_node_marker routed-preflight-hold-offline
  wait_routed_watch_line auto-first '{"state":"authority-unavailable"}'
  routed_ping hold-offline-v4 192.0.2.2 203.0.113.80 0
  routed_ping hold-offline-v6 2001:db8:1::2 2001:db8:80::1 0
  docker exec "$node" cat "$journal" | jq -e '.dependencyHold == null' >/dev/null
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-hold-offline-forwarded

  wait_published_node_marker routed-preflight-hold-conflict
  docker exec "$node" /bin/sh -ec 'printf "dependency-hold\n" > /tmp/route-stop-guard'
  docker exec -i "$second_node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_forwarding counter comment "fixture-dependency-conflict"
NFT
  wait_routed_hold_stop auto-first 180
  docker exec "$node" cat "$journal" |
    jq -e '.dependencyHold.guardAttemptGeneration > 0 and .dependencyHold.guardDigest == null' >/dev/null
  routed_ping hold-managed-v4 192.0.2.2 203.0.113.80 1
  routed_ping hold-managed-v6 2001:db8:1::2 2001:db8:80::1 1
  routed_ping hold-unrelated-v4 192.0.2.3 203.0.113.80 0
  routed_ping hold-unrelated-v6 2001:db8:1::3 2001:db8:80::1 0
  kill_routed_apply guard
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-hold-disrupted
  start_routed_watch held-first switchyard-auto-first
  wait_routed_watch_line held-first "$(jq -cn --arg id "$operation" '{state:"dependency-held",operationId:$id,targetRevision:1,reason:"routed-dependency-held"}')"
  wait_routed_watch_line held-first "$(jq -cn --arg id "$operation" '{state:"conflict-reported",operationId:$id,targetRevision:1}')"
  docker exec "$node" cat "$journal" | jq -e '(.dependencyHold.guardDigest | length) == 64' >/dev/null
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-hold-acknowledged

  if [ "$mode" = serve-routed-held-upgrade ]; then exercise_held_upgrade; return; fi
  wait_published_node_marker routed-preflight-hold-repair
  docker exec "$node" /bin/sh -ec 'printf "dependency-restore\n" > /tmp/route-stop-guard'
  repair_routed_hold_downstream

  node=$first_node
  wait_routed_hold_stop held-first 330
  docker exec "$node" cat "$journal" | jq -e '.dependencyHold.restoreAttemptGeneration > 0 and .permit.nodeFence == 1' >/dev/null
  routed_ping hold-restored-v4 192.0.2.2 203.0.113.80 0
  routed_ping hold-restored-v6 2001:db8:1::2 2001:db8:80::1 0
  kill_routed_apply guard
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-hold-restore-disrupted
  if [ "$mode" = serve-routed-held-restore-upgrade ]; then exercise_held_upgrade; return; fi
  wait_published_node_marker routed-preflight-hold-restore-resume
  start_routed_watch fresh-first switchyard-auto-first
  wait_auto_routed_confirmation fresh-first
  docker exec "$node" cat "$journal" | jq -e '.dependencyHold == null and .permit.nodeFence == 2' >/dev/null
  routed_ping hold-confirmed-v4 192.0.2.2 203.0.113.80 0
  routed_ping hold-confirmed-v6 2001:db8:1::2 2001:db8:80::1 0
  test "$(routed_counter managed_leaks)" -eq 0
  stop_routed_watch fresh-first
  node=$second_node
  stop_routed_watch fresh-second
  node=$first_node
  echo 'real managed traffic stopped at the original upstream while unrelated traffic survived; SIGKILL at both guard writes preserved recoverable state'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-hold-restore-complete
}

repair_routed_hold_downstream() {
  node=$second_node
  stop_routed_watch auto-second KILL
  handle=$(docker exec "$node" "$native_nft" -a -j list chain inet route_fixture managed_forwarding |
    jq -er '[.nftables[].rule | select(.comment == "fixture-dependency-conflict") | .handle] | select(length == 1)[0]')
  docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$handle"
  docker exec "$node" /tmp/switchyard node-routed-resume --config /tmp/switchyard-auto-second/watch.json |
    jq -e '.state == "observed" and .targetRevision == 1' >/dev/null
  start_routed_watch fresh-second switchyard-auto-second
}

exercise_held_upgrade() {
  wait_published_node_marker routed-preflight-held-upgrade-repair 330
  node=$first_node
  docker exec "$node" /bin/sh -ec 'printf "changed\n" > /tmp/route-stop-classifier'
  watcher=held-first
  if [ "$mode" = serve-routed-held-restore-upgrade ]; then
    start_routed_watch replacing-first switchyard-auto-first
    watcher=replacing-first
  else
    repair_routed_hold_downstream
  fi
  node=$first_node
  wait_routed_hold_stop "$watcher" 170 classifier
  docker exec "$node" cat /tmp/native-routed-journal/routed-transition.json | jq -e '
    .permit.targetRevision == 2 and (.steps[0].observedDigest | length) == 64 and
    .steps[1].attemptGeneration > 0 and .steps[1].observedDigest == null and .steps[2].observedDigest == null' >/dev/null
  routed_ping held-upgrade-old-v6 2001:db8:1::2 2001:db8:80::1 1
  routed_ping held-upgrade-new-v6 2001:db8:1::2 2001:db8:80::2 1
  routed_ping held-upgrade-v4 192.0.2.2 203.0.113.80 1
  routed_ping held-upgrade-unrelated-v4 192.0.2.3 203.0.113.80 0
  routed_ping held-upgrade-unrelated-v6 2001:db8:1::3 2001:db8:80::2 0
  kill_routed_apply classifier
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-held-upgrade-disrupted
  wait_published_node_marker routed-preflight-held-upgrade-resume
  start_routed_watch fresh-first switchyard-auto-first
  wait_auto_routed_confirmation fresh-first 2
  docker exec "$node" cat "$journal" | jq -e '.dependencyHold == null and .permit.targetRevision == 2' >/dev/null
  routed_ping held-upgrade-confirmed-v4 192.0.2.2 203.0.113.80 0
  routed_ping held-upgrade-confirmed-v6 2001:db8:1::2 2001:db8:80::2 0
  routed_ping held-upgrade-retired-v6 2001:db8:1::2 2001:db8:80::1 1
  test "$(routed_counter managed_leaks)" -eq 0
  stop_routed_watch fresh-first
  node=$second_node
  stop_routed_watch fresh-second
  node=$first_node
  echo 'the newer Linux target stayed blocked through physical classifier interruption and forwarded only its approved destinations after fresh native confirmation'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-held-upgrade-installed
}
