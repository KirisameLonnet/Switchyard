#!/bin/sh
# Sourced from the disposable two-router scheduler fixture.

exercise_routed_conflict() {
  watch_config=/tmp/switchyard-auto-second/watch.json
  node=$second_node
  work_operation=$(docker exec "$node" cat /tmp/native-routed-journal/routed.json | jq -er '.permit.operationId')
  wait_published_node_marker routed-preflight-conflict-edit
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_forwarding counter comment "fixture-downstream-conflict"
NFT
  wait_routed_watch_line auto-second "$(jq -cn --arg id "$work_operation" '{state:"conflict-reported",operationId:$id,targetRevision:1}')"
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-conflict-reported
  wait_published_node_marker routed-preflight-conflict-repair
  stop_routed_watch auto-second KILL
  handle=$(docker exec "$node" "$native_nft" -a -j list chain inet route_fixture managed_forwarding |
    jq -er '[.nftables[].rule | select(.comment == "fixture-downstream-conflict") | .handle] | select(length == 1)[0]')
  docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$handle"
  docker exec "$node" /tmp/switchyard node-routed-resume --config "$watch_config" |
    jq -e '.state == "observed" and .targetRevision == 1' >/dev/null
  start_routed_watch conflict-recovered switchyard-auto-second
  node=$first_node
  for attempt in $(seq 1 320); do
    if docker exec "$node" grep -Fqx '{"state":"confirmed","operationId":"conflict-recovered-upstream","targetRevision":1}' /tmp/watch-auto-first.log; then
      break
    fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  docker exec "$node" grep -Fqx '{"state":"confirmed","operationId":"conflict-recovered-upstream","targetRevision":1}' /tmp/watch-auto-first.log
  routed_ping conflict-recovered-v4 192.0.2.2 203.0.113.80 0
  routed_ping conflict-recovered-v6 2001:db8:1::2 2001:db8:80::1 0
  test "$(routed_counter managed_leaks)" -eq 0
  stop_routed_watch auto-first
  node=$second_node
  stop_routed_watch conflict-recovered
  node=$first_node
  echo 'an actual downstream native edit reached the mTLS conflict service; after exact repair both scoped agents forwarded dual-stack at the same target with fresh fences'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-conflict-upstream-installed
}
