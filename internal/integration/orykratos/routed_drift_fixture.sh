#!/bin/sh
# Sourced from the disposable two-router scheduler fixture.

exercise_routed_drift() {
  conflict_file=/tmp/native-routed-journal/routed-conflict.json
  watch_config=/tmp/switchyard-auto-first/watch.json
  node=$first_node
  for chain in managed_forwarding managed_classification; do
    docker exec "$node" "$native_nft" -j list chain inet route_fixture "$chain" > "$work/before-$chain.json"
  done
  work_operation=$(docker exec "$node" cat /tmp/native-routed-journal/routed.json | jq -er '.permit.operationId')
  conflict_event=$(jq -cn --arg id "$work_operation" '{state:"conflicted",operationId:$id,targetRevision:1,reason:"nftables-owned-chain-changed"}')
  wait_published_node_marker routed-preflight-drift-offline
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_forwarding counter comment "fixture-outside-forward"
NFT
  wait_routed_watch_line auto-first "$conflict_event"
  docker exec "$node" cat "$conflict_file" > "$work/routed-conflict.json"
  jq -e '.observation.targetRevision == 1 and .observation.reason == "nftables-owned-chain-changed" and (.checkpointSha256 | length) == 64' \
    "$work/routed-conflict.json" >/dev/null
  routed_ping drift-offline-v4 192.0.2.2 203.0.113.80 0
  routed_ping drift-offline-v6 2001:db8:1::2 2001:db8:80::1 0
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-drift-observed-offline

  wait_published_node_marker routed-preflight-drift-online
  stop_routed_watch auto-first KILL
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_classification counter comment "fixture-outside-classify"
NFT
  if docker exec "$node" /tmp/switchyard node-routed-resume --config "$watch_config" > "$work/resume-drift.log" 2>&1; then
    echo 'node resumed while an outside rule was still installed' >&2; return 1
  fi
  grep -q 'node routed ownership conflict requires exact reconciliation' "$work/resume-drift.log"
  start_routed_watch drift-first switchyard-auto-first
  wait_routed_watch_line drift-first "$conflict_event"
  wait_routed_watch_line drift-first "$(jq -cn --arg id "$work_operation" '{state:"conflict-reported",operationId:$id,targetRevision:1}')"
  docker exec "$node" cat "$conflict_file" | cmp - "$work/routed-conflict.json"
  node=$second_node
  wait_auto_routed_confirmation auto-second 2
  node=$first_node
  docker exec "$node" cat /tmp/native-routed-journal/routed.json | jq -e '.permit.targetRevision == 1' >/dev/null
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-drift-downstream-only

  wait_published_node_marker routed-preflight-drift-new-permit
  stop_routed_watch drift-first
  for chain in managed_forwarding managed_classification; do
    handle=$(docker exec "$node" "$native_nft" -a -j list chain inet route_fixture "$chain" |
      jq -er '[.nftables[].rule | select(.comment? | strings | startswith("fixture-outside-")) | .handle] | select(length == 1)[0]')
    docker exec "$node" "$native_nft" delete rule inet route_fixture "$chain" handle "$handle"
    docker exec "$node" "$native_nft" -j list chain inet route_fixture "$chain" | cmp - "$work/before-$chain.json"
  done
  docker cp "$ory:/tmp/switchyard-auto-first/apply-after-drift.json" "$work/apply-after-drift.json"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - apply-after-drift.json | docker cp - "$node:/tmp/switchyard-auto-first"
  if docker exec "$node" /tmp/switchyard node-routed-apply --config /tmp/switchyard-auto-first/apply-after-drift.json \
    > "$work/apply-drift.log" 2>&1; then
    echo 'a real new permit bypassed the persisted conflict after manual repair' >&2; return 1
  fi
  grep -q 'node routed ownership conflict requires exact reconciliation' "$work/apply-drift.log"
  docker exec "$node" /tmp/switchyard node-routed-observe --config "$watch_config" |
    jq -e '.state == "conflicted" and .targetRevision == 1' >/dev/null
  docker exec "$node" /tmp/switchyard node-routed-resume --config "$watch_config" |
    jq -e '.state == "observed" and .targetRevision == 1' >/dev/null
  docker exec "$node" test ! -e "$conflict_file"
  start_routed_watch drift-recovered switchyard-auto-first
  wait_auto_routed_confirmation drift-recovered 2
  routed_ping drift-recovered-v4 192.0.2.2 203.0.113.80 0
  routed_ping drift-recovered-v6 2001:db8:1::2 2001:db8:80::1 0
  test "$(routed_counter managed_leaks)" -eq 0
  stop_routed_watch drift-recovered
  node=$second_node
  stop_routed_watch auto-second
  node=$first_node
  echo 'two external nftables edits were retained across SIGKILL and scope restart; only exact operator reconciliation released a real queued permit'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-drift-cleared
}
