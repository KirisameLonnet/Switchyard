#!/bin/sh
# Sourced after the native Linux fixture proves namespace isolation.

start_linux_stage_follower() {
  docker exec -d "$node" /bin/sh -ec '
    echo "$$" > /tmp/linux-stage-follow.pid
    exec /tmp/switchyard node-routed-follow-stages --config "/tmp/linux-stage-fixture/$1.json" \
      --sign-key /tmp/linux-stage-fixture/signing.seed >/tmp/linux-stage-follow.jsonl 2>/tmp/linux-stage-follow.err
  ' routed-follower "$1"
}

await_linux_stage_event() {
  desired_stage=$1
  desired_state=$2
  for attempt in $(seq 1 110); do
    if docker exec "$node" cat /tmp/linux-stage-follow.jsonl 2>/dev/null | jq -es \
      --arg stage "$desired_stage" --arg state "$desired_state" \
      'any(.[]; .stage == $stage and .state == $state)' >/dev/null; then
      return 0
    fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .15
  done
  docker exec "$node" cat /tmp/linux-stage-follow.jsonl /tmp/linux-stage-follow.err >&2
  return 1
}

stop_linux_stage_follower() {
  docker exec "$node" /bin/sh -ec '
    pid=$(cat /tmp/linux-stage-follow.pid)
    test "$(cat "/proc/$pid/comm")" = switchyard
    kill -TERM "$pid"
    for attempt in $(seq 1 30); do
      test -e "/proc/$pid/stat" || exit 0
      [ "$(awk "{print \$3}" "/proc/$pid/stat")" != Z ] || exit 0
      sleep .1
    done
    exit 1
  '
}

exercise_linux_stage_follow() {
  wait_published_node_marker linux-stage-request
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture | docker cp - "$node:/tmp"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification > "$work/follow-classifier"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture untouched > "$work/follow-unrelated"
  start_linux_stage_follower first
  await_linux_stage_event prepare-return awaiting-permit
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-waiting
  for stage in prepare-egress prepare-return protect-ingress; do await_linux_stage_event "$stage" confirmed; done
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding > "$work/follow-guard"
  jq -e '[.nftables[] | .rule? | select(. != null)] | length == 2 and all(.[]; .expr[-1] | has("drop"))' "$work/follow-guard" >/dev/null
  if [ "$SWITCHYARD_LINUX_STAGE" = follow-activate ]; then
    exercise_linux_stage_follow_activation
    return
  fi
  docker exec "$node" "$native_ip" -4 route add blackhole 203.0.113.80/32 table 101
  await_linux_stage_event prepare-egress unavailable
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-drift
  wait_published_node_marker linux-stage-follow-restart
  stop_linux_stage_follower
  docker exec "$node" "$native_ip" -4 route del blackhole 203.0.113.80/32 table 101
  start_linux_stage_follower second
  for stage in prepare-egress prepare-return protect-ingress; do await_linux_stage_event "$stage" observed; done
  stop_linux_stage_follower
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding | cmp - "$work/follow-guard"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | cmp - "$work/follow-classifier"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture untouched | cmp - "$work/follow-unrelated"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-observed
}

exercise_linux_stage_follow_activation() {
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-prepared
  await_linux_stage_event activate-ingress confirmed
  await_linux_stage_event activate-ingress observed
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding > "$work/follow-active-guard"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification > "$work/follow-active-classifier"
  jq -e '[.nftables[] | .rule? | select(. != null)] | length == 4 and all(.[]; .comment | startswith("switchyard:activate:"))' "$work/follow-active-guard" >/dev/null
  jq -e '[.nftables[] | .rule? | select(. != null)] | length == 2 and all(.[]; .comment | startswith("switchyard:activate:"))' "$work/follow-active-classifier" >/dev/null
  stop_linux_stage_follower
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-activated
  wait_published_node_marker linux-stage-follow-switch-replica
  start_linux_stage_follower second
  for stage in prepare-egress prepare-return protect-ingress activate-ingress; do await_linux_stage_event "$stage" observed; done
  stop_linux_stage_follower
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding | cmp - "$work/follow-active-guard"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification | cmp - "$work/follow-active-classifier"
  docker exec "$node" "$native_nft" -j list chain inet route_fixture untouched | cmp - "$work/follow-unrelated"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-follow-activation-observed
}
