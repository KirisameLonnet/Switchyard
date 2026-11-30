#!/bin/sh
# Loaded only by the disposable mixed-platform fixture.

prepare_mixed_guard_fault() {
  docker exec -i "$node" /bin/sh -se <<'WRAPPER'
cat > /tmp/mixed-guard-nft <<'NFT_HELPER'
#!/bin/sh
set -eu
if [ "$*" = '-j -- list chain inet route_fixture managed_forwarding' ] && [ -f /tmp/mixed-guard-stop ]; then
  observed=$(/tmp/native-toolkit/nft "$@")
  IFS= read -r action < /tmp/mixed-guard-stop
  case "$action:$observed" in
    protect:*switchyard:protect:*|resume:*switchyard:activate:*)
      kill -STOP "$PPID"
      printf '%s\n' "$PPID" > /tmp/mixed-guard-stopped
      ;;
  esac
  printf '%s\n' "$observed"
else
  exec /tmp/native-toolkit/nft "$@"
fi
NFT_HELPER
chmod 0700 /tmp/mixed-guard-nft
WRAPPER
}

stop_mixed_linux_follower() {
  docker exec "$node" /bin/sh -ec 'kill -TERM "$(cat /tmp/mixed-linux-follower.pid)"'
  for attempt in $(seq 1 100); do
    if ! docker exec "$node" /bin/sh -ec 'kill -0 "$(cat /tmp/mixed-linux-follower.pid)"' 2>/dev/null; then return; fi
    sleep .1
  done
  echo 'mixed Linux follower failed to stop' >&2
  return 1
}

arm_mixed_guard_interruption() {
  docker exec "$node" /bin/sh -ec 'rm -f /tmp/mixed-guard-stopped; printf "%s\n" "$1" > /tmp/mixed-guard-stop' sh "$1"
}

run_mixed_guard_change() {
  docker exec "$node" /tmp/switchyard node-routed-change-guard --config /tmp/linux-stage-fixture/second.json \
    --sign-key /tmp/linux-stage-fixture/signing.seed --action "$1"
}

read_mixed_guard_checkpoint() {
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-guard-change-*.json; test "$#" -eq 1; cat "$1"'
}

write_mixed_guard_checkpoint() {
  docker exec -i "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-guard-change-*.json; test "$#" -eq 1; cat > "$1"'
}

reject_mixed_guard_change() {
  if run_mixed_guard_change "$1" > "$work/mixed-guard-rejected.out" 2> "$work/mixed-guard-rejected.err"; then
    echo 'guard recovery accepted unknown native state or an invalid signed journal' >&2
    return 1
  fi
  test ! -s "$work/mixed-guard-rejected.out"
}

recover_interrupted_mixed_guard() {
  local action=$1 stopped='' foreign_handle
  for attempt in $(seq 1 180); do
    stopped=$(docker exec "$node" cat /tmp/mixed-guard-stopped 2>/dev/null || :)
    if [ -n "$stopped" ]; then break; fi
    if ! kill -0 "$native_work" 2>/dev/null; then break; fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .1
  done
  case "$stopped" in *[!0-9]*|'')
    echo "missing $action post-write interruption" >&2
    cat "$work/mixed-$action-interrupted.err" >&2 || :
    docker exec "$node" cat /tmp/mixed-linux-follower.jsonl /tmp/mixed-linux-follower.err >&2 || :
    read_mixed_guard_checkpoint >&2 || :
    return 1 ;;
  esac
  docker exec "$node" /bin/sh -ec '
    test "$(cat "/proc/$1/comm")" = switchyard
    grep -q "^State:.*T (stopped)" "/proc/$1/status"
    kill -KILL "$1"
    rm /tmp/mixed-guard-stop
  ' sh "$stopped"
  printf 'Interrupted Linux %s after its native pair commit, before signing the result\n' "$action"
  if wait "$native_work"; then echo 'killed guard command reported success' >&2; return 1; fi
  native_work=''
  test ! -s "$work/mixed-$action-interrupted.out"
  read_mixed_guard_checkpoint > "$work/mixed-$action-pending.json"
  jq -e --arg action "$action" '.intent.change.action == $action and .result == null and (.signature | length > 0)' \
    "$work/mixed-$action-pending.json" >/dev/null
  read_activation_chain managed_forwarding > "$work/mixed-$action-guard.json"
  read_activation_chain managed_classification > "$work/mixed-$action-classifier.json"
  read_activation_chain untouched > "$work/mixed-$action-independent.json"
  if [ "$action" = protect ]; then
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
  else
    mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  fi
  mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081

  # A foreign rule must survive a refused recovery, even after our own batch
  # committed. Removing that exact foreign handle restores the owned bytes.
  docker exec "$node" "$native_nft" add rule inet route_fixture managed_forwarding ip saddr 203.0.113.90 drop
  read_activation_chain managed_forwarding > "$work/mixed-$action-external.json"
  reject_mixed_guard_change "$action"
  read_activation_chain managed_forwarding | cmp - "$work/mixed-$action-external.json"
  read_activation_chain managed_classification | cmp - "$work/mixed-$action-classifier.json"
  foreign_handle=$(jq -er '.nftables[-1].rule.handle' "$work/mixed-$action-external.json")
  docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$foreign_handle"

  # The pending intent is signed independently of the original activation.
  jq -c '.intent.toBatch = ("0" * 64)' "$work/mixed-$action-pending.json" > "$work/mixed-$action-tampered.json"
  write_mixed_guard_checkpoint < "$work/mixed-$action-tampered.json"
  reject_mixed_guard_change "$action"
  grep -Fq 'journal is unavailable' "$work/mixed-guard-rejected.err"
  read_activation_chain managed_forwarding | cmp - "$work/mixed-$action-guard.json"
  read_activation_chain managed_classification | cmp - "$work/mixed-$action-classifier.json"
  write_mixed_guard_checkpoint < "$work/mixed-$action-pending.json"

  run_mixed_guard_change "$action" > "$work/mixed-$action-recovered.json"
  read_mixed_guard_checkpoint > "$work/mixed-$action-final.json"
  jq -e --slurpfile before "$work/mixed-$action-pending.json" '
    .intent == $before[0].intent and .signature == $before[0].signature and
    .result != null and (.resultSignature | length > 0)' "$work/mixed-$action-final.json" >/dev/null
  # Also reject a forged completed native measurement, with no kernel write.
  jq -c '.result.guardSha256 = ("0" * 64)' "$work/mixed-$action-final.json" > "$work/mixed-$action-result-tampered.json"
  write_mixed_guard_checkpoint < "$work/mixed-$action-result-tampered.json"
  reject_mixed_guard_change "$action"
  grep -Fq 'journal is unavailable' "$work/mixed-guard-rejected.err"
  write_mixed_guard_checkpoint < "$work/mixed-$action-final.json"
  run_mixed_guard_change "$action" | cmp - "$work/mixed-$action-recovered.json"
  read_activation_chain managed_forwarding | cmp - "$work/mixed-$action-guard.json"
  read_activation_chain managed_classification | cmp - "$work/mixed-$action-classifier.json"
  read_activation_chain untouched | cmp - "$work/mixed-$action-independent.json"
  printf 'Linux %s recovered its exact committed batch after SIGKILL, refused foreign edits and forged checkpoints, and performed no reinstall\n' "$action"
}
