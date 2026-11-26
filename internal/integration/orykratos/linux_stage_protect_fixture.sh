#!/bin/sh
# Sourced only in the checked private Linux native route fixture.

prepare_linux_stage_protect() {
  docker exec -i "$node" /bin/sh -se <<'WRAPPER'
cat > /tmp/linux-stage-protect-nft <<'NFT_HELPER'
#!/bin/sh
set -eu
native_nft=/tmp/native-toolkit/nft
if [ "$*" = "-j -- list chain inet route_fixture managed_forwarding" ] &&
  [ -e /tmp/linux-stage-stop-after-write ]; then
  observed=$("$native_nft" "$@")
  case "$observed" in
    *'switchyard:protect:'*)
      kill -STOP "$PPID"
      printf '%s\n' "$PPID" > /tmp/linux-stage-protect-stopped
      ;;
  esac
  printf '%s\n' "$observed"
else
  exec "$native_nft" "$@"
fi
NFT_HELPER
chmod 0700 /tmp/linux-stage-protect-nft
WRAPPER
}

run_linux_stage_protect() {
  config=$1
  key=$2
  shift 2
  docker exec "$node" /tmp/switchyard node-routed-protect-ingress \
    --config "/tmp/linux-stage-fixture/$config.json" --sign-key "/tmp/linux-stage-fixture/$key.seed" \
    --permit /tmp/linux-stage-fixture/protect-permit.json "$@"
}

reject_linux_stage_protect() {
  expected=$1
  shift
  if run_linux_stage_protect "$@" > "$work/linux-stage-protect-rejected" 2> "$work/linux-stage-protect-error" ||
    [ -s "$work/linux-stage-protect-rejected" ] || ! grep -Fq "$expected" "$work/linux-stage-protect-error"; then
    echo "the formal Linux guard did not refuse $expected" >&2
    cat "$work/linux-stage-protect-error" >&2
    return 1
  fi
}

read_linux_stage_chain() {
  docker exec "$node" "$native_nft" -j list chain inet route_fixture "$1"
}

exercise_linux_stage_protect() {
  wait_published_node_marker linux-stage-request
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture | docker cp - "$node:/tmp"
  read_linux_stage_chain managed_classification > "$work/protect-classifier-base"
  read_linux_stage_chain managed_forwarding > "$work/protect-guard-base"
  reject_linux_stage_protect 'route stage scope is not authorized' foreign signing
  reject_linux_stage_protect 'installation receipt is invalid or stale' first foreign
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_forwarding iifname "lan" ip saddr 192.0.2.2 drop
add rule inet route_fixture managed_forwarding iifname "lan" ip6 saddr 2001:db8:1::2 drop
NFT
  read_linux_stage_chain managed_forwarding > "$work/protect-lookalike"
  reject_linux_stage_protect 'node routed state requires reconciliation' first signing
  read_linux_stage_chain managed_forwarding | cmp - "$work/protect-lookalike"
  docker exec "$node" "$native_nft" flush chain inet route_fixture managed_forwarding
  read_linux_stage_chain managed_forwarding | cmp - "$work/protect-guard-base"
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-protect-*.json; test ! -e "$1"'

  docker exec "$node" touch /tmp/linux-stage-stop-after-write
  run_linux_stage_protect first signing > "$work/protect-killed-output" 2> "$work/protect-killed-error" &
  native_work=$!
  protect_pid=''
  for attempt in $(seq 1 100); do
    protect_pid=$(docker exec "$node" cat /tmp/linux-stage-protect-stopped 2>/dev/null || :)
    if [ -n "$protect_pid" ]; then break; fi
    if ! kill -0 "$native_work" 2>/dev/null; then break; fi
    sleep .1
  done
  case "$protect_pid" in *[!0-9]*|'') cat "$work/protect-killed-error" >&2; return 1 ;; esac
  docker exec "$node" /bin/sh -ec '
    test "$(cat "/proc/$1/comm")" = switchyard
    grep -q "^State:.*T (stopped)" "/proc/$1/status"
    kill -KILL "$1"
    rm /tmp/linux-stage-stop-after-write
  ' protect-fixture "$protect_pid"
  if wait "$native_work"; then echo 'the killed production command reported a success' >&2; return 1; fi
  native_work=''
  test ! -s "$work/protect-killed-output"
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-protect-*.json; test "$#" -eq 1; cat "$1"' > "$work/protect-pending"
  jq -e '(.attempt.beforeGeneration > 0) and (.attempt.batchId | test("^[a-f0-9]{64}$")) and (.proof == null)' "$work/protect-pending" >/dev/null
  read_linux_stage_chain managed_forwarding > "$work/protect-applied"
  jq -e --slurpfile pending "$work/protect-pending" '
    [.nftables[].rule? | select(. != null)] |
    length == 2 and all(.[]; .comment == ("switchyard:protect:" + $pending[0].attempt.batchId) and
      (.expr|length) == 3 and (.expr[-1]|has("drop"))) and
    .[0].expr[0].match.right == "lan" and .[1].expr[0].match.right == "lan" and
    .[0].expr[1].match.right == "192.0.2.2" and .[1].expr[1].match.right == "2001:db8:1::2"
  ' "$work/protect-applied" >/dev/null
  read_linux_stage_chain managed_classification | cmp - "$work/protect-classifier-base"
  docker exec "$node" "$native_nft" add rule inet route_fixture untouched ip saddr 203.0.113.88 drop
  read_linux_stage_chain untouched > "$work/protect-external"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-protect-crashed
  wait_published_node_marker linux-stage-protect-recover

  run_linux_stage_protect second signing > "$work/linux-stage-protect-receipt.json"
  run_linux_stage_protect first signing | cmp - "$work/linux-stage-protect-receipt.json"
  read_linux_stage_chain managed_forwarding | cmp - "$work/protect-applied"
  read_linux_stage_chain managed_classification | cmp - "$work/protect-classifier-base"
  read_linux_stage_chain untouched | cmp - "$work/protect-external"
  run_linux_stage_protect first signing --refresh > "$work/linux-stage-protect-observation.json"

  # An external removal leaves the chain at its original bytes. Even then a
  # completed ProtectIngress must neither recreate a hold nor renew readiness.
  docker exec "$node" "$native_nft" flush chain inet route_fixture managed_forwarding
  reject_linux_stage_protect 'node routed state requires reconciliation' second signing --refresh
  reject_linux_stage_protect 'node routed state requires reconciliation' first signing
  read_linux_stage_chain managed_forwarding | cmp - "$work/protect-guard-base"
  read_linux_stage_chain managed_classification | cmp - "$work/protect-classifier-base"
  read_linux_stage_chain untouched | cmp - "$work/protect-external"
  transfer_routed_receipt linux-stage-protect-receipt
  transfer_routed_receipt linux-stage-protect-observation
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-protect-recovered
  echo 'guard stayed drop-only, preserved classifier and concurrent unrelated changes, rejected an unmarked lookalike, and reconciled SIGKILL through the other mTLS replica without rewriting native rules'
}
