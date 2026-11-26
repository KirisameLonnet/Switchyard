#!/bin/sh
# Sourced only after validating the disposable network and native leases.

prepare_linux_stage_activation() {
  docker exec -i "$node" /bin/sh -se <<'WRAPPER'
cat > /tmp/linux-stage-activate-nft <<'NFT_HELPER'
#!/bin/sh
set -eu
native_nft=/tmp/native-toolkit/nft
if [ "$*" = "-j -- list chain inet route_fixture managed_classification" ] &&
  [ -e /tmp/linux-stage-stop-activation ]; then
  observed=$("$native_nft" "$@")
  case "$observed" in
    *'switchyard:activate:'*)
      kill -STOP "$PPID"
      printf '%s\n' "$PPID" > /tmp/linux-stage-activation-stopped
      ;;
  esac
  printf '%s\n' "$observed"
else
  exec "$native_nft" "$@"
fi
NFT_HELPER
chmod 0700 /tmp/linux-stage-activate-nft
WRAPPER
}

run_linux_stage_activation() {
  command=$1
  config=$2
  permit=$3
  shift 3
  docker exec "$node" /tmp/switchyard "$command" --config "/tmp/linux-stage-fixture/$config.json" \
    --sign-key /tmp/linux-stage-fixture/signing.seed --permit "/tmp/linux-stage-fixture/$permit-permit.json" "$@"
}

read_activation_chain() {
  docker exec "$node" "$native_nft" -j list chain inet route_fixture "$1"
}

reject_linux_stage_activation() {
  expected=$1
  shift
  if run_linux_stage_activation node-routed-activate-ingress "$@" > "$work/activation-rejected" 2> "$work/activation-error" ||
    [ -s "$work/activation-rejected" ] || ! grep -Fq "$expected" "$work/activation-error"; then
    echo "the formal Linux activation did not refuse $expected" >&2
    cat "$work/activation-error" >&2
    return 1
  fi
}

exercise_linux_stage_activation() {
  wait_published_node_marker linux-stage-request
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture | docker cp - "$node:/tmp"
  run_linux_stage_activation node-routed-prepare-return first return > "$work/activation-prepared-return"
  run_linux_stage_activation node-routed-prepare-egress first egress > "$work/activation-prepared-egress"
  run_linux_stage_activation node-routed-protect-ingress first protect > "$work/activation-prepared-protect"
  read_activation_chain managed_forwarding > "$work/activation-hold"
  read_activation_chain managed_classification > "$work/activation-classifier-base"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-activation-prepared
  wait_published_node_marker linux-stage-activate-permit.json
  docker cp "$ory:/tmp/linux-stage-activate-permit.json" "$work/activate-permit.json"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - activate-permit.json | docker cp - "$node:/tmp/linux-stage-fixture"

  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-egress-*.json; mv "$1" "$1.detached"'
  reject_linux_stage_activation 'native route stage permit' first activate
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-egress-*.json.detached; mv "$1" "${1%.detached}"'
  read_activation_chain managed_forwarding | cmp - "$work/activation-hold"
  read_activation_chain managed_classification | cmp - "$work/activation-classifier-base"

  docker exec "$node" touch /tmp/linux-stage-stop-activation
  run_linux_stage_activation node-routed-activate-ingress first activate > "$work/activation-killed-output" 2> "$work/activation-killed-error" &
  native_work=$!
  activation_pid=''
  for attempt in $(seq 1 100); do
    activation_pid=$(docker exec "$node" cat /tmp/linux-stage-activation-stopped 2>/dev/null || :)
    if [ -n "$activation_pid" ]; then break; fi
    if ! kill -0 "$native_work" 2>/dev/null; then break; fi
    sleep .1
  done
  case "$activation_pid" in *[!0-9]*|'') cat "$work/activation-killed-error" >&2; return 1 ;; esac
  docker exec "$node" /bin/sh -ec '
    test "$(cat "/proc/$1/comm")" = switchyard
    grep -q "^State:.*T (stopped)" "/proc/$1/status"
    kill -KILL "$1"
    rm /tmp/linux-stage-stop-activation
  ' activation-fixture "$activation_pid"
  if wait "$native_work"; then echo 'the killed activation reported a success' >&2; return 1; fi
  native_work=''
  test ! -s "$work/activation-killed-output"
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-activate-*.json; test "$#" -eq 1; cat "$1"' > "$work/activation-wal"
  read_activation_chain managed_forwarding > "$work/activation-guard"
  read_activation_chain managed_classification > "$work/activation-classifier"
  jq -e '(.intent.beforeGeneration > 0) and (.intent.batchId | test("^[a-f0-9]{64}$")) and (.receipt == null)' "$work/activation-wal" >/dev/null
  jq -e -n --slurpfile guard "$work/activation-guard" --slurpfile classifier "$work/activation-classifier" --slurpfile wal "$work/activation-wal" '
    def rules(x): [x[0].nftables[].rule? | select(. != null)];
    ("switchyard:activate:" + $wal[0].intent.batchId) as $mark |
    rules($guard) as $nativeGuard | rules($classifier) as $nativeClassifier |
    ($nativeGuard | length == 4 and all(.[]; .comment == $mark)
     and (.[0].expr[-1]|has("return")) and (.[1].expr[-1]|has("return"))
     and (.[2].expr[-1]|has("drop")) and (.[3].expr[-1]|has("drop"))) and
    ($nativeClassifier | length == 2 and all(.[]; .comment == $mark and (.expr[-2]|has("mangle"))))
  ' >/dev/null

  docker exec "$node" "$native_nft" add rule inet route_fixture untouched ip saddr 203.0.113.88 drop
  read_activation_chain untouched > "$work/activation-independent"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-activation-killed
  wait_published_node_marker linux-stage-activation-resume
  if [ "$SWITCHYARD_LINUX_STAGE" = activate-compensate ]; then
    reject_linux_stage_activation 'returned to its owned drop-only guard' second activate
    read_activation_chain managed_classification | cmp - "$work/activation-classifier-base"
    read_activation_chain managed_forwarding | jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' > "$work/activation-restored"
    jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' "$work/activation-hold" | cmp - "$work/activation-restored"
    reject_linux_stage_activation 'returned to its owned drop-only guard' first activate
    echo 'real Linux recovered a pending activation, found its signed dependency withdrawn, and atomically returned both owned chains to their drop-only protection'
  else
    docker exec "$node" "$native_nft" add rule inet route_fixture managed_forwarding ip saddr 203.0.113.90 drop
    read_activation_chain managed_forwarding > "$work/activation-unowned"
    reject_linux_stage_activation 'ownership could not be verified' second activate
    read_activation_chain managed_forwarding | cmp - "$work/activation-unowned"
    foreign_handle=$(read_activation_chain managed_forwarding | jq -er '.nftables[-1].rule.handle')
    docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$foreign_handle"

    run_linux_stage_activation node-routed-activate-ingress second activate > "$work/linux-stage-activation-receipt.json"
    run_linux_stage_activation node-routed-activate-ingress first activate | cmp - "$work/linux-stage-activation-receipt.json"
    run_linux_stage_activation node-routed-activate-ingress second activate --refresh > "$work/linux-stage-activation-observation.json"
    read_activation_chain managed_forwarding | cmp - "$work/activation-guard"
    read_activation_chain managed_classification | cmp - "$work/activation-classifier"
    transfer_routed_receipt linux-stage-activation-receipt
    transfer_routed_receipt linux-stage-activation-observation
    echo 'real Linux recovered both native chains after SIGKILL, refused to overwrite an unknown edit, and reissued the exact signed receipt without another kernel write'
    if [ "$SWITCHYARD_LINUX_STAGE" = activate-guard ]; then
      exercise_linux_stage_guard
    fi
  fi
  read_activation_chain untouched | cmp - "$work/activation-independent"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-activation-finished
}

exercise_linux_stage_guard() {
  if run_linux_stage_activation node-routed-protect-ingress first protect --refresh > "$work/old-guard-rejected" 2> "$work/old-guard-error"; then
    echo 'the replaced drop-only guard was incorrectly refreshed' >&2
    return 1
  fi
  test ! -s "$work/old-guard-rejected"
  reject_linux_stage_activation 'scope is not authorized' foreign activate --observe-protection
  docker exec "$node" "$native_nft" add rule inet route_fixture managed_classification ip saddr 203.0.113.90 drop
  read_activation_chain managed_classification > "$work/altered-classifier"
  reject_linux_stage_activation 'ownership could not be verified' second activate --observe-protection
  read_activation_chain managed_classification | cmp - "$work/altered-classifier"
  other_handle=$(jq -er '.nftables[-1].rule.handle' "$work/altered-classifier")
  docker exec "$node" "$native_nft" delete rule inet route_fixture managed_classification handle "$other_handle"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-guard-initial
  wait_published_node_marker linux-stage-guard-expired 380

  run_linux_stage_activation node-routed-prepare-egress first egress --refresh > /dev/null
  run_linux_stage_activation node-routed-prepare-return first return --refresh > /dev/null
  reject_linux_stage_activation 'route stage verification failed' first activate --refresh
  docker exec "$node" "$native_ip" -4 route add blackhole 203.0.113.80/32 table 101
  run_linux_stage_activation node-routed-activate-ingress second activate --observe-protection > "$work/linux-stage-active-guard.json"
  transfer_routed_receipt linux-stage-active-guard
  if run_linux_stage_activation node-routed-activate-ingress first activate --refresh > "$work/stage-guard-broken-route" 2> "$work/stage-guard-broken-route-error"; then
    echo 'the guard observation incorrectly confirmed a broken forward route' >&2
    return 1
  fi
  test ! -s "$work/stage-guard-broken-route"
  docker exec "$node" "$native_ip" -4 route del blackhole 203.0.113.80/32 table 101
  run_linux_stage_activation node-routed-activate-ingress first activate --refresh > "$work/linux-stage-activation-observation.json"
  transfer_routed_receipt linux-stage-activation-observation
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-guard-live
  wait_published_node_marker linux-stage-guard-withdrawn
  reject_linux_stage_activation 'route stage verification failed' second activate --observe-protection
  read_activation_chain managed_forwarding | cmp - "$work/activation-guard"
  read_activation_chain managed_classification | cmp - "$work/activation-classifier"
  echo 'real Linux renewed active guard after the old proof and permit expired, refused a broken path and stopped guard renewal on explicit withdrawal'
}
