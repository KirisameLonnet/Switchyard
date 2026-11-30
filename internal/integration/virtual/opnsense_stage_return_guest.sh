# Sourced in the isolated OPNsense VNET fixture after the current permit arrives.
for leaf in work-assigned.json work-replica.json work-assigned.pem work-assigned-key.pem; do
  install -m 0600 "/mnt/probe/pf-node-client/$leaf" "$client_dir/$leaf"
done
permit="$work/pf-node-request.json"
for replica in assigned replica; do
  jq --slurpfile receiver "$client_dir/work-$replica.json" --slurpfile permit "$permit" '
    {authority, scope: $permit[0].target.scope, receiver: $receiver[0]}
  ' "$client_dir/node.json" > "$work/stage-$replica.json"
done
prepare_protect() {
  replica=$1
  shift
  /mnt/probe/switchyard node-opnsense-protect-ingress --config "$work/stage-$replica.json" \
    --sign-key "$client_dir/routed-signing.seed" "$@"
}
if [ -f /mnt/probe/guarded-ingress ]; then
  native_guard=$(cat "$work/acl-guard-id")
  api "set_rule/$native_guard" --json '{"rule":{"enabled":"0"}}' | jq -e '.result == "saved"' >/dev/null
  scoped_model_apply
  acl_probe 192.0.2.42 45119 swy-exit-a
  if prepare_protect assigned > "$work/stage-protect-rejected.json" 2> "$work/stage-protect-denied"; then
    echo 'native ingress stage accepted actual traffic outside the managed rule'
    exit 1
  fi
  test ! -s "$work/stage-protect-rejected.json"
  grep -q 'OPNsense managed ingress default deny could not be verified' "$work/stage-protect-denied" || { cat "$work/stage-protect-denied"; exit 1; }
  api "set_rule/$native_guard" --json '{"rule":{"enabled":"1"}}' | jq -e '.result == "saved"' >/dev/null
  scoped_model_apply
  pfctl -k 192.0.2.42 -k 203.0.113.70
fi
if [ -r /mnt/probe/staged-activation-power-cut.sh ]; then
  SWY_POWER_ACTION=baseline
  . /mnt/probe/staged-activation-power-cut.sh
  unset SWY_POWER_ACTION
fi
config_before=$(sha256 -q /conf/config.xml)
pf_before=$(pfctl -P -a '*' -s rules | sha256 -q)
if [ -f /mnt/probe/guarded-ingress ]; then
  prepare_protect assigned > "$work/stage-protect.json"
  prepare_protect replica | cmp - "$work/stage-protect.json"
  prepare_protect replica --refresh > "$work/stage-protect-sample.json"
  acl_probe 192.0.2.42 45117 blocked
  acl_probe 192.0.2.44 45118 swy-exit-a
  echo 'native OPNsense signed the ordered ingress guard across both endpoints after refusing a real native ACL bypass'
fi
prepare_return() {
  replica=$1
  shift
  case ${1:-} in
    discover) shift ;;
    *) set -- --permit "$permit" "$@" ;;
  esac
  /mnt/probe/switchyard node-opnsense-prepare-return --config "$work/stage-$replica.json" \
    --sign-key "$client_dir/routed-signing.seed" "$@"
}
reject_changed_return() {
  if prepare_return "$@" > "$work/stage-rejected.json" 2> "$work/stage-denied"; then
    echo 'native return stage accepted a changed FIB route'
    exit 1
  fi
  test ! -s "$work/stage-rejected.json"
  grep -q 'OPNsense FIB-0 return route could not be verified' "$work/stage-denied" || { cat "$work/stage-denied"; exit 1; }
}
prepare_egress() {
  replica=$1
  shift
  /mnt/probe/switchyard node-opnsense-prepare-egress --config "$work/stage-$replica.json" \
    --sign-key "$client_dir/routed-signing.seed" "$@"
}
start_pf_stage_follower() {
  local endpoint="$1"
  shift
  /mnt/probe/switchyard node-opnsense-follow-stages --config "$work/stage-$endpoint.json" \
    --sign-key "$client_dir/routed-signing.seed" "$@" > "$work/stage-follower.jsonl" 2> "$work/stage-follower.err" &
  follower_pid=$!
}
await_pf_stage_event() {
  local stage="$1" state="$2" maximum="$3" attempt
  for attempt in $(seq 1 "$maximum"); do
    if jq -es --arg stage "$stage" --arg state "$state" 'any(.[]; .stage == $stage and .state == $state)' "$work/stage-follower.jsonl" >/dev/null; then
      return
    fi
    kill -0 "$follower_pid" 2>/dev/null || break
    sleep .1
  done
  cat "$work/stage-follower.jsonl" "$work/stage-follower.err" >&2
  return 1
}
stop_pf_stage_follower() {
  kill -TERM "$follower_pid"
  wait "$follower_pid"
}
route -n add -host 192.0.2.42 192.0.2.44
reject_changed_return assigned
stage_gateway=198.51.100.14
if [ -f /mnt/probe/activate-route-stage ]; then stage_gateway=198.51.101.15; fi
route -n add -host "$stage_gateway" 192.0.2.44
if prepare_egress assigned > "$work/stage-egress-rejected.json" 2> "$work/stage-egress-denied"; then
  echo 'native egress stage accepted a moved gateway'
  exit 1
fi
test ! -s "$work/stage-egress-rejected.json"
grep -q 'OPNsense native stage egress could not be verified' "$work/stage-egress-denied" || { cat "$work/stage-egress-denied"; exit 1; }
route -n delete -host "$stage_gateway"
prepare_egress assigned > "$work/stage-egress.json"
prepare_egress replica | cmp - "$work/stage-egress.json"
route -n delete -host 192.0.2.42
prepare_return assigned discover > "$work/stage-verified.json"
prepare_return replica | cmp - "$work/stage-verified.json"
prepare_return replica --refresh > "$work/stage-sample.json"
route -n add -host 192.0.2.42 192.0.2.44
reject_changed_return replica
reject_changed_return assigned --refresh
route -n delete -host 192.0.2.42
prepare_return assigned discover --refresh > "$work/stage-new-sample.json"
prepare_egress replica --refresh > "$work/stage-egress-sample.json"
if [ -f /mnt/probe/activate-route-stage ]; then
  service switchyard_gateway start
  ready=0
  for attempt in $(seq 1 50); do
    if [ -f /conf/switchyard/.gateway-watch ] &&
       ! /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null; then
      ready=1
      break
    fi
    sleep .1
  done
  test "$ready" = 1
  pfctl -k 192.0.2.42 -k 203.0.113.70
  prepare_protect replica --refresh > "$work/stage-protect-latest.json"
fi
jq -es '.[0].observation.receiptSha256 == .[1].observation.receiptSha256 and .[0].signature != .[1].signature' \
  "$work/stage-sample.json" "$work/stage-new-sample.json" > /dev/null
if [ -f /mnt/probe/follow-route-stages ]; then
  start_pf_stage_follower replica
  for stage in prepare-egress prepare-return protect-ingress; do
    await_pf_stage_event "$stage" observed 80
  done
  stop_pf_stage_follower
  echo 'native OPNsense follower renewed all three confirmed preparations through the second Work mTLS replica'
fi
test "$(sha256 -q /conf/config.xml)" = "$config_before"
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
packet_connect 192.0.2.42 45115 swy-exit-a
packet_connect 192.0.2.43 45116 blocked
echo 'native OPNsense return stage rejected the changed FIB, signed after repair, and replayed the same protected record across both replicas'
echo 'native OPNsense signed new readiness samples across both replicas, and rejected native drift on active receipt replay and sample refresh'
echo 'native OPNsense discovered its current PrepareReturn from Work without a permit file'
echo 'native OPNsense refused a moved egress gateway and signed the repaired egress while return remained broken'
if [ -r /mnt/probe/staged-activation-power-cut.sh ]; then
  # Complete the fixture installation before publishing readiness
  # and asking Work for the short-lived activation permit.
  echo SWY_PF_DEPLOYMENT_SYNC_BEGIN
  sync_power_deployment() {
    set -- /boot.config /boot/loader.conf /etc /conf /tmp /usr/local/etc /usr/local/sbin/switchyard \
      /usr/local/opnsense/scripts/Switchyard /usr/local/opnsense/service/conf/actions.d
    if [ -d /var/etc ]; then set -- "$@" /var/etc; fi
    /mnt/probe/sync-files "$@"
  }
  sync_power_deployment
  echo SWY_PF_DEPLOYMENT_SYNC_END
fi
jq -ncM --slurpfile result "$work/stage-verified.json" '{switchyardFixture:"pf-staged-return",result:$result[0]}'
if [ -f /mnt/probe/activate-route-stage ]; then
  echo 'SWY_PF_AWAIT_ACTIVATION'
  activation="$work/pf-stage-activate-permit.json"
  read_pf_request "$activation"
  activate_ingress() {
    local replica="$1" management="$2"
    shift 2
    /mnt/probe/switchyard node-opnsense-activate-ingress --config "$work/stage-$replica.json" \
      --management "$management" --sign-key "$client_dir/routed-signing.seed" "$@"
  }
  jq '.peerKeySha256 = ("0" * 64)' "$client_dir/management.json" > "$work/stage-bad-management.json"
  if activate_ingress assigned "$work/stage-bad-management.json" --permit "$activation" > "$work/stage-rejected-activation.json" 2> "$work/stage-activation-denied"; then
    echo 'stage activation accepted an unverified management peer'
    exit 1
  fi
  test ! -s "$work/stage-rejected-activation.json"
  grep -q 'management path' "$work/stage-activation-denied" || { cat "$work/stage-activation-denied"; exit 1; }
  test "$(sha256 -q /conf/config.xml)" = "$config_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
  if [ -r /mnt/probe/staged-activation-abort.sh ]; then
    . /mnt/probe/staged-activation-abort.sh
    return
  fi
  if [ -r /mnt/probe/staged-activation-power-cut.sh ]; then
    . /mnt/probe/staged-activation-power-cut.sh
    return
  fi
  if [ -f /mnt/probe/follow-activate-route-stage ]; then
    start_pf_stage_follower assigned --management "$client_dir/management.json"
    await_pf_stage_event activate-ingress confirmed 170
    await_pf_stage_event activate-ingress observed 130
    stop_pf_stage_follower
    value=$(pfctl -P -a '*' -s rules | sha256 -q)
    start_pf_stage_follower replica --management "$client_dir/management.json"
    await_pf_stage_event activate-ingress observed 130
    stop_pf_stage_follower
    test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$value"
    echo 'native OPNsense follower activated and restarted through the second Work listener'
  else
    activate_ingress assigned "$client_dir/management.json" --permit "$activation" > /dev/null
    activate_ingress replica "$client_dir/management.json" --refresh > "$work/stage-activation-sample.json"
  fi
  activate_ingress replica "$client_dir/management.json" > "$work/stage-activated.json"
  test "$(sha256 -q /conf/config.xml)" != "$config_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" != "$pf_before"
  packet_connect 192.0.2.42 45124 swy-exit-b
  packet_connect 192.0.2.43 45125 blocked
  packet_connect 192.0.2.44 45126 swy-exit-a
  acl_probe 192.0.2.42 45127 blocked
  acl_probe 192.0.2.44 45128 swy-exit-a
  echo 'native OPNsense stage rejected the wrong management peer, switched the approved TCP flow, replayed the receipt and preserved the adjacent ACL'
  if [ -x /mnt/probe/route-guard.test ]; then
    SWITCHYARD_NATIVE_GUARD_RULE="$packet_rule" SWITCHYARD_NATIVE_GUARD_BASELINE="$work/packet-observed-a.json" \
      /mnt/probe/route-guard.test -test.run '^TestNativeRouteGuard$' -test.v
    echo SWY_PF_AWAIT_GUARD_EXECUTOR_INPUTS
    read_pf_request "$work/guard-executor-inputs.json"
    SWITCHYARD_NATIVE_GUARD_EXECUTOR="$work/guard-executor-inputs.json" SWITCHYARD_NATIVE_GUARD_KEY="$client_dir/routed-signing.seed" \
      SWITCHYARD_NATIVE_GUARD_MANAGEMENT="$client_dir/management.json" /mnt/probe/agent.test -test.run '^TestNativeOPNsenseGuardJournal$' -test.v
    prepare_egress replica --refresh > "$work/stage-guard-egress-sample.json"
    prepare_return replica --refresh > "$work/stage-guard-return-sample.json"
    prepare_protect replica --refresh > "$work/stage-guard-protect-sample.json"
  fi
  jq -ncM --slurpfile result "$work/stage-activated.json" '{switchyardFixture:"pf-staged-activation",result:$result[0]}'
  if [ -r /mnt/probe/staged-successor.sh ]; then . /mnt/probe/staged-successor.sh; fi
fi
