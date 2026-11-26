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
route -n add -host 192.0.2.42 192.0.2.44
reject_changed_return assigned
route -n add -host 198.51.100.14 192.0.2.44
if prepare_egress assigned > "$work/stage-egress-rejected.json" 2> "$work/stage-egress-denied"; then
  echo 'native egress stage accepted a moved gateway'
  exit 1
fi
test ! -s "$work/stage-egress-rejected.json"
grep -q 'OPNsense native stage egress could not be verified' "$work/stage-egress-denied" || { cat "$work/stage-egress-denied"; exit 1; }
route -n delete -host 198.51.100.14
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
jq -es '.[0].observation.receiptSha256 == .[1].observation.receiptSha256 and .[0].signature != .[1].signature' \
  "$work/stage-sample.json" "$work/stage-new-sample.json" > /dev/null
if [ -f /mnt/probe/follow-route-stages ]; then
  /mnt/probe/switchyard node-opnsense-follow-stages --config "$work/stage-replica.json" \
    --sign-key "$client_dir/routed-signing.seed" > "$work/stage-follower.jsonl" 2> "$work/stage-follower.err" &
  follower_pid=$!
  for stage in prepare-egress prepare-return protect-ingress; do
    found=0
    for attempt in $(seq 1 80); do
      if jq -es --arg stage "$stage" 'any(.[]; .stage == $stage and .state == "observed")' "$work/stage-follower.jsonl" >/dev/null; then
        found=1
        break
      fi
      kill -0 "$follower_pid" 2>/dev/null || break
      sleep .1
    done
    if [ "$found" != 1 ]; then
      cat "$work/stage-follower.jsonl" "$work/stage-follower.err"
      exit 1
    fi
  done
  kill -TERM "$follower_pid"
  wait "$follower_pid"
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
jq -ncM --slurpfile result "$work/stage-verified.json" '{switchyardFixture:"pf-staged-return",result:$result[0]}'
