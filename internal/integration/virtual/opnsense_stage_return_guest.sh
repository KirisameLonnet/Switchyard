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
config_before=$(sha256 -q /conf/config.xml)
pf_before=$(pfctl -P -a '*' -s rules | sha256 -q)
prepare_return() {
  /mnt/probe/switchyard node-opnsense-prepare-return --config "$work/stage-$1.json" --permit "$permit" \
    --sign-key "$client_dir/routed-signing.seed"
}
route -n add -host 192.0.2.42 192.0.2.44
if prepare_return assigned > "$work/stage-rejected.json" 2> "$work/stage-denied"; then
  echo 'native return stage accepted a changed FIB route'
  exit 1
fi
test ! -s "$work/stage-rejected.json"
grep -q 'OPNsense FIB-0 return route could not be verified' "$work/stage-denied" || { cat "$work/stage-denied"; exit 1; }
route -n delete -host 192.0.2.42
prepare_return assigned > "$work/stage-verified.json"
prepare_return replica | cmp - "$work/stage-verified.json"
test "$(sha256 -q /conf/config.xml)" = "$config_before"
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
packet_connect 192.0.2.42 45115 swy-exit-a
packet_connect 192.0.2.43 45116 blocked
echo 'native OPNsense return stage rejected the changed FIB, signed after repair, and replayed the same protected record across both replicas'
jq -ncM --slurpfile result "$work/stage-verified.json" '{switchyardFixture:"pf-staged-return",result:$result[0]}'
