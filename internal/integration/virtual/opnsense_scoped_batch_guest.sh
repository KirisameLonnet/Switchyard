# Sourced after the two gateway choices and the first owned rule are live.
second=$(add_scoped_rule 'switchyard:second-lease' pass 192.0.2.46 SWY_A 43201)
scoped_model_apply
second_digest=$(scoped_filter read "$second" second-lease | jq -er '.rule.digest')

native_batch() {
  jq -nc --arg first "$id" --arg firstDigest "$digest" --arg second "$second" --arg secondDigest "$second_digest" \
    --arg previous "$1" --arg next "$2" --arg hop "$3" '
      def row($uuid;$lease;$digest): {uuid:$uuid,lease:$lease,digest:$digest,previous:$previous,next:$next,outInterface:"lan",nextHop:$hop};
      [row($first;"guest-lease";$firstDigest),row($second;"second-lease";$secondDigest)]'
}

check_batch_gateway() {
  scoped_filter read "$id" guest-lease | jq -e --arg gateway "$1" '.rule.gateway == $gateway' >/dev/null
  scoped_filter read "$second" second-lease | jq -e --arg gateway "$1" '.rule.gateway == $gateway' >/dev/null
}

baseline_pf=$(pfctl -P -a '*' -s rules)
baseline_config=$(sha256 -q /conf/config.xml)
to_b=$(native_batch SWY_A SWY_B 192.0.2.15)
to_c=$(native_batch SWY_A SWY_C 192.0.2.16)
expect_scoped_rejection rule-conflict set-batch "$(printf '%s' "$to_b" | jq -c '.[1].digest = ("0" * 64)')"
expect_scoped_rejection gateway-conflict set-batch "$(printf '%s' "$to_b" | jq -c '.[1].nextHop = "192.0.2.16"')"
expect_scoped_rejection invalid-request set-batch "$(printf '%s' "$to_b" | jq -c '.[1] = .[0]')"
test "$(sha256 -q /conf/config.xml)" = "$baseline_config"
test "$(pfctl -P -a '*' -s rules)" = "$baseline_pf"
check_batch_gateway SWY_A

api "set_rule/$second" --json '{"rule":{"gateway":"SWY_B"}}' | jq -e '.result == "saved"' >/dev/null
partly_changed=$(sha256 -q /conf/config.xml)
expect_scoped_rejection rule-conflict set-batch "$to_b"
test "$(sha256 -q /conf/config.xml)" = "$partly_changed"
scoped_filter read "$id" guest-lease | jq -e '.rule.gateway == "SWY_A"' >/dev/null
api "set_rule/$second" --json '{"rule":{"gateway":"SWY_A"}}' | jq -e '.result == "saved"' >/dev/null
check_batch_gateway SWY_A

scoped_filter set-batch "$to_b" > "$work/batch-b.json" &
batch_b=$!
scoped_filter set-batch "$to_c" > "$work/batch-c.json" &
batch_c=$!
wait "$batch_b" || :
wait "$batch_c" || :
jq -es 'map(.status) | sort == ["rule-conflict","saved"]' "$work/batch-b.json" "$work/batch-c.json" >/dev/null
winner=$(jq -ers '.[] | select(.status == "saved") | .rules | select(length == 2 and .[0].gateway == .[1].gateway) | .[0].gateway' \
  "$work/batch-b.json" "$work/batch-c.json")
case "$winner" in SWY_B) exact=$to_b; actual_hop=192.0.2.15 ;; SWY_C) exact=$to_c; actual_hop=192.0.2.16 ;; *) exit 1 ;; esac
check_batch_gateway "$winner"
saved_config=$(sha256 -q /conf/config.xml)
scoped_filter set-batch "$exact" | jq -e '.status == "already-current" and (.rules | length == 2)' >/dev/null
test "$(sha256 -q /conf/config.xml)" = "$saved_config"
test "$(pfctl -P -a '*' -s rules)" = "$baseline_pf"
scoped_model_apply
expected=$(printf '%s\n' "$baseline_pf" | sed -E "/($id|$second)/s/192[.]0[.]2[.]14/$actual_hop/")
test "$(pfctl -P -a '*' -s rules)" = "$expected"
echo 'native scoped batch rejected a late rule conflict without any writes, committed exactly one competing multi-rule update, and replayed its result'

independent=$(add_scoped_rule 'Independent deny during batch' block 192.0.2.47 '' 43203)
api "set_rule/$second" --json '{"rule":{"destination_port":"43211"}}' | jq -e '.result == "saved"' >/dev/null
before_restore=$(sha256 -q /conf/config.xml)
restore=$(native_batch "$winner" SWY_A 192.0.2.14)
expect_scoped_rejection rule-conflict set-batch "$restore"
test "$(sha256 -q /conf/config.xml)" = "$before_restore"
api "set_rule/$second" --json '{"rule":{"destination_port":"43201"}}' | jq -e '.result == "saved"' >/dev/null
scoped_filter set-batch "$restore" | jq -e '.status == "saved" and ([.rules[].gateway] == ["SWY_A", "SWY_A"])' >/dev/null
scoped_model_apply
check_batch_gateway SWY_A
active=$(pfctl -P -a '*' -s rules)
printf '%s\n' "$active" | grep -F "label \"$independent\"" | grep -Eq '^block .*192[.]0[.]2[.]47.*43203'
test "$(printf '%s\n' "$active" | grep -vF "label \"$independent\"")" = "$baseline_pf"
echo 'native scoped batch restored exactly two gateways, preserved the concurrent independent deny, and passed native PF syntax and readback'

SWITCHYARD_NATIVE_FIRST_RULE=$id SWITCHYARD_NATIVE_SECOND_RULE=$second \
  /mnt/probe/opnsense.test -test.run '^TestNativeGatewayPreparation$' -test.v
echo 'native gateway preflight checked two prepared gateway changes, rejected stale and invalid candidates, and left the model and active PF unchanged'
SWITCHYARD_NATIVE_FIRST_RULE=$id SWITCHYARD_NATIVE_SECOND_RULE=$second \
  /mnt/probe/opnsense.test -test.run '^TestNativeIngressBoundary$' -test.v
echo 'native ingress boundary accepted exact passes before host drops and refused earlier broad pass, skipped interface and native NAT'
