# Called with the first native activation and its durable receipt intact.
exercise_successor() {
  observe_without_writing
  independent=$(add_scoped_rule_request '{
    "rule":{"description":"Independent native rule before successor","action":"block","enabled":"1","quick":"1",
      "interface":"opt3","direction":"in","ipprotocol":"inet","protocol":"TCP","source_net":"192.0.2.44",
      "destination_net":"203.0.113.70","destination_port":"43204","sequence":"35"}
  }')
  scoped_model_apply
  api "get_rule/$independent" > "$work/successor-independent.json"
  pfctl -P -s rules | grep -Fq "$independent"
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_A > "$work/successor-a.json"
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B > "$work/successor-b.json"
  emit_packet_observations "$work/successor-a.json" "$work/successor-b.json"

  IFS= read -r successor64
  case "$successor64" in *[!a-zA-Z0-9+/=]*|'') return 1 ;; esac
  printf '%s' "$successor64" | base64 -d > "$work/successor-request.json"
  jq --slurpfile request "$work/successor-request.json" '.request = $request[0]' "$client_dir/node.json" > "$work/successor-node.json"
  # A superseded request cannot mutate either revision's state.
  original=$(sha256 -q /conf/config.xml)
  active_original=$(pfctl -P -a '*' -s rules | sha256 -q)
  if apply_pf_node "$work/pf-node.json" > "$work/successor-denied.json" 2> "$work/successor-denied.err"; then return 1; fi
  test ! -s "$work/successor-denied.json"
  grep -Fq 'OPNsense assignment is stale or not authorized' "$work/successor-denied.err"
  prepare_pf_node "$work/successor-node.json" "$client_dir/management.json" > "$work/successor-prepared.json"
  jq -e --arg pf "$active_original" '.revision == 2 and
    .nodeFence == 2 and .gatewayPreparation.activeRulesSha256 == $pf' "$work/successor-prepared.json" >/dev/null
  test "$(sha256 -q /conf/config.xml)" = "$original"
  packet_connect 192.0.2.42 45061 swy-exit-b
  packet_connect 192.0.2.43 45062 blocked
  acl_probe 192.0.2.44 45063 blocked

  apply_successor() {
    /mnt/probe/switchyard node-opnsense-apply --config "$work/successor-node.json" \
      --management "$client_dir/management.json" --sign-key "$client_dir/routed-signing.seed"
  }
  apply_successor > "$work/successor-signed.json"
  applied=$(sha256 -q /conf/config.xml)
  active_applied=$(pfctl -P -a '*' -s rules | sha256 -q)
  test "$applied" != "$original"
  test "$active_applied" != "$active_original"
  jq -e --arg pf "$active_applied" '.installation.activeRulesSha256 == $pf and
    .installation.permit.expectedCurrentRevision == 1 and .installation.permit.targetRevision == 2' "$work/successor-signed.json" >/dev/null
  api "get_rule/$independent" | cmp - "$work/successor-independent.json"
  pfctl -P -s rules | grep -Fq "$independent"
  scoped_filter read "$packet_rule" packet-lease | jq -e '.rule.gateway == "SWY_PACKET_A"' >/dev/null
  packet_connect 192.0.2.42 45064 swy-exit-a
  packet_connect 192.0.2.43 45065 blocked
  acl_probe 192.0.2.42 45066 blocked
  acl_probe 192.0.2.44 45067 blocked
  packet_connect 192.0.2.44 45068 swy-exit-a
  printf 'SWY_PF_SUCCESSOR_SIGNED=%s\n' "$(cat "$work/successor-signed.json")"

  IFS= read -r receipt_action
  test "$receipt_action" = 'SWY_PF_SUCCESSOR_RECORDED'
  apply_successor | cmp - "$work/successor-signed.json"
  observe_pf_confirmed "$work/successor-node.json" > "$work/successor-observed.json"
  jq -e --arg pf "$active_applied" '.targetRevision == 2 and .nodeFence == 2 and
    .activeRulesSha256 == $pf' "$work/successor-observed.json" >/dev/null
  test "$(sha256 -q /conf/config.xml)" = "$applied"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$active_applied"
  echo SWY_PF_SUCCESSOR_REPLAYED

  IFS= read -r receipt_action
  test "$receipt_action" = 'SWY_PF_SUCCESSOR_WATERMARK_CHANGED'
  if apply_successor > "$work/successor-denied.json" 2> "$work/successor-denied.err"; then return 1; fi
  test ! -s "$work/successor-denied.json"
  grep -Fq 'OPNsense assignment is stale or not authorized' "$work/successor-denied.err"
  test "$(sha256 -q /conf/config.xml)" = "$applied"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$active_applied"
  echo SWY_PF_SUCCESSOR_WATERMARK_REFUSED
}
