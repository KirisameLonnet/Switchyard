# Called after the production install command on the isolated native guest.
observe_pf_confirmed() {
  /mnt/probe/switchyard node-opnsense-observe --config "$1" --management "$client_dir/management.json"
}

reject_observe() {
  if observe_pf_confirmed "$2" > "$work/pf-observed-denied.json" 2> "$work/pf-observed-denied.err" ||
    [ -s "$work/pf-observed-denied.json" ] || ! grep -Fq "$1" "$work/pf-observed-denied.err"; then
    cat "$work/pf-observed-denied.err" >&2
    return 1
  fi
}

observe_without_writing() {
  file="$work/pf-current-observation.json"
  journal_file=/conf/switchyard/opnsense-gateway.json
  declared=$(sha256 -q /conf/config.xml)
  journal_before=$(sha256 -q "$journal_file")
  active=$(pfctl -P -a '*' -s rules | sha256 -q)
  for attempt in 1 2; do
    if observe_pf_confirmed "$work/pf-node.json" > "$file" 2> "$work/pf-current-observation.err"; then break; fi
    cat "$work/pf-current-observation.err" >&2
    if [ "$attempt" = 2 ] || ! grep -Fq 'code = DeadlineExceeded' "$work/pf-current-observation.err"; then return 1; fi
  done
  test "$(sha256 -q /conf/config.xml)" = "$declared"
  test "$(sha256 -q "$journal_file")" = "$journal_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$active"
  jq -e --arg active "$active" --slurpfile install "$work/pf-first-apply.json" '
    .activeRulesSha256 == $active and del(.activeRulesSha256) == ($install[0] | del(.activeRulesSha256))
  ' "$file" >/dev/null
}

exercise_confirmed_observation() {
  if [ -r /mnt/probe/report.sh ]; then
    . /mnt/probe/report.sh
    exercise_opnsense_report
    return
  fi
  IFS= read -r receipt_action
  test "$receipt_action" = 'SWY_PF_RECEIPT_RECORDED'
  if [ -r /mnt/probe/reboot.sh ]; then
    prepare_reboot_fixture
    return
  fi
  if [ -r /mnt/probe/successor.sh ]; then
    . /mnt/probe/successor.sh
    exercise_successor
    return
  fi
  if [ -f /mnt/probe/observe-readiness ]; then
    for attempt in 1 2; do
      if /mnt/probe/switchyard node-opnsense-observe --config "$work/pf-node.json" --management "$client_dir/management.json" \
        --sign-key "$client_dir/routed-signing.seed" > "$work/pf-ready.json" 2> "$work/pf-ready.err"; then break; fi
      cat "$work/pf-ready.err" >&2
      if [ "$attempt" = 2 ] || ! grep -Fq 'code = DeadlineExceeded' "$work/pf-ready.err"; then return 1; fi
    done
    test "$(sha256 -q /conf/config.xml)" = "$config_after"
    test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_after"
    jq -e --arg pf "$pf_after" '.observation.activeRulesSha256 == $pf and (.signature | length == 86)' "$work/pf-ready.json" >/dev/null
    printf 'SWY_PF_SIGNED_READINESS=%s\n' "$(cat "$work/pf-ready.json")"
    return 0
  fi
  reject_observe 'OPNsense assignment is stale or not authorized' "$work/pf-node-foreign.json"
  observe_without_writing
  cmp "$work/pf-current-observation.json" "$work/pf-first-apply.json"

  rule=$(add_scoped_rule_request "$(jq -nc '{
    rule:{description:"Independent native rule after installation",action:"block",enabled:"1",quick:"1",
      interface:"opt3",direction:"in",ipprotocol:"inet",protocol:"TCP",source_net:"192.0.2.44",
      destination_net:"203.0.113.70",destination_port:"43204",sequence:"35"}
  }')")
  if [ -r /mnt/probe/browser-apply.sh ]; then
    . /mnt/probe/browser-apply.sh
    native_gui_apply "$rule"
  else
    scoped_model_apply
  fi
  pfctl -P -s rules | grep -Fq "$rule"
  observe_without_writing
  test "$active" != "$pf_after"
  packet_connect 192.0.2.42 45051 swy-exit-b
  acl_probe 192.0.2.42 45052 blocked
  acl_probe 192.0.2.44 45053 blocked
  api get_rule/"$packet_rule" > "$work/pf-owned-before.json"
  sequence=$(jq -er '.rule.sequence | tostring | select(test("^[0-9]+$"))' "$work/pf-owned-before.json")
  api set_rule/"$packet_rule" --json '{"rule":{"sequence":"399"}}' |
    jq -e '.result == "saved"' >/dev/null
  scoped_model_apply
  reject_observe 'current OPNsense rules or gateway differ from the confirmed scope' "$work/pf-node.json"
  api set_rule/"$packet_rule" --json "$(jq -nc --arg n "$sequence" '{rule:{sequence:$n}}')" |
    jq -e '.result == "saved"' >/dev/null
  scoped_model_apply
  echo 'The current OPNsense readback accepted a native unrelated rule and rejected an edit to the leased rule.'

  IFS= read -r receipt_action
  test "$receipt_action" = 'SWY_PF_PERMIT_EXPIRED'
  permit_expiry=$(jq -er '.installation.permit.expiresAt' "$work/pf-signed.json")
  expiry_second=$(date -j -u -f '%Y-%m-%dT%H:%M:%SZ' "$permit_expiry" +%s)
  for attempt in 1 2 3 4 5; do
    if [ "$(date -u +%s)" -ge "$expiry_second" ]; then break; fi
    sleep 1
  done
  if [ "$(date -u +%s)" -lt "$expiry_second" ]; then
    echo 'the guest clock has not reached the confirmed permit expiry' >&2
    return 1
  fi
  if /mnt/probe/switchyard node-opnsense-plan --config "$work/pf-node.json" > "$work/pf-expired.json" 2> "$work/pf-expired.err"; then
    echo 'the active node-plan endpoint accepted an expired activation permit' >&2
    return 1
  fi
  test ! -s "$work/pf-expired.json"
  if ! grep -Fq 'OPNsense assignment is stale or not authorized' "$work/pf-expired.err"; then
    cat "$work/pf-expired.err" >&2
    return 1
  fi
  observe_without_writing
  printf 'SWY_PF_CONFIRMED_OBSERVATION=%s\n' "$(cat "$work/pf-current-observation.json")"

  IFS= read -r receipt_action
  test "$receipt_action" = 'SWY_PF_WATERMARK_CHANGED'
  reject_observe 'OPNsense assignment is stale or not authorized' "$work/pf-node.json"
  echo SWY_PF_WATERMARK_REFUSED
}
