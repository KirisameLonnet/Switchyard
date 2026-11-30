# The receipt bytes come from the real guest's shipped native install.
report_opnsense() {
  local endpoint="$1"
  shift
  /mnt/probe/switchyard node-opnsense-report --config "$client_dir/work-$endpoint.json" "$@"
}

reject_opnsense_report() {
  local code="$1"
  shift
  if report_opnsense "$@" > "$work/pf-report-denied.json" 2> "$work/pf-report-denied.err" ||
    [ -s "$work/pf-report-denied.json" ] || ! grep -Fq "code = $code" "$work/pf-report-denied.err"; then
    cat "$work/pf-report-denied.err" >&2
    return 1
  fi
}

exercise_opnsense_report() {
  IFS= read -r report_action
  test "$report_action" = SWY_PF_REPORT_START
  for file in /mnt/probe/pf-node-client/work-*; do
    install -m 0600 "$file" "$client_dir/"
  done
  reject_opnsense_report PermissionDenied unassigned --receipt "$work/pf-signed.json"
  reject_opnsense_report PermissionDenied other-scope --receipt "$work/pf-signed.json"
  reject_opnsense_report Unavailable expired --receipt "$work/pf-signed.json"
  reject_opnsense_report Unavailable wrong-server --receipt "$work/pf-signed.json"
  jq '.installation.activeRulesSha256 = ("0" * 64)' "$work/pf-signed.json" > "$work/pf-tampered-signature.json"
  reject_opnsense_report FailedPrecondition assigned --receipt "$work/pf-tampered-signature.json"
  reject_observe 'OPNsense assignment is stale or not authorized' "$work/pf-node.json"
  if [ -r /mnt/probe/ack-loss.sh ]; then
    . /mnt/probe/ack-loss.sh
    exercise_opnsense_ack_loss
  else
    report_opnsense assigned --receipt "$work/pf-signed.json"
    report_opnsense replica --receipt "$work/pf-signed.json"
  fi

  /mnt/probe/switchyard node-opnsense-observe --config "$work/pf-node.json" --management "$client_dir/management.json" \
    --sign-key "$client_dir/routed-signing.seed" > "$work/pf-report-ready.json"
  jq -e --arg pf "$pf_after" '.observation.activeRulesSha256 == $pf and (.signature | length == 86)' "$work/pf-report-ready.json" >/dev/null
  jq '.observation.receiptSha256 = ("0" * 64)' "$work/pf-report-ready.json" > "$work/pf-tampered-ready.json"
  reject_opnsense_report FailedPrecondition assigned --readiness "$work/pf-tampered-ready.json"
  reject_opnsense_report PermissionDenied other-scope --readiness "$work/pf-report-ready.json"
  report_opnsense replica --readiness "$work/pf-report-ready.json"
  report_opnsense assigned --readiness "$work/pf-report-ready.json"
  test "$(sha256 -q /conf/config.xml)" = "$config_after"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_after"
  printf 'SWY_PF_TRANSPORT_READY=%s\n' "$(cat "$work/pf-report-ready.json")"
}
