# Runs inside the real disposable appliance after its durable signed install.
exercise_opnsense_ack_loss() {
  journal=/conf/switchyard/opnsense-gateway.json
  journal_before=$(sha256 -q "$journal")
  signed_before=$(sha256 -q "$work/pf-signed.json")
  receipt_digest=$(jq -cj . "$work/pf-signed.json" | sha256 -q)
  reject_opnsense_report Unavailable ack-loss --receipt "$work/pf-signed.json"
  test "$(sha256 -q /conf/config.xml)" = "$config_after"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_after"
  test "$(sha256 -q "$journal")" = "$journal_before"
  test "$(sha256 -q "$work/pf-signed.json")" = "$signed_before"
  packet_connect 192.0.2.42 45061 swy-exit-b
  packet_connect 192.0.2.43 45062 blocked
  acl_probe 192.0.2.42 45063 blocked
  acl_probe 192.0.2.44 45064 swy-exit-a
  printf 'SWY_PF_ACK_LOST=%s\n' "$(jq -ncM --arg receipt "$receipt_digest" \
    '{receiptSha256:$receipt,errorCode:"Unavailable",nativeStateUnchanged:true}')"
  IFS= read -r retry
  test "$retry" = SWY_PF_ACK_RETRY
  report_opnsense replica --receipt "$work/pf-signed.json"
  report_opnsense assigned --receipt "$work/pf-signed.json"
  sign_pf_node "$client_dir/routed-signing.seed" | cmp - "$work/pf-signed.json"
  test "$(sha256 -q /conf/config.xml)" = "$config_after"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_after"
  test "$(sha256 -q "$journal")" = "$journal_before"
  packet_connect 192.0.2.42 45065 swy-exit-b
  packet_connect 192.0.2.43 45066 blocked
  acl_probe 192.0.2.42 45067 blocked
  acl_probe 192.0.2.44 45068 swy-exit-a
  echo 'native OPNsense retained its exact signed journal and PF after a real lost Work ACK, then replayed through the second Work without reinstalling'
}
