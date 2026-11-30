# Only sourced by the disposable mixed-work guest after activation.
edit_mixed_pf_gateways() {
  local current_side="$1" next_side="$2" nonce request
  nonce=$(openssl rand -hex 24)
  request="/conf/switchyard/gateway-request-$nonce.json"
  jq -cs --arg current "$current_side" --arg next "$next_side" '
    map(.rule | .[$current] as $from | .[$next] as $to |
      {uuid,lease,digest:.modelDigest,previous:$from.name,next:$to.name,
       outInterface:$to.interfaceKey,nextHop:$to.nextHop,previousInterface:$from.interfaceKey,
       previousDevice:$from.device,previousHop:$from.nextHop,targetDevice:$to.device})' \
      /tmp/mixed-ipv4-evidence.json /tmp/mixed-ipv6-evidence.json > "$request"
  configctl switchyard gateway-write "$nonce" | jq -e '.status == "saved"' >/dev/null
  test "$(configctl filter reload)" = OK
}

exercise_mixed_pf_confirmed_drift() {
  IFS= read -r action
  test "$action" = SWY_MIXED_EDIT_CONFIRMED
  edit_mixed_pf_gateways targetGateway currentGateway
  pfctl -sr > /tmp/mixed-edited-pf
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 203.0.113.67) inet proto tcp from 192.0.2.2 to 203.0.113.80 port = 18081' /tmp/mixed-edited-pf
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 2001:db8:300::67) inet6 proto tcp from 2001:db8:1::2 to 2001:db8:80::1 port = 18081' /tmp/mixed-edited-pf
  grep '^block drop in quick on vtnet0 ' /tmp/mixed-active-pf > /tmp/mixed-original-acl
  grep '^block drop in quick on vtnet0 ' /tmp/mixed-edited-pf | cmp /tmp/mixed-original-acl -
  echo SWY_MIXED_PF_CONFLICT_EDITED
  IFS= read -r action
  test "$action" = SWY_MIXED_RESTORE_CONFIRMED
  edit_mixed_pf_gateways currentGateway targetGateway
  pfctl -sr > /tmp/mixed-restored-pf
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 203.0.113.66) inet proto tcp from 192.0.2.2 to 203.0.113.80 port = 18081' /tmp/mixed-restored-pf
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 2001:db8:300::66) inet6 proto tcp from 2001:db8:1::2 to 2001:db8:80::1 port = 18081' /tmp/mixed-restored-pf
  grep '^block drop in quick on vtnet0 ' /tmp/mixed-restored-pf | cmp /tmp/mixed-original-acl -
  echo SWY_MIXED_PF_CONFLICT_RESTORED
}
