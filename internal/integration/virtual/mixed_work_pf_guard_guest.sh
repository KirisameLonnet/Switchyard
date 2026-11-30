# Loaded only by the disposable reverse mixed Work after actual activation.
exercise_reverse_pf_guard() {
  set -- /conf/switchyard/route-activate-*.json
  test "$#" -eq 1
  activation=$1
  cp "$activation" /tmp/reverse-original-activation.json
  cp /conf/switchyard/opnsense-gateway.json /tmp/reverse-original-native.json
  # Preserve every unrelated rule, its position and the exact source boundary.
  reverse_unmanaged_pf() {
    pfctl -sr | awk '!/^pass in quick on vtnet0 route-to .* from (192[.]0[.]2[.]2|2001:db8:1::2) to /'
  }
  reverse_unmanaged_pf > /tmp/reverse-original-unmanaged
  IFS= read -r action
  test "$action" = SWY_MIXED_CHECK_OFFLINE
  sha256 -q /conf/config.xml > /tmp/reverse-offline-config
  pfctl -sr > /tmp/reverse-offline-pf
  if /usr/local/sbin/switchyard node-opnsense-change-guard --config "$client/stage.json" \
    --management "$client/management.json" --sign-key "$client/signing.seed" --action protect > /tmp/reverse-offline-out 2>/tmp/reverse-offline-error; then
    echo 'Work outage authorized PF protection' >&2; return 1
  fi
  test ! -s /tmp/reverse-offline-out
  sha256 -q /conf/config.xml | cmp /tmp/reverse-offline-config -
  pfctl -sr | cmp /tmp/reverse-offline-pf -
  echo SWY_MIXED_PF_OFFLINE_CHECKED
  IFS= read -r action
  test "$action" = SWY_MIXED_CHECK_HELD
  set -- /conf/switchyard/route-guard-change-*.json
  test "$#" -eq 1
  guard=$1
  jq -e '.intent.change.action == "protect" and .result.native.protected == true and (.resultSignature | length > 0)' "$guard" >/dev/null
  reverse_unmanaged_pf | cmp /tmp/reverse-original-unmanaged -
  ! pfctl -sr | grep -E '^pass in quick on vtnet0 route-to .* from (192[.]0[.]2[.]2|2001:db8:1::2) to '
  cmp "$activation" /tmp/reverse-original-activation.json
  cmp /conf/switchyard/opnsense-gateway.json /tmp/reverse-original-native.json
  echo SWY_MIXED_PF_NATIVE_HELD
  IFS= read -r action
  test "$action" = SWY_MIXED_RESUME_GUARD
  resumed=0
  for attempt in $(seq 1 40); do
    if /usr/local/sbin/switchyard node-opnsense-change-guard --config "$client/stage.json" \
      --management "$client/management.json" --sign-key "$client/signing.seed" --action resume > /tmp/reverse-resumed 2>/tmp/reverse-resume-error; then resumed=1; break; fi
    grep -Eq 'locked by another operation|route stage verification failed' /tmp/reverse-resume-error || break
    sleep .1
  done
  if [ "$resumed" != 1 ]; then cat /tmp/reverse-resume-error >&2; return 1; fi
  cat /tmp/reverse-resumed
  jq -e '.intent.change.action == "resume" and .result.native.protected == false and (.resultSignature | length > 0)' "$guard" >/dev/null
  reverse_unmanaged_pf | cmp /tmp/reverse-original-unmanaged -
  cmp "$activation" /tmp/reverse-original-activation.json
  cmp /conf/switchyard/opnsense-gateway.json /tmp/reverse-original-native.json
  echo SWY_MIXED_PF_NATIVE_RESUMED
}
