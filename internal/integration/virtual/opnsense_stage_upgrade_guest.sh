# Sourced after the first actual PF staged activation and receipt.
for version in 2 3; do
  step=$(jq -er '.target.stepId' "$activation")
  old_fence=$(jq -er '.assignment.assignmentFence' "$activation")
  old_stage="/conf/switchyard/route-activate-$step.json"
  if [ "$old_fence" -gt 1 ]; then old_stage="/conf/switchyard/route-activate-assignment-$old_fence-$step.json"; fi
  cp "$old_stage" "$work/stage-prior-$version.json"
  cp /conf/switchyard/opnsense-gateway.json "$work/stage-native-prior-$version.json"
  native_digest=$(jq -er '.nativeJournalSha256' "$old_stage")
  cp "$activation" "$work/stage-prior-permit-$version.json"
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_A > "$work/stage-upgrade-a.json"
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B > "$work/stage-upgrade-b.json"
  jq -ncM --argjson version "$version" --slurpfile a "$work/stage-upgrade-a.json" --slurpfile b "$work/stage-upgrade-b.json" \
    '{switchyardFixture:"pf-staged-upgrade-observation",version:$version,candidates:[$a[0],$b[0]]}'
  read_pf_request "$work/stage-upgrade-preparations.json"
  for stage in prepare-egress prepare-return protect-ingress; do
    jq --arg stage "$stage" '.[$stage]' "$work/stage-upgrade-preparations.json" > "$work/stage-upgrade-$stage.json"
    /mnt/probe/switchyard "node-opnsense-$stage" --config "$work/stage-assigned.json" \
      --sign-key "$client_dir/routed-signing.seed" --permit "$work/stage-upgrade-$stage.json" > /dev/null
  done
  printf 'SWY_PF_UPGRADE_PREPARED=%s\n' "$version"
  activation="$work/stage-upgrade-$version-activation.json"
  read_pf_request "$activation"
  pfctl -k 192.0.2.42 -k 203.0.113.70
  activate_ingress assigned "$client_dir/management.json" --permit "$activation" > "$work/stage-upgrade-$version-receipt.json"
  activate_ingress replica "$client_dir/management.json" --permit "$activation" | cmp - "$work/stage-upgrade-$version-receipt.json"
  activate_ingress replica "$client_dir/management.json" --permit "$activation" --refresh > /dev/null
  cmp "$work/stage-native-prior-$version.json" "/conf/switchyard/opnsense-gateway-history-$native_digest.json"
  cmp "$old_stage" "$work/stage-prior-$version.json"
  config_current=$(sha256 -q /conf/config.xml)
  pf_current=$(pfctl -P -a '*' -s rules | sha256 -q)
  if activate_ingress assigned "$client_dir/management.json" --permit "$work/stage-prior-permit-$version.json" > "$work/stage-old-rejected" 2> "$work/stage-old-error"; then
    # A previously recorded historical receipt may be acknowledged again;
    # it grants no write. The control test separately rejects live old claims.
    jq -e -s '.[0] == .[1].proof' "$work/stage-old-rejected" "$work/stage-prior-$version.json" >/dev/null
  else
    test ! -s "$work/stage-old-rejected"
  fi
  test "$(sha256 -q /conf/config.xml)" = "$config_current"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_current"
  expected=swy-exit-a
  if [ "$version" = 3 ]; then expected=swy-exit-b; fi
  packet_connect 192.0.2.42 "4513$version" "$expected"
  packet_connect 192.0.2.43 "4514$version" blocked
  packet_connect 192.0.2.44 "4515$version" swy-exit-a
  acl_probe 192.0.2.42 "4516$version" blocked
  acl_probe 192.0.2.44 "4517$version" swy-exit-a
  jq -ncM --argjson version "$version" --slurpfile result "$work/stage-upgrade-$version-receipt.json" \
    '{switchyardFixture:"pf-staged-upgrade-activation",version:$version,result:$result[0]}'
done
echo 'native staged PF 1→2→3 preserved prior activation/native archives, refused live old writers and retained approved/denied/independent IPv4 TCP behavior'
