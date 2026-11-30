# Sourced in the same disposable PF guest after its original activation.
for version in ${mixed_upgrade_versions:-2 3}; do
  IFS= read -r action
  test "$action" = "SWY_MIXED_UPGRADE_SNAPSHOT_$version"
  kill -TERM "$follower"
  wait "$follower"
  hop4=SWY_MIXED_4A; hop6=SWY_MIXED_6A
  if [ "$version" = 3 ]; then hop4=SWY_MIXED_4B; hop6=SWY_MIXED_6B; fi
  observe_rule ipv4 5f0217da-1933-4dde-a621-000000000001 mixed-v4 "$hop4"
  observe_rule ipv6 5f0217da-1933-4dde-a621-000000000003 mixed-v6 "$hop6"
  IFS= read -r action
  test "$action" = "SWY_MIXED_UPGRADE_START_$version"
  start_mixed_pf_follower
  step=$(jq -er '.stageStepId' /conf/switchyard/opnsense-gateway.json)
  stage="/conf/switchyard/route-activate-assignment-$version-$step.json"
  ready=0
  for attempt in $(seq 1 320); do
    if [ -f "$stage" ] && jq -e --argjson version "$version" '.proof != null and .permit.assignment.release.revision==$version' "$stage" >/dev/null; then ready=1; break; fi
    kill -0 "$follower"
    sleep .25
  done
  test "$ready" = 1
  expected4=203.0.113.67; expected6=2001:db8:300::67
  if [ "$version" = 3 ]; then expected4=203.0.113.66; expected6=2001:db8:300::66; fi
  pfctl -sr > "/tmp/mixed-upgrade-$version-pf"
  grep -F "pass in quick on vtnet0 route-to (vtnet1 $expected4) inet proto tcp from 192.0.2.2 to 203.0.113.80 port = 18081" "/tmp/mixed-upgrade-$version-pf"
  grep -F "pass in quick on vtnet0 route-to (vtnet1 $expected6) inet6 proto tcp from 2001:db8:1::2 to 2001:db8:80::1 port = 18081" "/tmp/mixed-upgrade-$version-pf"
  printf 'SWY_MIXED_PF_UPGRADE_ACTIVE=%s\n' "$version"
  if [ "${mixed_upgrade_versions:-}" = 2 ]; then
    pfctl -sr > /tmp/mixed-after-successor-before-retired
    reject_retired_pf_permit late-old-permit
    pfctl -sr > /tmp/mixed-after-successor-after-retired
    cmp /tmp/mixed-after-successor-before-retired /tmp/mixed-after-successor-after-retired
    echo SWY_MIXED_PF_RETIRED_REJECTED
  fi
done
