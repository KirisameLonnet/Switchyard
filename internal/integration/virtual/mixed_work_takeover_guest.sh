# Sourced by the same real PF guest after its old intent cluster stopped.
IFS= read -r action
test "$action" = SWY_MIXED_TAKEOVER
IFS= read -r bundle_url
case "$bundle_url" in http://10.0.2.2:*/bundle/*.tar) ;; *) exit 1 ;; esac
/usr/bin/fetch -q -o "$client/takeover.tar" "$bundle_url"
tar -xf "$client/takeover.tar" -C "$client"
rm "$client/takeover.tar"
pfctl -sr > /tmp/mixed-before-takeover-pf
for pass in first replay; do
  /usr/local/sbin/switchyard node-opnsense-stage-takeover --config "$client/takeover.json" \
    --sign-key "$client/signing.seed" --management "$client/management.json" > "$client/takeover-$pass.json"
done
cmp "$client/takeover-first.json" "$client/takeover-replay.json"
test -s /conf/switchyard/route-authority-fence.json
if /usr/local/sbin/switchyard node-opnsense-inspect-recovery --config "$client/recovery.json" \
  --sign-key "$client/signing.seed" --management "$client/management.json" \
  --projection "$client/recovery-projection.json" > "$client/old-source.out" 2> "$client/old-source.err"; then exit 1; fi
grep -F 'native route namespace has been fenced' "$client/old-source.err"
pfctl -sr > /tmp/mixed-after-takeover-pf
cmp /tmp/mixed-before-takeover-pf /tmp/mixed-after-takeover-pf
jq -nMc --slurpfile proof "$client/takeover-first.json" '{switchyardFixture:"mixed-pf-route-takeover",proof:$proof[0]}'
IFS= read -r action
test "$action" = SWY_MIXED_TAKEOVER_ACTIVE
install -m 0600 "$client/successor.json" "$client/stage.json"
reject_retired_pf_permit() {
  local label=$1 attempt
  for attempt in $(seq 1 40); do
    if /usr/local/sbin/switchyard node-opnsense-activate-ingress --config "$client/stage.json" \
      --permit "$client/old-permit.json" --sign-key "$client/signing.seed" --management "$client/management.json" \
      > "$client/$label.out" 2> "$client/$label.err"; then return 1; fi
    if grep -F 'native route namespace has been fenced' "$client/$label.err"; then return 0; fi
    if ! grep -Fq 'node block journal is locked by another operation' "$client/$label.err"; then
      cat "$client/$label.err" >&2
      return 1
    fi
    sleep .1
  done
  cat "$client/$label.err" >&2
  return 1
}
reject_retired_pf_permit old-permit
service switchyard_gateway restart
pfctl -sr > /tmp/mixed-after-old-permit-pf
cmp /tmp/mixed-before-takeover-pf /tmp/mixed-after-old-permit-pf
start_mixed_pf_follower
mixed_upgrade_versions=2
echo SWY_MIXED_PF_TAKEOVER_ACTIVE
