#!/bin/sh
# Sourced only by the disposable, already installed mixed native guest.
IFS= read -r request
test "$request" = SWY_MIXED_RECOVERY_SOURCE
kill -TERM "$follower"
wait "$follower" || :
jq '. + {recoveryId:"native-route-recovery-1"}' "$client/stage.json" > "$client/recovery.json"
chmod 0600 "$client/recovery.json"
echo SWY_MIXED_RECOVERY_PROJECTION_READY
IFS= read -r projection_url
case "$projection_url" in http://10.0.2.2:*/projection) ;; *) exit 1 ;; esac
/usr/bin/fetch -q -o "$client/recovery-projection.json" "$projection_url"
for pass in first replay; do
  /usr/local/sbin/switchyard node-opnsense-inspect-recovery --config "$client/recovery.json" \
    --sign-key "$client/signing.seed" --management "$client/management.json" \
    --projection "$client/recovery-projection.json" > "$client/recovery-$pass.json"
done
cmp "$client/recovery-first.json" "$client/recovery-replay.json"
jq -nMc --slurpfile proof "$client/recovery-first.json" '{switchyardFixture:"mixed-pf-route-recovery",proof:$proof[0]}'
if [ -r /mnt/probe/mixed-takeover.sh ]; then
  . /mnt/probe/mixed-takeover.sh
else
  start_mixed_pf_follower
fi
