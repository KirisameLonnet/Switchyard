# Sourced only in the isolated formal OPNsense stage VM.

fault=/tmp/pf-stage-native-fault
install -d -m 0700 "$fault"
stage_step=$(jq -er '.target.stepId | select(test("^[a-f0-9]{64}$"))' "$activation")
stage_journal="/conf/switchyard/route-activate-$stage_step.json"
native_journal=/conf/switchyard/opnsense-gateway.json
mv /sbin/pfctl /sbin/pfctl.switchyard-fixture
cat > /sbin/pfctl <<'SH'
#!/bin/sh
set -eu
fault=/tmp/pf-stage-native-fault
if [ -r "$fault/activation-pid" ] && [ "$(cat "$fault/activation-pid")" = "$PPID" ] &&
   /usr/local/bin/jq -e '.phase == "verified" and .stageStepId != null' /conf/switchyard/opnsense-gateway.json >/dev/null 2>&1; then
  kill -STOP "$PPID"
  printf '%s\n' "$PPID" > "$fault/stopped-pid"
fi
exec /sbin/pfctl.switchyard-fixture "$@"
SH
chmod 0555 /sbin/pfctl
/bin/sh -ec '
  echo "$$" > /tmp/pf-stage-native-fault/activation-pid
  exec /mnt/probe/switchyard node-opnsense-activate-ingress "$@"
' staged-abort --config "$work/stage-assigned.json" --management "$client_dir/management.json" \
  --sign-key "$client_dir/routed-signing.seed" --permit "$activation" > "$work/stage-interrupted.json" 2> "$work/stage-interrupted.err" &
killed=$!
for attempt in $(seq 1 140); do
  if [ -s "$fault/stopped-pid" ]; then break; fi
  if ! kill -0 "$killed" 2>/dev/null; then cat "$work/stage-interrupted.err"; exit 1; fi
  sleep .1
done
test "$(cat "$fault/stopped-pid")" = "$killed"
ps -p "$killed" -o state= | grep -Eq '^[[:space:]]*T'
jq -e --arg step "$stage_step" '.phase == "verified" and .stageStepId == $step and .result != null' "$native_journal" >/dev/null
jq -e --slurpfile original "$activation" '.permit == $original[0] and .proof == null' "$stage_journal" >/dev/null
kill -KILL "$killed"
if wait "$killed"; then exit 1; fi
test ! -s "$work/stage-interrupted.json"
mv -f /sbin/pfctl.switchyard-fixture /sbin/pfctl
packet_connect 192.0.2.42 45131 swy-exit-b

local_rule=$(add_scoped_rule_request "$(jq -nc '{
  rule:{description:"Independent ACL while staged PF activation is unsealed",action:"block",enabled:"1",quick:"1",
    interface:"opt3",direction:"in",ipprotocol:"inet",protocol:"TCP",source_net:"192.0.2.44",
    destination_net:"203.0.113.70",destination_port:"43205",sequence:"35"}
}')")
api get_rule/"$local_rule" > "$work/stage-abort-local-before.json"
scoped_model_apply
ifconfig vtnet0 down
if ifconfig vtnet0 | head -1 | grep -q '[<,]UP[,>]'; then
  echo 'the isolated management interface remained administratively up' >&2
  exit 1
fi
for attempt in $(seq 1 75); do
  phase=$(jq -er '.phase' "$native_journal")
  if [ "$phase" = restored ]; then break; fi
  sleep .5
done
if [ "$phase" != restored ]; then
  printf 'the local gateway recovery service stopped at %s\n' "$phase" >&2
  exit 1
fi
jq -e --arg step "$stage_step" '.phase == "restored" and .stageStepId == $step and .result == null' "$native_journal" >/dev/null
jq -e '.proof == null' "$stage_journal" >/dev/null
api get_rule/"$local_rule" > "$work/stage-abort-local-after.json"
cmp "$work/stage-abort-local-before.json" "$work/stage-abort-local-after.json"
pfctl -P -s rules | grep -Fq "$local_rule"
packet_connect 192.0.2.42 45132 swy-exit-a
packet_connect 192.0.2.43 45133 blocked
packet_connect 192.0.2.44 45134 swy-exit-a
acl_probe 192.0.2.42 45135 blocked
# Keep all prerequisites expired until the central state is checked. The
# following refresh must not race the controller's unknown-state assertion.
issued=$(jq -er '.issuedAt | split(".")[0] | sub("Z$"; "")' "$activation")
stale_after=$(( $(date -ju -f '%Y-%m-%dT%H:%M:%S' "$issued" '+%s') + 32 ))
while [ "$(date -u '+%s')" -lt "$stale_after" ]; do sleep 1; done
echo 'native OPNsense recovered a verified but unsigned PF batch after SIGKILL and management loss, preserving a concurrent ACL'
jq -ncM --arg step "$stage_step" '{switchyardFixture:"pf-staged-activation",result:{stepId:$step,phase:"restored"}}'
echo SWY_PF_AWAIT_CENTRAL_RECOVERY_CHECK
IFS= read -r checked
test "$checked" = SWY_PF_CENTRAL_RECOVERY_CHECKED

ifconfig vtnet0 up
api "del_rule/$local_rule" --json '{}' | jq -e '.result == "deleted"' >/dev/null
scoped_model_apply
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
prepare_egress assigned --refresh > /dev/null
prepare_return assigned --refresh > /dev/null
prepare_protect assigned --refresh > /dev/null
echo 'SWY_PF_AWAIT_RENEWED_ACTIVATION'
renewed="$work/pf-stage-renewed-permit.json"
read_pf_request "$renewed"
activate_ingress replica "$client_dir/management.json" --permit "$renewed" > "$work/pf-stage-renewed-receipt.json"
if activate_ingress assigned "$client_dir/management.json" --permit "$activation" > "$work/old-attempt-rejected.json" 2> "$work/old-attempt-rejected.err"; then
  echo 'the expired unsigned attempt was accepted after a successful renewal' >&2
  exit 1
fi
test ! -s "$work/old-attempt-rejected.json"
activate_ingress assigned "$client_dir/management.json" --refresh > "$work/pf-stage-renewed-sample.json"
packet_connect 192.0.2.42 45136 swy-exit-b
packet_connect 192.0.2.43 45137 blocked
packet_connect 192.0.2.44 45138 swy-exit-a
echo 'native OPNsense reactivated the same frozen target under a new attempt fence and rejected the expired operation'
jq -ncM --slurpfile result "$work/pf-stage-renewed-receipt.json" '{switchyardFixture:"pf-staged-activation",result:$result[0]}'
