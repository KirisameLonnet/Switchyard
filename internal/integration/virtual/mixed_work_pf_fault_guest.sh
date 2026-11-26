# Sourced only for the first PF receipt interruption in the disposable guest.
prepare_mixed_pf_first_receipt_fault() {
  mv /sbin/pfctl /sbin/pfctl.switchyard-mixed
  cat > /sbin/pfctl <<'SH'
#!/bin/sh
set -eu
if [ -r /tmp/mixed-pf-follower.pid ] && [ "$(cat /tmp/mixed-pf-follower.pid)" = "$PPID" ] &&
   /usr/local/bin/jq -e '.phase == "verified" and .stageStepId != null' /conf/switchyard/opnsense-gateway.json >/dev/null 2>&1; then
  kill -STOP "$PPID"
  printf '%s\n' "$PPID" > /tmp/mixed-pf-follower.stopped
fi
exec /sbin/pfctl.switchyard-mixed "$@"
SH
  chmod 0555 /sbin/pfctl
}

interrupt_mixed_pf_first_receipt() {
  for attempt in $(seq 1 165); do
    if [ -s /tmp/mixed-pf-follower.stopped ]; then break; fi
    kill -0 "$follower"
    sleep .25
  done
  test "$(cat /tmp/mixed-pf-follower.stopped)" = "$follower"
  ps -p "$follower" -o state= | grep -Eq '^[[:space:]]*T'
  native=/conf/switchyard/opnsense-gateway.json
  step=$(jq -er 'select(.phase == "verified" and .result != null) | .stageStepId | select(test("^[a-f0-9]{64}$"))' "$native")
  checkpoint="/conf/switchyard/route-activate-$step.json"
  jq -e '.proof == null' "$checkpoint" >/dev/null
  kill -KILL "$follower"
  if wait "$follower"; then return 1; fi
  mv -f /sbin/pfctl.switchyard-mixed /sbin/pfctl
  echo 'OPNsense activation was killed after native verification and before signing its first receipt'
  jq -Mc '{switchyardFixture:"mixed-pf-unsigned",permit}' "$checkpoint"
}

verify_mixed_pf_first_receipt_recovery() {
  for attempt in $(seq 1 120); do
    if jq -e '.phase == "restored" and .result == null and (.recovery.returnRoutes | length == 2)' "$native" >/dev/null; then break; fi
    sleep .15
  done
  jq -e '.phase == "restored" and .result == null and (.recovery.returnRoutes | length == 2)' "$native" >/dev/null
  jq -e '.proof == null' "$checkpoint" >/dev/null
  pfctl -sr > /tmp/mixed-pf-prev-rules
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 203.0.113.67) inet proto tcp from 192.0.2.2 to 203.0.113.80 port = 18081' /tmp/mixed-pf-prev-rules
  grep -F 'pass in quick on vtnet0 route-to (vtnet1 2001:db8:300::67) inet6 proto tcp from 2001:db8:1::2 to 2001:db8:80::1 port = 18081' /tmp/mixed-pf-prev-rules
  echo 'OPNsense watchdog restored both original PF gateways using the durable return paths before the follower restarted'
}
