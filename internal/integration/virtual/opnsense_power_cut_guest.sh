#!/bin/sh
# This fixture lives only on the disposable qcow2 layer. Native rc startup,
# configd and the shipped recovery service perform the actual inverse.
set -eu
power_fixture=/conf/switchyard-power-fixture

power_rule_digest() {
  php -r '
require_once("/usr/local/opnsense/mvc/script/load_phalcon.php");
$uuid = $argv[1];
if (!preg_match("/^[a-f0-9-]{36}$/D", $uuid)) { exit(1); }
$root = \OPNsense\Core\Config::getInstance()->object();
$rows = $root->xpath("./OPNsense/Firewall/Filter/rules/rule[@uuid=\"$uuid\"]");
if (count($rows) !== 1) { exit(1); }
echo hash("sha256", $rows[0]->asXML()), PHP_EOL;
' "$1"
}

prepare_power_baseline() {
  install -d -m 0700 "$power_fixture"
  local_rule=$(cat "$work/power-local-rule")
  pfctl -P -s rules | grep -Fq "$local_rule"
  install -m 0500 /mnt/probe/staged-activation-power-cut.sh "$power_fixture/run"
  install -m 0500 /mnt/probe/reboot.sh "$power_fixture/reboot-support.sh"
  install -m 0500 /mnt/probe/pf-traffic "$power_fixture/pf-traffic"
  install -m 0600 "$client_dir/management.json" "$power_fixture/management.json"
  jq -r .caPem "$power_fixture/management.json" > "$power_fixture/management-ca.pem"
  # Persist management loss in the operator's native configuration, so the
  # second boot cannot contact either remote authority or management peer.
  php <<'PHP'
<?php
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $lan = $config->object()->interfaces->lan;
    unset($lan->enable, $lan->ipaddr, $lan->ipaddrv6);
    $config->save();
} finally {
    $config->unlock();
}
PHP
  for phase in early start; do
    cat > "/usr/local/etc/rc.syshook.d/$phase/98-switchyard-power-fixture" <<SH
#!/bin/sh
/bin/sh "$power_fixture/run" "$phase" </dev/null >/dev/console 2>&1
status=\$?
if [ "\$status" -ne 0 ]; then printf 'SWY_PF_POWER_ERROR=%s:%s\\n' "$phase" "\$status" >/dev/console; fi
exit "\$status"
SH
    chmod 0500 "/usr/local/etc/rc.syshook.d/$phase/98-switchyard-power-fixture"
  done
}

prepare_power_cut() {
  fault=/tmp/pf-power-cut-native-fault
  install -d -m 0700 "$fault" "$power_fixture"
  stage_step=$(jq -er '.target.stepId | select(test("^[a-f0-9]{64}$"))' "$activation")
  stage_journal="/conf/switchyard/route-activate-$stage_step.json"
  native_journal=/conf/switchyard/opnsense-gateway.json
  sysctl -n kern.boottime > "$fault/boot"
  mv /sbin/pfctl /sbin/pfctl.switchyard-fixture
  cat > /sbin/pfctl <<'SH'
#!/bin/sh
set -eu
fault=/tmp/pf-power-cut-native-fault
if [ -r "$fault/activation-pid" ] && [ "$(cat "$fault/activation-pid")" = "$PPID" ] &&
   [ "$(sysctl -n kern.boottime)" = "$(cat "$fault/boot")" ] &&
   /usr/local/bin/jq -e '.phase == "verified" and .stageStepId != null' /conf/switchyard/opnsense-gateway.json >/dev/null 2>&1; then
  kill -STOP "$PPID"
  printf '%s\n' "$PPID" > "$fault/stopped-pid"
fi
exec /sbin/pfctl.switchyard-fixture "$@"
SH
  chmod 0555 /sbin/pfctl
  expected_phase=restored
  if [ -f /mnt/probe/power-cut-conflict ]; then
    expected_phase=conflict
  fi
  jq -ncM --arg local "$local_rule" --arg step "$stage_step" \
    --arg phase "$expected_phase" --arg owned "$packet_rule" --arg ownedDigest "$(power_rule_digest "$packet_rule")" \
    --arg localDigest "$(power_rule_digest "$local_rule")" \
    --argjson boot "$(boot_second)" \
    --slurpfile permit "$activation" \
    '{boot:$boot,stepId:$step,expectedPhase:$phase,ownedRule:$owned,ownedRuleSha256:$ownedDigest,
      localRule:$local,localRuleSha256:$localDigest,permit:$permit[0]}' \
    > "$power_fixture/expected.json"
  # Make all fixture resources durable BEFORE the product begins its WAL.
  # No fixture flush may hide a missing product barrier after activation.
  /mnt/probe/sync-files "$power_fixture" /conf/config.xml /sbin/pfctl /sbin/pfctl.switchyard-fixture \
    /usr/local/etc/rc.syshook.d/early/98-switchyard-power-fixture \
    /usr/local/etc/rc.syshook.d/start/98-switchyard-power-fixture
  /mnt/probe/sync-files --directories-only /conf /sbin /usr/local/etc/rc.syshook.d/early /usr/local/etc/rc.syshook.d/start
  /bin/sh -ec '
    echo "$$" > /tmp/pf-power-cut-native-fault/activation-pid
    exec /mnt/probe/switchyard node-opnsense-activate-ingress "$@"
  ' staged-power-cut --config "$work/stage-assigned.json" --management "$client_dir/management.json" \
    --sign-key "$client_dir/routed-signing.seed" --permit "$activation" > "$work/stage-power-cut.out" 2> "$work/stage-power-cut.err" &
  frozen=$!
  for attempt in $(seq 1 140); do
    if [ -s "$fault/stopped-pid" ]; then break; fi
    if ! kill -0 "$frozen" 2>/dev/null; then
      cat "$work/stage-power-cut.err" >&2
      if [ -f "$native_journal" ]; then jq -c '{phase,stageStepId}' "$native_journal" >&2; fi
      observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B >&2 || :
      return 1
    fi
    sleep .1
  done
  test "$(cat "$fault/stopped-pid")" = "$frozen"
  ps -p "$frozen" -o state= | grep -Eq '^[[:space:]]*T'
  jq -e --arg step "$stage_step" '.phase == "verified" and .stageStepId == $step and .result != null' "$native_journal" >/dev/null
  jq -e --slurpfile original "$activation" '.permit == $original[0] and .proof == null' "$stage_journal" >/dev/null
  test ! -s "$work/stage-power-cut.out"
  # The wrapper and original binary were durable before activation. The
  # trigger is bound to the first boot, so cold boot executes native pfctl.
  packet_connect 192.0.2.42 45201 swy-exit-b
  if [ "$expected_phase" = conflict ]; then
    api "set_rule/$packet_rule" --json '{"rule":{"description":"Operator edit of the unsigned leased rule"}}' |
      jq -e '.result == "saved"' >/dev/null
    scoped_model_apply
    jq --arg ownedDigest "$(power_rule_digest "$packet_rule")" '.ownedRuleSha256 = $ownedDigest' \
      "$power_fixture/expected.json" > "$work/power-conflict-expected.json"
    install -m 0600 "$work/power-conflict-expected.json" "$power_fixture/expected.json"
    # This variant tests a later operator edit, which has its own barrier.
    /mnt/probe/sync-files /conf/config.xml "$power_fixture/expected.json"
  fi
  packet_connect 192.0.2.42 45209 swy-exit-b
  ifconfig vtnet0 down
  mount -p | grep -E '[[:space:]]/[[:space:]]+ufs[[:space:]]'
  jq -ncM --arg config "$(sha256 -q /conf/config.xml)" --arg checkpoint "$(sha256 -q "$stage_journal")" \
    --slurpfile before "$power_fixture/expected.json" \
    '{stepId:$before[0].stepId,bootBefore:$before[0].boot,phase:"verified-unsigned",configSha256:$config,checkpointSha256:$checkpoint}' |
    while IFS= read -r ready; do printf 'SWY_PF_POWER_CUT_READY=%s\n' "$ready"; done
  # No shutdown or reboot request: the host kills the actual QEMU process.
  while :; do sleep 1; done
}

verify_power_recovery() {
  cd "$power_fixture"
  boot=$(boot_second)
  jq -e --argjson boot "$boot" '$boot > .boot' expected.json >/dev/null
  service configd status
  service switchyard_gateway status
  ! /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null
  native_journal=/conf/switchyard/opnsense-gateway.json
  stage_step=$(jq -er .stepId expected.json)
  expected_phase=$(jq -er .expectedPhase expected.json)
  stage_journal="/conf/switchyard/route-activate-$stage_step.json"
  for attempt in $(seq 1 100); do
    if jq -e --arg phase "$expected_phase" '.phase == $phase' "$native_journal" >/dev/null; then break; fi
    sleep .5
  done
  jq -e --slurpfile expected expected.json '
    .phase == $expected[0].expectedPhase and .result == null and .stageStepId == $expected[0].stepId and
    .permit.operationId == $expected[0].permit.operationId and
    .permit.nodeFence == $expected[0].permit.attemptFence and
    .permit.planHash == $expected[0].permit.assignment.release.planHash' "$native_journal" >/dev/null
  jq -e --slurpfile expected expected.json '.proof == null and .permit == $expected[0].permit' "$stage_journal" >/dev/null
  unrelated=$(jq -er .localRule expected.json)
  test "$(power_rule_digest "$unrelated")" = "$(jq -er .localRuleSha256 expected.json)"
  if [ "$expected_phase" = conflict ]; then
    test "$(power_rule_digest "$(jq -er .ownedRule expected.json)")" = "$(jq -er .ownedRuleSha256 expected.json)"
  fi
  pfctl -P -s rules | grep -F "$unrelated" | grep -Fq block
  ! ifconfig vtnet0 | grep -Fq 'inet 10.0.2.15 '
  management_source=$(jq -er .source management.json)
  management_peer=$(jq -er .endpoint management.json)
  curl_status=0
  curl -sS --noproxy '*' --interface "$management_source" --cacert management-ca.pem \
    --connect-timeout 2 --max-time 3 "https://$management_peer/" > /tmp/power-management.out 2> /tmp/power-management.err || curl_status=$?
  test "$curl_status" = 45

  reboot_traffic_jail swy-ingress epair0b 192.0.2.42/24 192.0.2.1
  jexec swy-ingress ifconfig epair0b inet 192.0.2.43/32 alias
  jexec swy-ingress ifconfig epair0b inet 192.0.2.44/32 alias
  reboot_traffic_jail swy-exit-a epair1b 198.51.100.14/24 198.51.100.1
  reboot_traffic_jail swy-exit-b epair2b 198.51.101.15/24 198.51.101.1
  for peer in swy-exit-a swy-exit-b; do
    jexec "$peer" ifconfig lo0 inet 203.0.113.70/32 alias
    jexec "$peer" "$power_fixture/pf-traffic" serve "$peer" > "/tmp/power-$peer.log" 2>&1 &
  done
  for port in 43204 43205; do
    jexec swy-exit-a "$power_fixture/pf-traffic" serve-tcp "203.0.113.70:$port" swy-exit-a > "/tmp/power-port-$port.log" 2>&1 &
  done
  for log in /tmp/power-swy-exit-a.log /tmp/power-swy-exit-b.log /tmp/power-port-43204.log /tmp/power-port-43205.log; do
    for attempt in $(seq 1 30); do
      if grep -qx ready "$log"; then break; fi
      sleep .1
    done
    grep -qx ready "$log"
  done
  # Check the denied service is actually listening before probing the ACL.
  jexec swy-exit-a "$power_fixture/pf-traffic" connect-tcp 203.0.113.70:45202 203.0.113.70:43205 swy-exit-a
  owned_exit=swy-exit-a
  if [ "$expected_phase" = conflict ]; then owned_exit=swy-exit-b; fi
  jexec swy-ingress "$power_fixture/pf-traffic" connect 192.0.2.42:45203 "$owned_exit"
  jexec swy-ingress "$power_fixture/pf-traffic" connect 192.0.2.43:45204 blocked
  jexec swy-ingress "$power_fixture/pf-traffic" connect 192.0.2.44:45205 swy-exit-a
  jexec swy-ingress "$power_fixture/pf-traffic" connect-tcp 192.0.2.42:45206 203.0.113.70:43204 blocked
  jexec swy-ingress "$power_fixture/pf-traffic" connect-tcp 192.0.2.44:45207 203.0.113.70:43205 blocked
  jexec swy-ingress "$power_fixture/pf-traffic" connect-tcp 192.0.2.44:45208 203.0.113.70:43204 swy-exit-a
  printf 'SWY_PF_POWER_RECOVERED=%s\n' "$(jq -ncM --argjson boot "$boot" --arg checkpoint "$(sha256 -q "$stage_journal")" --slurpfile before expected.json '
    {stepId:$before[0].stepId,phase:$before[0].expectedPhase,bootBefore:$before[0].boot,bootAfter:$boot,
      preservedRuleUUID:$before[0].localRule,managementUnavailable:true,checkpointSha256:$checkpoint} +
      (if $before[0].expectedPhase == "conflict" then {ownedConflict:true} else {} end)')"
}

case "${SWY_POWER_ACTION:-${1:-}}" in
  baseline) prepare_power_baseline ;;
  early|start)
    phase=$1
    set -- support
    . "$power_fixture/reboot-support.sh"
    reboot_fixture=$power_fixture
    if [ "$phase" = early ]; then rebuild_test_links; else verify_power_recovery; fi
    ;;
  *) prepare_power_cut ;;
esac
