#!/bin/sh
# Disposable QEMU fixture. Native startup reads the existing config.xml.
set -eu

reboot_fixture=/conf/switchyard-reboot-fixture

boot_second() { sysctl -n kern.boottime | sed -En 's/.*sec = ([0-9]+),.*/\1/p'; }

configure_reboot_fixture_native() {
  test "$(ifconfig epair create)" = epair3a
  php <<'PHP'
<?php
require_once('script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $wan = $config->object()->interfaces->wan;
    $wan->if = 'epair3a';
    unset($wan->enable);
    unset($wan->ipaddr);
    unset($wan->ipaddrv6);
    $config->save();
} finally {
    $config->unlock();
}
PHP
  if ! native_api routes/routes/addroute --json '{
    "route":{"network":"203.0.113.70/32","gateway":"SWY_PACKET_A","descr":"Fixture route","enabled":"1"}
  }' > "$work/reboot-route.json" || ! jq -e '.result == "saved"' "$work/reboot-route.json" >/dev/null; then
    cat "$work/reboot-route.json" >&2
    return 1
  fi
}

prepare_reboot_fixture() {
  local unrelated
  observe_without_writing
  unrelated=$(add_scoped_rule_request '{
    "rule":{"description":"Independent rule across reboot","action":"block","enabled":"1","quick":"1",
      "interface":"opt3","direction":"in","ipprotocol":"inet","protocol":"TCP","source_net":"192.0.2.44",
      "destination_net":"203.0.113.70","destination_port":"43204","sequence":"35"}
  }')
  scoped_model_apply
  pfctl -P -s rules | grep -Fq "$unrelated"
  observe_without_writing
  install -d -m 0700 "$reboot_fixture"
  install -m 0500 /mnt/probe/reboot.sh "$reboot_fixture/run"
  install -m 0500 /mnt/probe/pf-traffic "$reboot_fixture/pf-traffic"
  install -m 0600 "$client_dir/management.json" "$reboot_fixture/management.json"
  install -m 0600 "$client_dir/intent-node.pem" "$client_dir/intent-node-key.pem" \
    "$client_dir/recovery-node.pem" "$client_dir/recovery-node-key.pem" "$reboot_fixture/"
  jq -cM --arg dir "$reboot_fixture" '
    .authority.etcd |= (.clientCertFile = ($dir + "/intent-node.pem") | .clientKeyFile = ($dir + "/intent-node-key.pem")) |
    .authority.recoveryAuthority.etcd |= (.clientCertFile = ($dir + "/recovery-node.pem") | .clientKeyFile = ($dir + "/recovery-node-key.pem"))
  ' "$work/pf-node.json" > "$reboot_fixture/node.json"
  jq -neM --arg rule "$packet_rule" --arg local "$unrelated" \
    --arg journal "$(sha256 -q /conf/switchyard/opnsense-gateway.json)" --arg boot "$(boot_second)" \
    --slurpfile observation "$work/pf-current-observation.json" '
      {rule:$rule,localRule:$local,journalSha256:$journal,boot:($boot|tonumber),observation:$observation[0]}
  ' > "$reboot_fixture/expected.json"
  for phase in early start; do
    cat > "/usr/local/etc/rc.syshook.d/$phase/98-switchyard-fixture" <<SH
#!/bin/sh
/bin/sh "$reboot_fixture/run" "$phase" </dev/null >/dev/console 2>&1
status=\$?
if [ "\$status" -ne 0 ]; then printf 'SWY_PF_REBOOT_ERROR=%s:%s\\n' "$phase" "\$status" >/dev/console; fi
exit "\$status"
SH
    chmod 0500 "/usr/local/etc/rc.syshook.d/$phase/98-switchyard-fixture"
  done
  echo SWY_PF_REBOOT_REQUESTED
  /sbin/reboot
}

rebuild_test_links() {
  # These are the disposable fixture's virtual cables. The native boot
  # configuration sets addresses and loads PF on their router-side devices.
  for i in 0 1 2 3; do
    test "$(ifconfig epair create)" = "epair${i}a"
  done
}

reboot_traffic_jail() {
  local peer="$1" device="$2" ip="$3" gateway="$4"
  jail -c name="$peer" path=/ persist vnet vnet.interface="$device"
  jexec "$peer" ifconfig lo0 up
  jexec "$peer" ifconfig "$device" inet "$ip" up
  jexec "$peer" route -n add default "$gateway"
}

verify_native_reboot() {
  cd "$reboot_fixture"
  boot=$(boot_second)
  jq -e --argjson boot "$boot" --arg digest "$(sha256 -q /conf/switchyard/opnsense-gateway.json)" '
    $boot > .boot and $digest == .journalSha256
  ' expected.json >/dev/null
  service configd status
  service switchyard_gateway status
  if /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null; then
    echo 'the native boot did not start the managed recovery lease'
    return 1
  fi
  ifconfig vtnet0 | grep -F 'inet 10.0.2.15 '
  ifconfig epair0a | grep -F 'inet 192.0.2.1 '
  ifconfig epair1a | grep -F 'inet 198.51.100.1 '
  ifconfig epair2a | grep -F 'inet 198.51.101.1 '
  packet_rule=$(jq -er .rule expected.json)
  unrelated=$(jq -er .localRule expected.json)
  /usr/local/sbin/switchyard node-opnsense-inspect --rule "$packet_rule" --lease packet-lease --gateway SWY_PACKET_B |
    jq -e '.rule.currentGateway.name == "SWY_PACKET_B"' >/dev/null
  pfctl -P -s rules | grep -F "$packet_rule" | grep -F '198.51.101.15'
  pfctl -P -s rules | grep -F "$unrelated" | grep -F 'block'
  active_before=$(pfctl -P -a '*' -s rules | sha256 -q)
  config_before=$(sha256 -q /conf/config.xml)

  reboot_traffic_jail swy-ingress epair0b 192.0.2.42/24 192.0.2.1
  jexec swy-ingress ifconfig epair0b inet 192.0.2.43/32 alias
  jexec swy-ingress ifconfig epair0b inet 192.0.2.44/32 alias
  reboot_traffic_jail swy-exit-a epair1b 198.51.100.14/24 198.51.100.1
  reboot_traffic_jail swy-exit-b epair2b 198.51.101.15/24 198.51.101.1
  for peer in swy-exit-a swy-exit-b; do
    jexec "$peer" ifconfig lo0 inet 203.0.113.70/32 alias
    jexec "$peer" "$reboot_fixture/pf-traffic" serve "$peer" > "/tmp/reboot-$peer.log" 2>&1 &
  done
  jexec swy-exit-a "$reboot_fixture/pf-traffic" serve-tcp 203.0.113.70:43204 swy-exit-a >/tmp/reboot-acl.log 2>&1 &
  for log in /tmp/reboot-swy-exit-a.log /tmp/reboot-swy-exit-b.log /tmp/reboot-acl.log; do
    for attempt in $(seq 1 30); do
      if grep -qx ready "$log"; then break; fi
      sleep .1
    done
    grep -qx ready "$log"
  done
  jexec swy-ingress "$reboot_fixture/pf-traffic" connect 192.0.2.42:45081 swy-exit-b
  jexec swy-ingress "$reboot_fixture/pf-traffic" connect 192.0.2.43:45082 blocked
  jexec swy-ingress "$reboot_fixture/pf-traffic" connect-tcp 192.0.2.42:45083 203.0.113.70:43204 blocked
  jexec swy-ingress "$reboot_fixture/pf-traffic" connect-tcp 192.0.2.44:45084 203.0.113.70:43204 blocked
  route -n get -host 203.0.113.70 | grep -F 'gateway: 198.51.100.14'
  jexec swy-ingress "$reboot_fixture/pf-traffic" connect 192.0.2.44:45085 swy-exit-a
  /usr/local/sbin/switchyard node-opnsense-observe --config "$reboot_fixture/node.json" --management "$reboot_fixture/management.json" > /tmp/opnsense-reboot-observed.json
  test "$(sha256 -q /conf/config.xml)" = "$config_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$active_before"
  jq -e --arg active "$active_before" --slurpfile before expected.json '
    .activeRulesSha256 == $active and del(.activeRulesSha256) == ($before[0].observation | del(.activeRulesSha256))
  ' /tmp/opnsense-reboot-observed.json >/dev/null
  result=$(jq -cn --argjson boot "$boot" --slurpfile before expected.json --slurpfile observation /tmp/opnsense-reboot-observed.json '
    {bootBefore:$before[0].boot,bootAfter:$boot,observation:$observation[0],preservedRuleUUID:$before[0].localRule}
  ')
  printf 'SWY_PF_REBOOT_OBSERVED=%s\n' "$result"
}

case "${1:-}" in
  early) rebuild_test_links ;;
  start) verify_native_reboot ;;
esac
