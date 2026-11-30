# Sourced only in the no-NIC guest after the scoped model fixture.

packet_jail() {
  jail -c name="$1" path=/ persist vnet vnet.interface="$2"
  jexec "$1" ifconfig lo0 up
  jexec "$1" ifconfig "$2" inet "$3" up
  jexec "$1" route -n add default "$4"
}

packet_exit() {
  packet_link=$(ifconfig epair create)
  test "$packet_link" = "$2"
  ifconfig "$packet_link" inet "$3/24" up
  packet_jail "$1" "${packet_link%a}b" "$4/24" "$3"
  jexec "$1" ifconfig lo0 inet 203.0.113.70/32 alias
  jexec "$1" /mnt/probe/pf-traffic serve "$1" > "$work/packet-$1.log" 2>&1 &
}

packet_connect() {
  jexec swy-ingress /mnt/probe/pf-traffic connect "$1:$2" "$3"
}

observe_packet_rule() {
  /mnt/probe/switchyard node-opnsense-inspect --rule "$1" --lease "$2" --gateway "$3"
}

reject_packet_observation() {
  if observe_packet_rule "$@" > "$work/packet-rejected.json"; then return 1; fi
  test ! -s "$work/packet-rejected.json"
}

packet_jail swy-ingress epair0b 192.0.2.42/24 192.0.2.1
jexec swy-ingress ifconfig epair0b inet 192.0.2.43/32 alias
jexec swy-ingress ifconfig epair0b inet 192.0.2.44/32 alias
packet_exit swy-exit-a epair1a 198.51.100.1 198.51.100.14
packet_exit swy-exit-b epair2a 198.51.101.1 198.51.101.15
if [ -r /mnt/probe/return-route.sh ]; then
  . /mnt/probe/return-route.sh
fi
for peer in swy-exit-a swy-exit-b; do
  for attempt in $(seq 1 30); do
    if grep -qx ready "$work/packet-$peer.log"; then break; fi
    sleep .1
  done
  grep -qx ready "$work/packet-$peer.log" || { cat "$work/packet-$peer.log" >&2; exit 1; }
done

# The host routing table prefers A. The PF rule must override it for B.
sysctl net.inet.ip.forwarding=1
route -n add -host 203.0.113.70 198.51.100.14
php <<'PHP'
<?php
require_once('script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
$root = $config->object();
foreach (['opt1' => ['epair1a', '198.51.100.1'], 'opt2' => ['epair2a', '198.51.101.1']] as $id => [$if, $addr]) {
    if (isset($root->interfaces->{$id})) {
        exit(1);
    }
    $entry = $root->interfaces->addChild($id);
    $entry->addChild('descr', $id);
    $entry->addChild('if', $if);
    $entry->addChild('enable', '1');
    $entry->addChild('ipaddr', $addr);
    $entry->addChild('subnet', '24');
}
$config->save();
PHP
add_scoped_gateway SWY_PACKET_A 198.51.100.14 opt1
add_scoped_gateway SWY_PACKET_B 198.51.101.15 opt2
service configd onerestart
if [ -r /mnt/probe/reboot.sh ]; then
  . /mnt/probe/reboot.sh
  configure_reboot_fixture_native
fi
packet_rule=$(add_scoped_rule 'switchyard:packet-lease' pass 192.0.2.42 SWY_PACKET_A 43202)
scoped_model_apply
packet_connect 192.0.2.42 45001 swy-exit-a
# The future denied source can use the same live socket before its ACL enters.
packet_connect 192.0.2.43 45002 swy-exit-a
packet_deny=$(add_scoped_rule 'Independent packet denial' block 192.0.2.43 '' 43202)
scoped_model_apply
packet_connect 192.0.2.43 45003 blocked
packet_connect 192.0.2.44 45004 swy-exit-a


if [ ! -r /mnt/probe/confirm-readback.sh ]; then
  scoped_filter observe "$packet_rule" packet-lease SWY_PACKET_B | jq -e --arg id "$packet_rule" '
    .status == "observed" and .observation.uuid == $id and .observation.lease == "packet-lease"
    and .observation.source == "192.0.2.42" and .observation.destination == "203.0.113.70"
    and .observation.destinationPort == 43202 and .observation.device == "epair0a"
    and .observation.currentGateway.nextHop == "198.51.100.14"
    and .observation.targetGateway.nextHop == "198.51.101.15"
  ' >/dev/null
  packet_config_digest=$(sha256 -q /conf/config.xml)
  packet_rules_digest=$(pfctl -P -a '*' -s rules | sha256 -q)
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B > "$work/packet-observed-a.json"
  jq -e --arg id "$packet_rule" --arg pf "$packet_rules_digest" '
    .schemaVersion == "switchyard.opnsense-rule-evidence.v1" and .systemVersion == "26.1.11_10"
    and .pfRulePosition > 0 and (.pfRuleSha256 | test("^[a-f0-9]{64}$")) and .pfRulesSha256 == $pf
    and .rule.uuid == $id and .rule.sequence > 0 and .rule.family == "inet" and .rule.protocol == "tcp"
    and .rule.interfaceKey == "lan" and .rule.device == "epair0a" and .rule.destinationPort == 43202
    and .rule.currentGateway == {name:"SWY_PACKET_A", interfaceKey:"opt1", device:"epair1a", nextHop:"198.51.100.14"}
    and .rule.targetGateway == {name:"SWY_PACKET_B", interfaceKey:"opt2", device:"epair2a", nextHop:"198.51.101.15"}
  ' "$work/packet-observed-a.json" >/dev/null
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B | cmp - "$work/packet-observed-a.json"
  mkdir -p "$work/observer-cwd/script"
  printf '%s\n' '<?php exit(77);' > "$work/observer-cwd/script/load_phalcon.php"
  (cd "$work/observer-cwd" && observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B) | cmp - "$work/packet-observed-a.json"
  test "$(sha256 -q /conf/config.xml)" = "$packet_config_digest"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$packet_rules_digest"
  reject_packet_observation "$packet_rule" wrong-lease SWY_PACKET_B
  reject_packet_observation "$packet_rule" packet-lease SWY_UNKNOWN
  reject_packet_observation "$packet_deny" packet-lease SWY_PACKET_B

  packet_digest=$(scoped_filter read "$packet_rule" packet-lease | jq -er 'select(.status == "observed" and .rule.gateway == "SWY_PACKET_A") | .rule.digest')
  scoped_filter set "$packet_rule" packet-lease "$packet_digest" SWY_PACKET_A SWY_PACKET_B opt2 198.51.101.15 |
    jq -e '.status == "saved" and .rule.gateway == "SWY_PACKET_B"' >/dev/null
  reject_packet_observation "$packet_rule" packet-lease SWY_PACKET_A
  scoped_model_apply
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_A > "$work/packet-observed-b.json"
  jq -es '.[0] as $a | .[1] as $b | $a.rule.modelDigest == $b.rule.modelDigest and $a.pfRulePosition == $b.pfRulePosition
    and $a.pfRuleSha256 != $b.pfRuleSha256 and $a.pfRulesSha256 != $b.pfRulesSha256
    and $b.rule.currentGateway == $a.rule.targetGateway and $b.rule.targetGateway == $a.rule.currentGateway' \
    "$work/packet-observed-a.json" "$work/packet-observed-b.json" >/dev/null
  packet_connect 192.0.2.42 45005 swy-exit-b
  packet_connect 192.0.2.43 45006 blocked
  packet_connect 192.0.2.44 45007 swy-exit-a

  scoped_filter set "$packet_rule" packet-lease "$packet_digest" SWY_PACKET_B SWY_PACKET_A opt1 198.51.100.14 |
    jq -e '.status == "saved" and .rule.gateway == "SWY_PACKET_A"' >/dev/null
  reject_packet_observation "$packet_rule" packet-lease SWY_PACKET_B
  scoped_model_apply
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B | cmp - "$work/packet-observed-a.json"
  packet_connect 192.0.2.42 45008 swy-exit-a
  packet_connect 192.0.2.43 45009 blocked
  packet_connect 192.0.2.44 45010 swy-exit-a
  api "get_rule/$packet_deny" | jq -e '.rule.description == "Independent packet denial"' >/dev/null
fi

emit_packet_observations() {
  for interface in epair0a epair1a epair2a; do
    ifconfig "$interface" | grep -Eq ' mtu 1500$'
  done
  for peer in 'swy-ingress epair0b' 'swy-exit-a epair1b' 'swy-exit-b epair2b'; do
    jexec ${peer% *} ifconfig "${peer#* }" | grep -Eq ' mtu 1500$'
  done
  jq -nMc --slurpfile a "$1" --slurpfile b "$2" \
    '{switchyardFixture:"pf-scoped-release",candidates:[$a[0],$b[0]],interfaceMtu:1500}'
}

if [ -f /mnt/probe/guarded-ingress ]; then
  jexec swy-exit-a /mnt/probe/pf-traffic serve-tcp 203.0.113.70:43204 swy-exit-a > "$work/acl-probe.log" 2>&1 &
  for attempt in $(seq 1 30); do
    if grep -qx ready "$work/acl-probe.log"; then break; fi
    sleep .1
  done
  grep -qx ready "$work/acl-probe.log"
  acl_probe() { jexec swy-ingress /mnt/probe/pf-traffic connect-tcp "$1:$2" 203.0.113.70:43204 "$3"; }
  acl_probe 192.0.2.42 45020 swy-exit-a
  php <<'PHP'
<?php
require_once('script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $root = $config->object();
    $root->system->webgui->noantilockout = '1';
    $root->interfaces->lan->if = 'vtnet0';
    $root->interfaces->lan->ipaddr = '10.0.2.15';
    $root->interfaces->lan->subnet = '24';
    $managed = $root->interfaces->addChild('opt3');
    $managed->addChild('descr', 'Verified ingress');
    $managed->addChild('if', 'epair0a');
    $managed->addChild('enable', '1');
    $managed->addChild('ipaddr', '192.0.2.1');
    $managed->addChild('subnet', '24');
    $config->save();
} finally {
    $config->unlock();
}
PHP
  if [ -n "${id:-}" ]; then
    api "del_rule/$id" --json '{}' | jq -e '.result == "deleted"' >/dev/null
  fi
  for update in "$packet_rule" "$packet_deny"; do
    api "set_rule/$update" --json '{"rule":{"interface":"opt3"}}' | jq -e '.result == "saved"' >/dev/null
  done
  add_scoped_rule_request '{"rule":{"description":"Managed host default deny","action":"block","enabled":"1","quick":"1","interface":"opt3","direction":"in","ipprotocol":"inet","source_net":"192.0.2.42","destination_net":"any"}}' > "$work/acl-guard-id"
  add_scoped_rule_request '{"rule":{"description":"Existing downstream traffic","action":"pass","enabled":"1","quick":"1","interface":"opt3","direction":"in","ipprotocol":"inet","source_net":"any","destination_net":"any"}}' >/dev/null
  scoped_model_apply
  packet_connect 192.0.2.42 45021 swy-exit-a
  acl_probe 192.0.2.42 45022 blocked
  acl_probe 192.0.2.44 45023 swy-exit-a
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B > "$work/packet-observed-a.json"
fi

if [ -r /mnt/probe/staged-activation-power-cut.sh ]; then
  # Freeze the installed policy's actual PF positions with this independent
  # ACL already present. Adding it after compilation would stale that proof.
  add_scoped_rule_request '{
    "rule":{"description":"Independent ACL before whole appliance power loss","action":"block","enabled":"1","quick":"1",
      "interface":"opt3","direction":"in","ipprotocol":"inet","protocol":"TCP","source_net":"192.0.2.44",
      "destination_net":"203.0.113.70","destination_port":"43205","sequence":"35"}
  }' > "$work/power-local-rule"
  scoped_model_apply
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_B > "$work/packet-observed-a.json"
fi

if [ -f /mnt/probe/emit-compile-evidence ]; then
  observe_packet_rule "$packet_rule" packet-lease SWY_PACKET_A > "$work/packet-candidate-a.json"
  emit_packet_observations "$work/packet-candidate-a.json" "$work/packet-observed-a.json"
fi
if [ -r /mnt/probe/scoped-packet-ipv6.sh ]; then
  . /mnt/probe/scoped-packet-ipv6.sh
fi
if [ ! -r /mnt/probe/confirm-readback.sh ]; then
  echo 'native scoped packets reached A, B and A across the real PF route-to change; the denied source timed out and the unrelated path stayed on A'
  echo 'shipped OPNsense inspection bound the exact leased UUID and ordered live PF rule; it refused foreign, unknown and pending configuration before both reloads'
fi
if [ -r /mnt/probe/formal-node.sh ]; then
  . /mnt/probe/formal-node.sh
fi
jail -r swy-ingress
jail -r swy-exit-a
jail -r swy-exit-b
