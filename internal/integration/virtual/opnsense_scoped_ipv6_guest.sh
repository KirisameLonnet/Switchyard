# Sourced inside the same no-NIC guest while all three VNET jails are live.

packet_udp6_connect() {
  jexec swy-ingress /mnt/probe/pf-traffic connect-udp6 "[$1]:$2" "$3"
}

add_ipv6_udp_rule() {
  request=$(jq -nc --arg description "$1" --arg action "$2" --arg source "$3" --arg gateway "$4" '{
    rule:{description:$description,action:$action,enabled:"1",quick:"1",interface:"lan",direction:"in",
      ipprotocol:"inet6",protocol:"UDP",source_net:$source,destination_net:"2001:db8:400::70",
      destination_port:"43203",gateway:$gateway}
  }')
  add_scoped_rule_request "$request"
}

sysctl net.inet6.ip6.forwarding=1
ifconfig epair0a inet6 2001:db8:100::1/64 no_dad alias
ifconfig epair1a inet6 2001:db8:201::1/64 no_dad alias
ifconfig epair2a inet6 2001:db8:202::1/64 no_dad alias
jexec swy-ingress ifconfig epair0b inet6 2001:db8:100::42/64 no_dad alias
jexec swy-ingress ifconfig epair0b inet6 2001:db8:100::43/128 no_dad alias
jexec swy-ingress ifconfig epair0b inet6 2001:db8:100::44/128 no_dad alias
jexec swy-ingress route -n add -inet6 default 2001:db8:100::1
jexec swy-exit-a ifconfig epair1b inet6 2001:db8:201::14/64 no_dad alias
jexec swy-exit-b ifconfig epair2b inet6 2001:db8:202::15/64 no_dad alias
jexec swy-exit-a route -n add -inet6 default 2001:db8:201::1
jexec swy-exit-b route -n add -inet6 default 2001:db8:202::1
route -n add -inet6 -host 2001:db8:400::70 2001:db8:201::14
for peer in swy-exit-a swy-exit-b; do
  jexec "$peer" ifconfig lo0 inet6 2001:db8:400::70/128 no_dad alias
  jexec "$peer" /mnt/probe/pf-traffic serve-udp6 "$peer" > "$work/udp6-$peer.log" 2>&1 &
done
for peer in swy-exit-a swy-exit-b; do
  for attempt in $(seq 1 30); do
    if grep -qx ready "$work/udp6-$peer.log"; then break; fi
    sleep .1
  done
  grep -qx ready "$work/udp6-$peer.log" || { cat "$work/udp6-$peer.log" >&2; exit 1; }
done

php <<'PHP'
<?php
require_once('script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $root = $config->object();
    foreach (['lan' => '2001:db8:100::1', 'opt1' => '2001:db8:201::1', 'opt2' => '2001:db8:202::1'] as $id => $address) {
        if (!isset($root->interfaces->{$id})) {
            exit(1);
        }
        $root->interfaces->{$id}->ipaddrv6 = $address;
        $root->interfaces->{$id}->subnetv6 = '64';
    }
    $config->save();
} finally {
    $config->unlock();
}
PHP
add_scoped_gateway SWY_UDP6_A 2001:db8:201::14 opt1 inet6
add_scoped_gateway SWY_UDP6_B 2001:db8:202::15 opt2 inet6
service configd onerestart
udp_rule=$(add_ipv6_udp_rule 'switchyard:udp6-lease' pass 2001:db8:100::42 SWY_UDP6_A)
udp_deny=$(add_ipv6_udp_rule 'Independent IPv6 packet denial' block 2001:db8:100::43 '')
add_ipv6_udp_rule 'Independent IPv6 FIB path' pass 2001:db8:100::44 '' >/dev/null
scoped_model_apply
packet_udp6_connect 2001:db8:100::42 45101 swy-exit-a
packet_udp6_connect 2001:db8:100::43 45102 blocked
packet_udp6_connect 2001:db8:100::44 45103 swy-exit-a

observe_packet_rule "$udp_rule" udp6-lease SWY_UDP6_B > "$work/udp6-observed-a.json"
jq -e --arg id "$udp_rule" '
  .rule.uuid == $id and .rule.family == "inet6" and .rule.protocol == "udp"
  and .rule.source == "2001:db8:100::42" and .rule.destination == "2001:db8:400::70"
  and .rule.destinationPort == 43203 and .rule.device == "epair0a"
  and .rule.currentGateway.nextHop == "2001:db8:201::14"
  and .rule.targetGateway.nextHop == "2001:db8:202::15"
' "$work/udp6-observed-a.json" >/dev/null
reject_packet_observation "$udp_rule" wrong-lease SWY_UDP6_B
reject_packet_observation "$udp_rule" udp6-lease SWY_PACKET_B
udp_digest=$(jq -er '.rule.modelDigest' "$work/udp6-observed-a.json")
scoped_filter set "$udp_rule" udp6-lease "$udp_digest" SWY_UDP6_A SWY_UDP6_B opt2 2001:db8:202::15 |
  jq -e '.status == "saved" and .rule.gateway == "SWY_UDP6_B"' >/dev/null
reject_packet_observation "$udp_rule" udp6-lease SWY_UDP6_A
scoped_model_apply
observe_packet_rule "$udp_rule" udp6-lease SWY_UDP6_A > "$work/udp6-observed-b.json"
jq -es '.[0] as $a | .[1] as $b | $a.rule.modelDigest == $b.rule.modelDigest and $a.pfRulePosition == $b.pfRulePosition
  and $a.pfRuleSha256 != $b.pfRuleSha256 and $b.rule.currentGateway == $a.rule.targetGateway
  and $b.rule.targetGateway == $a.rule.currentGateway' \
  "$work/udp6-observed-a.json" "$work/udp6-observed-b.json" >/dev/null
packet_udp6_connect 2001:db8:100::42 45104 swy-exit-b
packet_udp6_connect 2001:db8:100::43 45105 blocked
packet_udp6_connect 2001:db8:100::44 45106 swy-exit-a

jexec swy-exit-b route -n delete -inet6 default
packet_udp6_connect 2001:db8:100::42 45107 blocked
grep -Eqi 'UDP reply:.*(network is unreachable|no route to host|network unreachable)' "$work/udp6-swy-exit-b.log"
jexec swy-exit-b route -n add -inet6 default 2001:db8:202::1
packet_udp6_connect 2001:db8:100::42 45108 swy-exit-b
echo 'native IPv6 UDP reached exit B, lost its reply when the return route was removed, and recovered after the route was restored'

scoped_filter set "$udp_rule" udp6-lease "$udp_digest" SWY_UDP6_B SWY_UDP6_A opt1 2001:db8:201::14 |
  jq -e '.status == "saved" and .rule.gateway == "SWY_UDP6_A"' >/dev/null
scoped_model_apply
observe_packet_rule "$udp_rule" udp6-lease SWY_UDP6_B | cmp - "$work/udp6-observed-a.json"
packet_udp6_connect 2001:db8:100::42 45109 swy-exit-a
packet_udp6_connect 2001:db8:100::43 45110 blocked
packet_udp6_connect 2001:db8:100::44 45111 swy-exit-a
api "get_rule/$udp_deny" | jq -e '.rule.description == "Independent IPv6 packet denial"' >/dev/null
observe_packet_rule "$udp_rule" udp6-lease SWY_UDP6_A > "$work/udp6-candidate-a.json"
emit_packet_observations "$work/udp6-candidate-a.json" "$work/udp6-observed-a.json"
echo 'native IPv6 UDP completed A/B/A through the exact leased PF pass; the independent deny and unrelated FIB path were preserved'
