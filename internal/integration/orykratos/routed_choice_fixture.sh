#!/bin/sh
# Sourced inside the disposable IPv4/IPv6 BIRD and nftables fixture.

prepare_routed_choice() {
  prepare_routed_range
  docker exec -i "$node" /bin/sh -se <<'SETUP'
ip=/tmp/native-toolkit/ip
for family in -4 -6; do
  "$ip" "$family" rule add priority 120 fwmark 0x14/0xff table 102
  "$ip" "$family" rule add priority 130 fwmark 0x14/0xff type unreachable
done
cat >> /tmp/bird.conf <<'BIRD'
ipv4 table backup4;
ipv6 table backup6;
protocol static backup_target4 { ipv4 { table backup4; }; route 0.0.0.0/0 via 198.51.100.10; }
protocol static backup_target6 { ipv6 { table backup6; }; route ::/0 via 2001:db8:3::2; }
protocol kernel backup_kernel4 { kernel table 102; ipv4 { table backup4; import none; export all; }; scan time 1; }
protocol kernel backup_kernel6 { kernel table 102; ipv6 { table backup6; import none; export all; }; scan time 1; }
BIRD
/tmp/native-toolkit/nft -f - <<'NFT'
add counter inet route_fixture choice_backup
add counter inet route_fixture choice_unapproved
add rule inet route_fixture forward_guard ip saddr 192.0.2.2 oifname "fallback" meta mark & 0xff == 0x14 counter name choice_backup
add rule inet route_fixture forward_guard ip6 saddr 2001:db8:1::2 oifname "fallback" meta mark & 0xff == 0x14 counter name choice_backup
add rule inet route_fixture forward_guard ip saddr 192.0.2.2 oifname "fallback" meta mark & 0xff != 0x14 counter name choice_unapproved
add rule inet route_fixture forward_guard ip6 saddr 2001:db8:1::2 oifname "fallback" meta mark & 0xff != 0x14 counter name choice_unapproved
NFT
SETUP
  native_bird_binary bird -p -c /tmp/bird.conf
  native_bird_binary birdc -s /tmp/bird.ctl configure
  wait_choice_alternate -4 yes
  wait_choice_alternate -6 yes

  jq '.schemaVersion="switchyard.compile-host-inventory.v5"' "$work/route-inventory.json" > "$work/choice-inventory.json"
  jq '.schemaVersion="switchyard.compile-host-capabilities.v5" |
    .nodes[0].egresses |= (map(.state="available") + map(
      .id="backup-exit" | .interface="fallback" | .routingContextId="table-102" |
      .mark=20 | .table=102 | .lookupPriority=120 | .terminalPriority=130 | .state="available" |
      if .gateway == "198.51.100.2" then .gateway="198.51.100.10" | .leaseId="alt-v4"
      else .gateway="2001:db8:3::2" | .leaseId="alt-v6" end))' "$work/route-capabilities.json" > "$work/choice-capabilities.json"
  jq '.rules[0].action.alternatives=["backup-exit"] |
    .rules += [(.rules[0] | .id="later-block" | .order=20 | .action={kind:"block"})]' "$work/route-intent.json" > "$work/choice-intent.json"
  for input in inventory capabilities intent; do mv "$work/choice-$input.json" "$work/route-$input.json"; done
}

wait_choice_alternate() {
  for attempt in $(seq 1 80); do
    if docker exec "$node" "$native_ip" "$1" route show table 102 2>/dev/null | grep -q 'default .*proto bird'; then
      [ "$2" = yes ] && return 0
    else
      [ "$2" = no ] && return 0
    fi
    sleep .1
  done
  printf 'the alternate BIRD export did not reach state %s %s\n' "$1" "$2" >&2
  return 1
}

exercise_routed_choice() {
  copy_routed_node_config
  stage_routed_signing_keys
  run_routed_apply node --sign-key /tmp/routed-signing.seed > "$work/choice-primary.json"
  probe_transport 0 udp4 '203.0.113.83:8443' 96
  probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96
  [ "$(routed_counter via_chosen)" -ge 2 ]
  [ "$(routed_counter choice_backup)" -eq 0 ]
  transfer_routed_receipt choice-primary
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-choice-primary

  publish_routed_native_bases choice-fallback
  reject_routed_preflight choice-fallback 'leased unavailable egress does not have an empty native route table'
  native_bird_binary birdc -s /tmp/bird.ctl disable target4
  native_bird_binary birdc -s /tmp/bird.ctl disable target6
  wait_routed_export -4 no
  wait_routed_export -6 no
  probe_transport 1 udp4 '203.0.113.83:8443' 96
  probe_transport 1 udp6 '[2001:db8:80::b]:8445' 96
  run_routed_preflight choice-fallback > "$work/choice-fallback-prepare.json"
  jq -e '.revision == 2 and .routes.pairCount == 2 and .routes.verifiedUnavailableEgresses == 2' "$work/choice-fallback-prepare.json" >/dev/null
  run_routed_apply choice-fallback --sign-key /tmp/routed-signing.seed > "$work/choice-backup.json"
  probe_transport 0 udp4 '203.0.113.83:8443' 96
  probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96
  [ "$(routed_counter choice_backup)" -ge 2 ]
  [ "$(routed_counter choice_unapproved)" -eq 0 ]
  transfer_routed_receipt choice-backup
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-choice-backup

  publish_routed_native_bases choice-blocked
  reject_routed_preflight choice-blocked 'leased unavailable egress does not have an empty native route table'
  native_bird_binary birdc -s /tmp/bird.ctl disable backup_target4
  native_bird_binary birdc -s /tmp/bird.ctl disable backup_target6
  wait_choice_alternate -4 no
  wait_choice_alternate -6 no
  run_routed_preflight choice-blocked > "$work/choice-blocked-prepare.json"
  jq -e '.revision == 3 and .routes.pairCount == 0 and .routes.verifiedUnavailableEgresses == 4' "$work/choice-blocked-prepare.json" >/dev/null
  run_routed_apply choice-blocked --sign-key /tmp/routed-signing.seed > "$work/choice-final.json"
  probe_transport 1 udp4 '203.0.113.83:8443' 96
  probe_transport 1 udp6 '[2001:db8:80::b]:8445' 96
  probe_transport 0 udp4 '203.0.113.83:8443' 96 '192.0.2.3'
  probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96 '2001:db8:1::3'
  [ "$(routed_counter choice_unapproved)" -eq 0 ]
  transfer_routed_receipt choice-final
  echo 'native dual-stack routes used the primary while available, the approved alternate only after physical BIRD withdrawal, and explicit blocking after both failed'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-choice-final
}
