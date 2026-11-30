#!/bin/sh
# Sourced only in the existing network-none Linux/PF fixture.

exercise_mixed_native_takeover() {
  local handle pre_base guard_base
  wait_mixed_marker mixed-native-takeover-ready 400
  docker cp "$ory:/tmp/mixed-native-takeover-linux.tar" "$work/"
  tar -xf "$work/mixed-native-takeover-linux.tar" -C "$work/linux-stage-fixture"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - \
    linux-stage-fixture/takeover.json linux-stage-fixture/successor.json \
    linux-stage-fixture/restored-node.pem linux-stage-fixture/restored-node-key.pem linux-stage-fixture/old-permit.json | docker cp - "$node:/tmp"
  # A node with actual owned-rule drift must not install a handoff fence.
  docker exec "$node" "$native_nft" add rule inet route_fixture managed_classification ip daddr 192.0.2.254 counter comment recovery-native-drift
  if docker exec "$node" /tmp/switchyard node-routed-stage-takeover --config /tmp/linux-stage-fixture/takeover.json \
    --sign-key /tmp/linux-stage-fixture/signing.seed > "$work/mixed-native-drift.out" 2> "$work/mixed-native-drift.err"; then return 1; fi
  docker exec "$node" test ! -f /tmp/linux-stage-journal/route-authority-fence.json
  handle=$(docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_classification |
    jq -er '.nftables[].rule? | select(.comment=="recovery-native-drift") | .handle')
  docker exec "$node" "$native_nft" delete rule inet route_fixture managed_classification handle "$handle"
  for pass in first replay; do
    docker exec "$node" /tmp/switchyard node-routed-stage-takeover --config /tmp/linux-stage-fixture/takeover.json \
      --sign-key /tmp/linux-stage-fixture/signing.seed > "$work/mixed-native-takeover-linux-$pass.json"
  done
  cmp "$work/mixed-native-takeover-linux-first.json" "$work/mixed-native-takeover-linux-replay.json"
  cp "$work/mixed-native-takeover-linux-first.json" "$work/mixed-native-takeover-linux.json"
  transfer_routed_receipt mixed-native-takeover-linux
  touch "$work/pf-exchange/takeover-start"
  wait_mixed_marker mixed-native-authority-active 500
  docker exec "$node" /bin/sh -ec 'cp /tmp/linux-stage-fixture/successor.json /tmp/linux-stage-fixture/first.json'
  if docker exec "$node" /tmp/switchyard node-routed-activate-ingress --config /tmp/linux-stage-fixture/first.json \
    --permit /tmp/linux-stage-fixture/old-permit.json --sign-key /tmp/linux-stage-fixture/signing.seed \
    > "$work/mixed-old-permit.out" 2> "$work/mixed-old-permit.err"; then return 1; fi
  grep -F 'native route namespace has been fenced' "$work/mixed-old-permit.err"
  docker exec "$node" /tmp/switchyard node-routed-recover-activation --config /tmp/linux-stage-fixture/first.json \
    --sign-key /tmp/linux-stage-fixture/signing.seed | jq -e '.state=="idle"' >/dev/null
  touch "$work/pf-exchange/takeover-authority-active"
  for attempt in $(seq 1 350); do
    if [ -f "$work/pf-exchange/opnsense-takeover-active" ]; then break; fi
    kill -0 "$control_test"
    sleep .1
  done
  test -f "$work/pf-exchange/opnsense-takeover-active"
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  read_activation_chain managed_classification > "$work/mixed-recovered-classifier"
  read_activation_chain managed_forwarding > "$work/mixed-recovered-guard"
  pre_base=$(sha256sum "$work/mixed-recovered-classifier" | cut -d ' ' -f 1)
  guard_base=$(sha256sum "$work/mixed-recovered-guard" | cut -d ' ' -f 1)
  jq --arg pre "$pre_base" --arg guard "$guard_base" '.nodes[0].prerouting.baseDigest=$pre | .nodes[0].forwarding.baseDigest=$guard' \
    "$work/mixed-linux-capabilities.json" > "$work/mixed-upgrade-2-linux-capabilities.json"
  transfer_routed_receipt mixed-upgrade-2-linux-capabilities
  touch "$work/pf-exchange/upgrade-snapshot-2"
  wait_mixed_marker mixed-native-recovered-published 350
  wait_mixed_marker mixed-native-recovered-pending-checked 100
  touch "$work/pf-exchange/upgrade-start-2"
  start_mixed_linux_follower
  wait_mixed_marker mixed-native-recovered-confirmed 700
  stop_mixed_linux_follower
  if docker exec "$node" /tmp/switchyard node-routed-activate-ingress --config /tmp/linux-stage-fixture/first.json     --permit /tmp/linux-stage-fixture/old-permit.json --sign-key /tmp/linux-stage-fixture/signing.seed     > "$work/mixed-late-old-permit.out" 2> "$work/mixed-late-old-permit.err"; then return 1; fi
  grep -F 'native route namespace has been fenced' "$work/mixed-late-old-permit.err"
  for attempt in $(seq 1 200); do
    if [ -f "$work/pf-exchange/opnsense-retired-rejected" ]; then break; fi
    kill -0 "$control_test"
    sleep .1
  done
  test -f "$work/pf-exchange/opnsense-retired-rejected"
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
  mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081
  docker exec --user 10000 "$ory" touch /tmp/mixed-native-recovered-packets
}
