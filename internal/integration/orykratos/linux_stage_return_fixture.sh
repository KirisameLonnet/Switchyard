#!/bin/sh
# Sourced only after test_isolated.sh validates the network-none control fixture.

prepare_linux_stage_return() {
  prepare_routed_node
  if [ "${SWITCHYARD_LINUX_STAGE:-}" = activate-upgrade ]; then
    . "$root/internal/integration/orykratos/routed_transport_fixture.sh"
    . "$root/internal/integration/orykratos/linux_stage_upgrade_fixture.sh"
    prepare_linux_stage_upgrade
  fi
  docker exec "$node" mkdir -m 0700 /tmp/linux-stage-journal
  docker exec "$node" "$native_ip" -j -4 route get fibmatch 192.0.2.2 from 203.0.113.80 iif chosen > "$work/linux-return-v4.json"
  docker exec "$node" "$native_ip" -j -6 route get fibmatch 2001:db8:1::2 from 2001:db8:80::1 iif chosen > "$work/linux-return-v6.json"
  jq -e -n --slurpfile four "$work/linux-return-v4.json" --slurpfile six "$work/linux-return-v6.json" '
    def connected:
      .[] | select(.dev == "lan" and .gateway == null and ((.table // "main") == "main")) |
      {interface:.dev,prefix:.dst};
    {table:254,directRoutes:[($four[0] | connected), ($six[0] | connected)]} |
    select(.directRoutes | length == 2)' > "$work/linux-return-observation.json"
  jq -e --slurpfile route "$work/linux-return-observation.json" '
    .schemaVersion = "switchyard.compile-host-capabilities.v2" |
    .nodes[0].nodeId = "n1" | .nodes[0].namespaceId = "ns" |
    .nodes[0].return = $route[0]' "$work/route-capabilities.json" > "$work/linux-return-capabilities.json"
  jq -e '
    def host($address): {first:$address,last:$address};
    def row($selection;$packet;$first;$last): {
      selection:$selection, packets:{source:host($packet.source),destination:host($packet.destination),
        protocols:[17],destinationPorts:{first:$first,last:$last}}};
    .schemaVersion = "switchyard.compile-host-inventory.v2" |
    .ingress |= map(.nodeId = "n1" | .namespaceId = "ns") |
    .witnesses |= map(.namespaceId = "ns" |
      .path.trace.forward.states[0].nodeId = "n1" |
      .path.trace.return.states[1].nodeId = "n1" |
      .path as $path |
      .regions = {
        forward:[row($path.trace.forward.selections[0];$path.packetContexts[0];8443;8443)],
        return:[row($path.trace.return.selections[0];$path.packetContexts[1];0;65535)]
      })' "$work/route-inventory.json" > "$work/linux-return-inventory.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - \
    linux-return-capabilities.json linux-return-inventory.json | docker cp - "$ory:/tmp"
}

run_linux_stage_return() {
  stage_config=$1
  stage_key=$2
  shift 2
  case ${1:-} in
    discover) shift ;;
    *) set -- --permit /tmp/linux-stage-fixture/permit.json "$@" ;;
  esac
  docker exec "$node" /tmp/switchyard node-routed-prepare-return \
    --config "/tmp/linux-stage-fixture/$stage_config.json" \
    --sign-key "/tmp/linux-stage-fixture/$stage_key.seed" "$@"
}

reject_linux_stage_return() {
  expected_return_error=$1
  shift
  if run_linux_stage_return "$@" > "$work/linux-stage-output" 2> "$work/linux-stage-rejection" ||
    [ -s "$work/linux-stage-output" ] || ! grep -Fq "$expected_return_error" "$work/linux-stage-rejection"; then
    echo "the official node return command did not refuse $expected_return_error" >&2
    cat "$work/linux-stage-rejection" >&2
    return 1
  fi
}

run_linux_stage_egress() {
  stage_config=$1
  shift
  docker exec "$node" /tmp/switchyard node-routed-prepare-egress \
    --config "/tmp/linux-stage-fixture/$stage_config.json" --sign-key /tmp/linux-stage-fixture/signing.seed "$@"
}

exercise_linux_stage_return() {
  wait_published_node_marker linux-stage-request
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture | docker cp - "$node:/tmp"
  docker exec "$node" "$native_ip" -j route list table main > "$work/linux-stage-ipv4-before"
  docker exec "$node" "$native_ip" -j -6 route list table main > "$work/linux-stage-ipv6-before"

  reject_linux_stage_return 'route stage scope is not authorized' foreign signing
  reject_linux_stage_return 'installation receipt is invalid or stale' first foreign
  reject_linux_stage_return 'directly attached return path could not be verified' wrong-table signing
  docker exec "$node" "$native_ip" -4 route add 192.0.2.2/32 via 192.0.2.55 dev lan
  reject_linux_stage_return 'directly attached return path could not be verified' first signing
  docker exec "$node" "$native_ip" -4 route add blackhole 203.0.113.80/32 table 101
  if run_linux_stage_egress first > "$work/egress-rejected" 2> "$work/egress-error"; then
    echo 'the native Linux stage signed an egress routed into a blackhole' >&2
    return 1
  fi
  test ! -s "$work/egress-rejected"
  grep -q 'leased BIRD path could not be verified' "$work/egress-error"
  docker exec "$node" "$native_ip" -4 route del blackhole 203.0.113.80/32 table 101
  run_linux_stage_egress first > "$work/egress-receipt.json"
  run_linux_stage_egress second | cmp - "$work/egress-receipt.json"
  docker exec "$node" "$native_ip" -4 route del 192.0.2.2/32
  docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-return-*.json; test ! -e "$1"'

  run_linux_stage_return first signing discover > "$work/linux-stage-native-receipt.json"
  run_linux_stage_return second signing | cmp - "$work/linux-stage-native-receipt.json"
  transfer_routed_receipt linux-stage-native-receipt
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-receipt-ready
  wait_published_node_marker linux-stage-refresh

  docker exec "$node" "$native_ip" -6 route add 2001:db8:1::2/128 dev lan
  reject_linux_stage_return 'directly attached return path could not be verified' second signing --refresh
  docker exec "$node" "$native_ip" -6 route del 2001:db8:1::2/128
  run_linux_stage_return second signing --refresh > "$work/linux-stage-second-observation.json"
  run_linux_stage_return first signing discover --refresh > "$work/linux-stage-native-observation.json"
  run_linux_stage_egress second --refresh > "$work/egress-observation.json"
  transfer_routed_receipt linux-stage-second-observation
  transfer_routed_receipt linux-stage-native-observation

  docker exec "$node" "$native_ip" -j route list table main | cmp - "$work/linux-stage-ipv4-before"
  docker exec "$node" "$native_ip" -j -6 route list table main | cmp - "$work/linux-stage-ipv6-before"
  docker exec "$node" "$native_nft" -j list ruleset | cmp - "$work/routed-baseline"
  docker exec --user 10000 "$ory" touch /tmp/linux-stage-refresh-done
  echo 'real Linux returned identical signed preparation through both mTLS endpoints, rejected changed IPv4 gateway and IPv6 specificity, and refreshed after permit expiry without modifying native state'
  echo 'real Linux refused a forward blackhole and signed the repaired egress across both endpoints while the return route was still broken'
}
