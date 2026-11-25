#!/bin/sh
# Sourced only from the isolated routed fixture. The second router has its own
# kernel network state, private journal, intent certificate and signing key.

prepare_routed_work() {
  first_node=$node
  first_sender=$sender
  first_exit=$chosen
  mv "$work/route-inventory.json" "$work/route-first-inventory.json"
  mv "$work/route-capabilities.json" "$work/route-first-capabilities.json"
  docker exec "$first_node" "$native_ip" link add work-control type veth peer name control
  start_routed_peer control --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    --sysctl net.ipv4.conf.all.rp_filter=0 --sysctl net.ipv4.conf.default.rp_filter=0
  second_node=$peer_container
  docker exec "$first_node" "$native_ip" addr add 198.18.254.1/30 dev work-control
  docker exec "$first_node" "$native_ip" link set work-control up
  docker exec "$second_node" "$native_ip" addr add 198.18.254.2/30 dev control
  docker exec "$second_node" "$native_ip" link set lo up
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - switchyard | docker cp - "$second_node:/tmp"
  node=$second_node
  configure_routed_node 'control lo' routed-second-scope
  second_sender=$sender
  second_exit=$chosen
  node=$first_node
  sender=$first_sender
  jq -cn --slurpfile primary "$work/route-first-inventory.json" --slurpfile other "$work/route-inventory.json" '
    ($other[0] | walk(if . == "router" then "router-foreign"
      elif . == "test-router" then "test-router-second"
      elif . == "egress-host" then "egress-host-second" else . end)) as $branch |
    $primary[0] | .ingress += $branch.ingress | .witnesses += $branch.witnesses
  ' > "$work/route-multi-inventory.json"
  jq -cn --slurpfile primary "$work/route-first-capabilities.json" --slurpfile other "$work/route-capabilities.json" '
    $primary[0] | .nodes += [$other[0].nodes[0] | .nodeId="router-foreign" | .namespaceId="test-router-second"]
  ' > "$work/route-multi-capabilities.json"
  mv "$work/route-multi-inventory.json" "$work/route-inventory.json"
  mv "$work/route-multi-capabilities.json" "$work/route-capabilities.json"
}

exercise_routed_work() {
  wait_published_node_marker routed-work-configured
  for work_stage in first second; do
    case "$work_stage" in
      first) node=$first_node; sender=$first_sender; key=routed-signing.seed; fixture=switchyard-routed-fixture ;;
      second) node=$second_node; sender=$second_sender; key=routed-foreign.seed; fixture=switchyard-routed-second ;;
    esac
    docker cp "$ory:/tmp/$fixture" "$work/"
    docker cp "$ory:/tmp/$key" "$work/$key"
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$fixture" "$key" | docker cp - "$node:/tmp"
    docker exec "$node" /tmp/switchyard node-routed-apply --config "/tmp/$fixture/node.json" --sign-key "/tmp/$key" \
      > "$work/routed-work-$work_stage.json"
    routed_ping "work-$work_stage-v4" 192.0.2.2 203.0.113.80 0
    routed_ping "work-$work_stage-v6" 2001:db8:1::2 2001:db8:80::1 0
    transfer_routed_receipt "routed-work-$work_stage"
    docker exec --user 10000 "$ory" touch "/tmp/routed-preflight-work-$work_stage"
    wait_published_node_marker "routed-work-verified-$work_stage"
  done
  node=$first_node
  sender=$first_sender
  echo 'each isolated router installed and forwarded real IPv4 and IPv6 with separate native state and keys'
}

sync_routed_console() {
  for browser_stage in awaiting partial confirmed superseded unknown; do
    wait_published_node_marker "console-entries-$browser_stage.json"
    docker exec --user 10000 "$ory" cat "/tmp/console-entries-$browser_stage.json" > "$work/bridge/.entries-$browser_stage.json"
    mv "$work/bridge/.entries-$browser_stage.json" "$work/bridge/entries-$browser_stage.json"
    for attempt in $(seq 1 180); do
      if [ -f "$work/bridge/verified-$browser_stage" ]; then break; fi
      if ! kill -0 "$control_test" 2>/dev/null; then break; fi
      sleep .1
    done
    [ -f "$work/bridge/verified-$browser_stage" ] || { echo "browser did not verify $browser_stage" >&2; return 1; }
    docker exec --user 10000 "$ory" touch "/tmp/routed-preflight-console-$browser_stage"
  done
}
