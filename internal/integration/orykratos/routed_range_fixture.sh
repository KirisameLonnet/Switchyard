#!/bin/sh
# Sourced inside the disposable native routed fixture.

prepare_routed_range() {
  jq '.schemaVersion = "switchyard.compile-host-inventory.v3" | .witnesses |= map(
    def host($address): {first:$address,last:$address};
    def region($selection;$source;$destination;$first;$last): {
      selection:$selection, packets:{source:$source,destination:$destination,
        protocols:[17],destinationPorts:{first:$first,last:$last}}};
    .destinations = (if .path.trace.family == "ipv4" then
      {first:"203.0.113.80",last:"203.0.113.87"} else {first:"2001:db8:80::8",last:"2001:db8:80::f"} end) |
    .path.packetContexts[0].destination = .destinations.first |
    .path.packetContexts[1].source = .destinations.first |
    .path as $p | .destinations as $range | host($p.packetContexts[0].source) as $source |
    .regions = {
      forward:[region($p.trace.forward.selections[0];$source;$range;8443;8445)],
      return:[region($p.trace.return.selections[0];$range;$source;0;65535)]
    })' "$work/route-inventory.json" > "$work/range-inventory.json"
  jq '.schemaVersion = "switchyard.compile-host-capabilities.v3"' "$work/route-capabilities.json" > "$work/range-capabilities.json"
  jq '.rules = [{id:"udp-networks",order:10,match:{destinations:["203.0.113.80/29","2001:db8:80::8/125"],
    protocols:[17],destinationPorts:[{first:8443,last:8445}]},action:{kind:"route",egress:"chosen-exit"}}]' \
    "$work/route-intent.json" > "$work/range-intent.json"
  for input in inventory capabilities intent; do mv "$work/range-$input.json" "$work/route-$input.json"; done
  for peer in "$sender" "$chosen" "$fallback"; do
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - routedprobe | docker cp - "$peer:/tmp"
  done
  for range_peer in "$chosen" "$fallback"; do
    set -- echo
    for endpoint4 in 80 83 87 88; do
      if [ "$endpoint4" != 80 ]; then
        docker exec "$range_peer" "$native_ip" -4 addr add "203.0.113.$endpoint4/32" dev lo
      fi
      set -- "$@" udp4 "203.0.113.$endpoint4:8443" udp4 "203.0.113.$endpoint4:8445"
    done
    for endpoint6 in 8 b f 10; do
      docker exec "$range_peer" "$native_ip" -6 addr add "2001:db8:80::$endpoint6/128" dev lo nodad
      set -- "$@" udp6 "[2001:db8:80::$endpoint6]:8443" udp6 "[2001:db8:80::$endpoint6]:8445"
    done
    start_transport_echo "$range_peer" "$@" tcp4 '203.0.113.83:8443' tcp6 '[2001:db8:80::b]:8443' \
      udp4 '203.0.113.83:8446' udp6 '[2001:db8:80::b]:8446'
  done
}

exercise_routed_range() {
  copy_routed_node_config
  if ! run_routed_preflight node > "$work/range-prepare.json"; then
    docker exec "$node" "$native_ip" -4 route show table all >&2
    docker exec "$node" "$native_ip" -6 route show table all >&2
    return 1
  fi
  jq -e '.routes.pairCount == 2' "$work/range-prepare.json" >/dev/null

  docker exec "$node" "$native_ip" -4 route add blackhole 203.0.113.83/32 table 101
  reject_routed_preflight node 'leased BIRD path does not cover the destination range'
  docker exec "$node" "$native_ip" -4 route del blackhole 203.0.113.83/32 table 101
  docker exec "$node" "$native_ip" -6 route add prohibit 2001:db8:80::b/128 table 101
  reject_routed_preflight node 'leased BIRD path does not cover the destination range'
  docker exec "$node" "$native_ip" -6 route del prohibit 2001:db8:80::b/128 table 101

  # Only responses originating at the interior address would match either
  # divergent return. The exact boundary FIB requests still work.
  docker exec "$node" "$native_ip" -4 rule add from 203.0.113.83/32 priority 250 table 200
  docker exec "$node" "$native_ip" -4 route add blackhole 192.0.2.2/32 table 200
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -4 rule del priority 250
  docker exec "$node" "$native_ip" -4 route del blackhole 192.0.2.2/32 table 200
  docker exec "$node" "$native_ip" -6 route add 2001:db8:1::2/128 from 2001:db8:80::b/128 via 2001:db8:3::2 dev fallback
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -6 route del 2001:db8:1::2/128 from 2001:db8:80::b/128 via 2001:db8:3::2 dev fallback
  echo 'ranged preflight rejected interior native IPv4 and IPv6 forward exceptions and source-dependent return paths'

  if ! run_routed_apply node > "$work/range-install.json"; then
    docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding >&2
    return 1
  fi
  jq -e '.targetRevision == 1 and (.classifierDigest|length) == 64' "$work/range-install.json" >/dev/null
  for endpoint4 in 80 83 87; do probe_transport 0 udp4 "203.0.113.$endpoint4:8443" 96; done
  for endpoint6 in 8 b f; do probe_transport 0 udp6 "[2001:db8:80::$endpoint6]:8445" 96; done
  docker exec "$sender" /tmp/routedprobe roundtrip udp4 '203.0.113.88:8443' 96 192.0.2.3
  docker exec "$sender" /tmp/routedprobe roundtrip udp6 '[2001:db8:80::10]:8445' 96 2001:db8:1::3
  probe_transport 1 udp4 '203.0.113.88:8443' 96
  probe_transport 1 udp6 '[2001:db8:80::10]:8445' 96
  probe_transport 1 tcp4 '203.0.113.83:8443' 96
  probe_transport 1 tcp6 '[2001:db8:80::b]:8443' 96
  probe_transport 1 udp4 '203.0.113.83:8446' 96
  probe_transport 1 udp6 '[2001:db8:80::b]:8446' 96
  [ "$(routed_counter via_chosen)" -ge 6 ]
  [ "$(routed_counter via_fallback)" -ge 2 ]
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  echo 'native installed IPv4 and IPv6 destination intervals admitted both bounds and interior, rejected live outside targets and wrong transport, and left other sources active'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-transport-done
}
