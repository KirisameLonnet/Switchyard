#!/bin/sh
# Sourced inside the disposable routed range fixture.

prepare_routed_source_range() {
  prepare_routed_range
  jq '.schemaVersion = "switchyard.compile-host-inventory.v4" |
    .ingress[0].sources = ["192.0.2.32/27", "2001:db8:1::20/123"] |
    .witnesses |= map(
      (if .path.trace.family == "ipv4" then
        {prefix:"192.0.2.32/27", first:"192.0.2.40", last:"192.0.2.47"}
      else {prefix:"2001:db8:1::20/123", first:"2001:db8:1::28", last:"2001:db8:1::2f"} end) as $owned |
      .sources = ($owned | {first,last}) |
      .sources as $sources |
      .path.ingressSourceRange = $owned.prefix |
      .path.packetContexts[0].source = $sources.first |
      .path.packetContexts[1].destination = $sources.first |
      .regions.forward[].packets.source = $sources |
      .regions.return[].packets.destination = $sources)' "$work/route-inventory.json" > "$work/source-inventory.json"
  jq '.schemaVersion = "switchyard.compile-host-capabilities.v4"' "$work/route-capabilities.json" > "$work/source-capabilities.json"
  jq '.rules[0].match.sources = ["192.0.2.40/29", "2001:db8:1::28/125"]' "$work/route-intent.json" > "$work/source-intent.json"
  for input in inventory capabilities intent; do mv "$work/source-$input.json" "$work/route-$input.json"; done
  for source4 in 40 43 47 48; do docker exec "$sender" "$native_ip" -4 addr add "192.0.2.$source4/24" dev lan-peer; done
  for source6 in 28 2b 2f 30; do docker exec "$sender" "$native_ip" -6 addr add "2001:db8:1::$source6/64" dev lan-peer nodad; done
  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add counter inet route_fixture interval_chosen
add counter inet route_fixture interval_leaks
add rule inet route_fixture forward_guard oifname "chosen" ip saddr 192.0.2.32/27 meta mark 0x1012 counter name interval_chosen
add rule inet route_fixture forward_guard oifname "chosen" ip6 saddr 2001:db8:1::20/123 meta mark 0x1012 counter name interval_chosen
add rule inet route_fixture forward_guard oifname "fallback" ip saddr 192.0.2.32/27 counter name interval_leaks
add rule inet route_fixture forward_guard oifname "fallback" ip6 saddr 2001:db8:1::20/123 counter name interval_leaks
NFT
}

exercise_routed_source_range() {
  copy_routed_node_config
  run_routed_preflight node > "$work/source-prepare.json"
  jq -e '.routes.pairCount == 2' "$work/source-prepare.json" >/dev/null
  docker exec "$node" "$native_ip" -4 route add blackhole 192.0.2.43/32
  for source4 in 40 47; do
    docker exec "$node" "$native_ip" -4 route get fibmatch "192.0.2.$source4" from 203.0.113.83 iif chosen | grep -Fq 'dev lan'
  done
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -4 route del blackhole 192.0.2.43/32
  docker exec "$node" "$native_ip" -6 route add prohibit 2001:db8:1::2b/128
  for source6 in 28 2f; do
    docker exec "$node" "$native_ip" -6 route get fibmatch "2001:db8:1::$source6" from 2001:db8:80::b iif chosen | grep -Fq 'dev lan'
  done
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -6 route del prohibit 2001:db8:1::2b/128
  echo 'both native return tables rejected interior source exceptions while the interval endpoints retained direct return'

  if ! run_routed_apply node > "$work/source-install.json"; then
    docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding >&2
    return 1
  fi
  jq -e '.targetRevision == 1 and (.classifierDigest|length) == 64' "$work/source-install.json" >/dev/null
  for source4 in 40 43 47; do probe_transport 0 udp4 '203.0.113.83:8443' 96 "192.0.2.$source4"; done
  for source6 in 28 2b 2f; do probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96 "2001:db8:1::$source6"; done
  probe_transport 0 udp4 '203.0.113.87:8445' 96 '192.0.2.40'
  probe_transport 0 udp6 '[2001:db8:80::8]:8443' 96 '2001:db8:1::2f'
  probe_transport 1 udp4 '203.0.113.83:8443' 96 '192.0.2.48'
  probe_transport 1 udp6 '[2001:db8:80::b]:8445' 96 '2001:db8:1::30'
  probe_transport 1 udp4 '203.0.113.88:8443' 96 '192.0.2.43'
  probe_transport 1 udp6 '[2001:db8:80::10]:8445' 96 '2001:db8:1::2b'
  probe_transport 0 udp4 '203.0.113.83:8443' 96 '192.0.2.3'
  probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96 '2001:db8:1::3'
  [ "$(routed_counter interval_chosen)" -ge 8 ]
  [ "$(routed_counter via_fallback)" -ge 2 ]
  [ "$(routed_counter interval_leaks)" -eq 0 ]
  echo 'native dual-stack classification admitted both source bounds and interior to the chosen destination ranges, blocked the remainder of each managed prefix, and preserved other sources'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-transport-done
}
