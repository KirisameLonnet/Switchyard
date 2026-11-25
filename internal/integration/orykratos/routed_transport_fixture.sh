#!/bin/sh
# Sourced inside the disposable native route fixture only.

prepare_routed_transport() {
  jq '.schemaVersion = "switchyard.compile-host-inventory.v2" | .witnesses |= map(
    def host($address): {first:$address,last:$address};
    def row($selection;$packet;$protocol;$first;$last): {
      selection:$selection, packets:{source:host($packet.source),destination:host($packet.destination),
        protocols:[$protocol],destinationPorts:{first:$first,last:$last}}};
    .path as $p |
    .regions = {
      forward: (if $p.trace.family == "ipv4" then
        [row($p.trace.forward.selections[0];$p.packetContexts[0];6;443;446),
         row($p.trace.forward.selections[0];$p.packetContexts[0];17;8443;8445)] else
        [row($p.trace.forward.selections[0];$p.packetContexts[0];17;8443;8445)] end),
      return: (if $p.trace.family == "ipv4" then
        [row($p.trace.return.selections[0];$p.packetContexts[1];6;0;65535),
         row($p.trace.return.selections[0];$p.packetContexts[1];17;0;65535)] else
        [row($p.trace.return.selections[0];$p.packetContexts[1];17;0;65535)] end)
    }
  )' "$work/route-inventory.json" > "$work/transport-inventory.json"
  jq '.schemaVersion = "switchyard.compile-host-capabilities.v2"' "$work/route-capabilities.json" > "$work/transport-capabilities.json"
  mv "$work/transport-inventory.json" "$work/route-inventory.json"
  mv "$work/transport-capabilities.json" "$work/route-capabilities.json"
  jq '.rules = [
    {id:"block-tcp-444",order:10,match:{destinations:["203.0.113.80"],protocols:[6],destinationPorts:[{first:444,last:444}]},action:{kind:"block"}},
    {id:"route-tcp",order:20,match:{destinations:["203.0.113.80"],protocols:[6],destinationPorts:[{first:443,last:446}]},action:{kind:"route",egress:"chosen-exit"}},
    {id:"route-udp",order:30,match:{destinations:["203.0.113.80","2001:db8:80::1"],protocols:[17],destinationPorts:[{first:8443,last:8445}]},action:{kind:"route",egress:"chosen-exit"}}
  ]' "$work/route-intent.json" > "$work/transport-intent.json"
  mv "$work/transport-intent.json" "$work/route-intent.json"
  for peer in "$sender" "$chosen" "$fallback"; do
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - routedprobe | docker cp - "$peer:/tmp"
  done
  for exit_peer in "$chosen" "$fallback"; do
    set -- echo udp4 "203.0.113.80:443" tcp6 "[2001:db8:80::1]:8443"
    for tcp_port in 442 443 444 445 446 447; do
      set -- "$@" tcp4 "203.0.113.80:$tcp_port"
    done
    for udp_port in 8443 8444 8445 8446; do
      set -- "$@" udp4 "203.0.113.80:$udp_port" udp6 "[2001:db8:80::1]:$udp_port"
    done
    start_transport_echo "$exit_peer" "$@"
  done
}

start_transport_echo() {
  # Keep readiness and transport replies separate. Each address reaches the
  # same echo implementation through either exit, so a wrong branch is tested.
  echo_peer=$1
  shift
  docker exec -d -e GOMAXPROCS=2 "$echo_peer" /bin/sh -ec 'exec /tmp/routedprobe "$@" > /tmp/echo-ready 2>&1' probe "$@"
  for attempt in $(seq 1 20); do
    if docker exec "$echo_peer" grep -qx ready /tmp/echo-ready 2>/dev/null; then return 0; fi
    sleep .1
  done
  docker exec "$echo_peer" cat /tmp/echo-ready >&2
  printf 'isolated echo did not start\n' >&2
  return 1
}

probe_transport() {
  case "$2" in *4) probe_source=192.0.2.2 ;; *6) probe_source=2001:db8:1::2 ;; esac
  probe_source=${5:-$probe_source}
  probe_code=0
  docker exec "$sender" /tmp/routedprobe roundtrip "$2" "$3" "$4" "$probe_source" > "$work/transport-probe.log" 2>&1 || probe_code=$?
  if [ "$1" -ne "$probe_code" ]; then
    printf 'isolated %s %s (%s bytes) expected exit %s got %s\n' "$2" "$3" "$4" "$1" "$probe_code" >&2
    cat "$work/transport-probe.log" >&2
    return 1
  fi
}

exercise_routed_transport() {
  copy_routed_node_config
  run_routed_preflight node > "$work/transport-prepare.json"
  jq -e '.routes.pairCount == 4' "$work/transport-prepare.json" >/dev/null

  # A later RPDB rule with an L4 selector could change return routing but
  # would be invisible to a single address-only FIB lookup.
  docker exec "$node" "$native_ip" -4 rule add priority 250 iif chosen ipproto tcp dport 443 table 254
  reject_routed_preflight node 'directly attached return path could not be verified'
  docker exec "$node" "$native_ip" -4 rule del priority 250
  if ! run_routed_apply node > "$work/transport-install.json"; then
    docker exec "$node" "$native_nft" -j list chain inet route_fixture managed_forwarding >&2
    return 1
  fi
  jq -e '.targetRevision == 1 and (.classifierDigest|length) == 64' "$work/transport-install.json" >/dev/null
  for port in 443 445 446; do probe_transport 0 tcp4 "203.0.113.80:$port" 96; done
  for port in 442 444 447; do probe_transport 1 tcp4 "203.0.113.80:$port" 96; done
  probe_transport 1 udp4 '203.0.113.80:443' 96
  probe_transport 0 udp4 '203.0.113.80:8443' 96
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  probe_transport 0 udp6 '[2001:db8:80::1]:8445' 96
  probe_transport 1 udp6 '[2001:db8:80::1]:8446' 96
  probe_transport 1 tcp6 '[2001:db8:80::1]:8443' 96
  routed_ping transport-unrecognized 192.0.2.2 203.0.113.80 1
  routed_ping transport-unrecognized-v6 2001:db8:1::2 2001:db8:80::1 1
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  echo 'installed native transport intervals enforced first match, true TCP/UDP ports, dual-stack default block, and return RPDB uncertainty'

  docker exec -i "$node" "$native_nft" -f - <<'NFT'
add counter inet route_fixture later_ipv4_fragments
add counter inet route_fixture later_ipv4_forwarded
add counter inet route_fixture later_ipv6_fragments
add counter inet route_fixture later_ipv6_forwarded
add chain inet route_fixture fragment_probe { type filter hook prerouting priority -300; policy accept; }
add rule inet route_fixture fragment_probe iifname "lan" ip saddr 192.0.2.2 ip frag-off & 8191 != 0 counter name later_ipv4_fragments
add rule inet route_fixture forward_guard iifname "lan" ip saddr 192.0.2.2 ip frag-off & 8191 != 0 counter name later_ipv4_forwarded
add rule inet route_fixture fragment_probe iifname "lan" ip6 saddr 2001:db8:1::2 frag frag-off != 0 counter name later_ipv6_fragments
add rule inet route_fixture forward_guard iifname "lan" ip6 saddr 2001:db8:1::2 frag frag-off != 0 counter name later_ipv6_forwarded
NFT
  docker exec "$sender" "$native_ip" link set lan-peer mtu 1280
  probe_transport 1 udp4 '203.0.113.80:8443' 1600
  [ "$(routed_counter later_ipv4_fragments)" -gt 0 ]
  [ "$(routed_counter later_ipv4_forwarded)" -eq 0 ]
  probe_transport 0 udp4 '203.0.113.80:8443' 96
  probe_transport 1 udp6 '[2001:db8:80::1]:8443' 1600
  [ "$(routed_counter later_ipv6_fragments)" -gt 0 ]
  [ "$(routed_counter later_ipv6_forwarded)" -eq 0 ]
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  echo 'actual IPv4 and IPv6 fragmentation reached native prerouting and non-initial fragments did not reach the egress'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-transport-done
}
