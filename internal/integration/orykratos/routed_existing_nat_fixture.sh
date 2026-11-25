#!/bin/sh
# Sourced only in the isolated routing fixture. The chosen uplink namespace
# provides an existing lease and the destination is a separate namespace.

change_fixture_snat() {
  docker exec "$chosen" /tmp/native-toolkit/iptables-nft -t nat "$1" POSTROUTING \
    -o nat-out -s 192.0.2.2 -d 203.0.113.80 -j SNAT --to-source 198.19.0.1
}

prepare_routed_existing_nat() {
  docker exec "$node" "$native_ip" link add nat-out type veth peer name nat-in
  start_routed_peer nat-in
  nat_endpoint=$peer_container
  nat_pid=$(docker exec "$chosen" cat /tmp/netns-pid)
  case "$nat_pid" in *[!0-9]*|'') return 1 ;; esac
  [ "$(docker exec "$node" readlink "/proc/$nat_pid/ns/net")" = "$(docker exec "$chosen" readlink /proc/self/ns/net)" ]
  docker exec "$node" "$native_ip" link set nat-out netns "$nat_pid"
  docker exec "$chosen" "$native_ip" link set nat-out up
  docker exec "$chosen" "$native_ip" addr add 198.19.0.1/30 dev nat-out
  docker exec "$chosen" "$native_ip" addr del 203.0.113.80/32 dev lo
  docker exec "$chosen" "$native_ip" route add 203.0.113.80/32 via 198.19.0.2
  docker exec "$nat_endpoint" "$native_ip" addr add 198.19.0.2/30 dev nat-in
  docker exec "$nat_endpoint" "$native_ip" addr add 203.0.113.80/32 dev lo
  test "$(docker exec "$chosen" cat /proc/sys/net/ipv4/ip_forward)" = 1
  docker exec "$chosen" /tmp/native-toolkit/iptables-nft --version
  change_fixture_snat -A
  docker exec -i "$nat_endpoint" "$native_nft" -f - <<'NFT'
add table ip measured_nat_peer
add counter ip measured_nat_peer translated
add counter ip measured_nat_peer original
add chain ip measured_nat_peer receive { type filter hook prerouting priority filter; policy accept; }
add rule ip measured_nat_peer receive iifname "nat-in" ip saddr 198.19.0.1 tcp dport 443 counter name translated
add rule ip measured_nat_peer receive iifname "nat-in" ip saddr 192.0.2.2 tcp dport 443 counter name original
NFT
  for peer in "$sender" "$nat_endpoint" "$chosen"; do
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - routedprobe | docker cp - "$peer:/tmp"
  done
  start_transport_echo "$nat_endpoint" echo tcp4 '203.0.113.80:443'
  start_transport_echo "$chosen" echo udp6 '[2001:db8:80::1]:8443'
  docker exec "$chosen" "$native_ip" -4 -j route get 203.0.113.80 | jq -e '.[0].dev == "nat-out" and .[0].gateway == "198.19.0.2"'
  docker exec "$chosen" "$native_ip" -4 -j route get 192.0.2.2 | jq -e '.[0].dev == "peer_chosen" and .[0].gateway == "198.51.100.1"'
  docker exec "$nat_endpoint" "$native_ip" -4 -j route get 198.19.0.1 | jq -e '.[0].dev == "nat-in" and .[0].gateway == null'

  jq '.schemaVersion = "switchyard.compile-host-capabilities.v6" | .nodes[].egresses[].state = "available"' \
    "$work/route-capabilities.json" > "$work/nat-capabilities.json"
  jq '.schemaVersion = "switchyard.compile-host-inventory.v6" | .witnesses |= map(
    def address($ip): {first:$ip,last:$ip};
    def row($select;$packet;$protocol;$low;$high):
      {selection:$select,packets:{source:address($packet.source),destination:address($packet.destination),
       protocols:[$protocol],destinationPorts:{first:$low,last:$high}}};
    def selection($from;$to;$out):
      {stateId:$from,kind:"selected",nextStateId:$to,routeId:($from+"-route"),nextHopId:($from+"-next"),outgoingInterfaceId:$out,linkId:"nat-link"};
    .path as $p | $p.trace.forward.selections[0] as $first | $p.trace.return.selections[0] as $last |
    if $p.trace.family == "ipv6" then
      .regions = {forward:[row($first;$p.packetContexts[0];17;8443;8443)],
        return:[row($last;$p.packetContexts[1];17;0;65535)]}
    else
      "198.19.0.1" as $translated | "nat-existing-lease" as $lease |
      ($p.packetContexts[0] | .id="translated" | .source=$translated) as $out |
      ($p.packetContexts[1] | .id="reply-on-wire" | .destination=$translated) as $reply |
      selection("egress-in";"external-in";"nat-out") as $outLink |
      selection("reply-out";"nat-return";"nat-in") as $replyLink |
      ($last | .stateId="nat-return") as $returnToRouter |
      .path.packetContexts += [$out,$reply] |
      .path.natLeases = [{id:$lease,tenantId:"tenant-a",nodeId:"egress-host"}] |
      .path.trace.forward.goalStateId = "external-in" |
      .path.trace.forward.states += [($p.trace.forward.states[1] | .id="external-in" | .nodeId="external-endpoint" |
        .ingressInterfaceId="nat-in" | .packetContextId=$out.id)] |
      .path.trace.forward.selections += [$outLink] |
      .path.trace.return.states = [($p.trace.return.states[0] | .nodeId="external-endpoint" | .packetContextId=$reply.id),
        ($p.trace.return.states[0] | .id="nat-return" | .ingressInterfaceId="nat-out" | .packetContextId=$reply.id),
        $p.trace.return.states[1]] |
      .path.trace.return.selections = [$replyLink,$returnToRouter] |
      .path.forwardHops += [{selection:$outLink,receivingInterfaceId:"nat-in",link:"ip",selectedPrefix:"203.0.113.80/32",
        gateway:"198.19.0.2",connectedPrefix:"198.19.0.0/30",outgoingMtu:1500,incomingMtu:1500,natLeaseId:$lease}] |
      .path.returnHops = [{selection:$replyLink,receivingInterfaceId:"nat-out",link:"ip",selectedPrefix:"198.19.0.0/30",
        connectedPrefix:"198.19.0.0/30",outgoingMtu:1500,incomingMtu:1500},
        ($p.returnHops[0] | .selection=$returnToRouter | .natLeaseId=$lease)] |
      .regions = {forward:[row($first;$p.packetContexts[0];6;443;443),
        (row($outLink;$p.packetContexts[0];6;443;443) | .translation={leaseId:$lease,source:$translated})],
        return:[row($replyLink;$reply;6;0;65535),
          (row($returnToRouter;$reply;6;0;65535) | .translation={leaseId:$lease,destination:$p.packetContexts[0].source})]}
    end
  )' "$work/route-inventory.json" > "$work/nat-inventory.json"
  jq '.rules = [
    {id:"route-translated",order:10,match:{destinations:["203.0.113.80"],protocols:[6],destinationPorts:[{first:443,last:443}]},action:{kind:"route",egress:"chosen-exit"}},
    {id:"route-ipv6",order:20,match:{destinations:["2001:db8:80::1"],protocols:[17],destinationPorts:[{first:8443,last:8443}]},action:{kind:"route",egress:"chosen-exit"}}
  ]' "$work/route-intent.json" > "$work/nat-intent.json"
  for file in inventory capabilities intent; do mv "$work/nat-$file.json" "$work/route-$file.json"; done
}

nat_peer_counter() {
  docker exec "$nat_endpoint" "$native_nft" -j list counter ip measured_nat_peer "$1" |
    jq -er --arg name "$1" '.nftables[] | .counter | select(.name == $name) | .packets'
}

exercise_routed_existing_nat() {
  copy_routed_node_config
  run_routed_preflight node > "$work/nat-prepare.json"
  jq -e '.routes.pairCount == 2' "$work/nat-prepare.json" >/dev/null
  run_routed_apply node > "$work/nat-installed.json"
  jq -e '.targetRevision == 1 and (.classifierDigest|length) == 64' "$work/nat-installed.json" >/dev/null
  probe_transport 0 tcp4 '203.0.113.80:443' 96
  [ "$(nat_peer_counter translated)" -gt 0 ] && [ "$(nat_peer_counter original)" -eq 0 ]
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  probe_transport 1 udp4 '203.0.113.80:443' 96
  change_fixture_snat -D
  probe_transport 1 tcp4 '203.0.113.80:443' 96
  [ "$(nat_peer_counter original)" -gt 0 ]
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  change_fixture_snat -A
  before=$(nat_peer_counter translated)
  probe_transport 0 tcp4 '203.0.113.80:443' 96
  [ "$(nat_peer_counter translated)" -gt "$before" ]
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  printf 'endpoint packets with translated source=%s and original source during fault=%s\n' \
    "$(nat_peer_counter translated)" "$(nat_peer_counter original)"
  echo 'a shipped Linux install forwarded through actual downstream SNAT and its inverse; removing the lease rule broke fresh TCP and restoring it recovered without changing the independent IPv6 path'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-transport-done
}
