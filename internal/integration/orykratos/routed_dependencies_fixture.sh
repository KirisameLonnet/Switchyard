#!/bin/sh
# Extends the disposable two-node fixture with a real serial data path.

prepare_routed_dependencies() {
  downstream_pid=$(docker exec "$second_node" cat /tmp/netns-pid)
  case "$downstream_pid" in *[!0-9]*|'') echo 'invalid isolated downstream PID' >&2; return 1 ;; esac
  downstream_ns=$(docker exec "$second_node" readlink /proc/self/ns/net)
  test "$(docker exec "$first_exit" readlink "/proc/$downstream_pid/ns/net")" = "$downstream_ns"
  test "$(docker exec "$first_node" readlink /proc/self/ns/net)" != "$downstream_ns"
  upstream_mac=$(docker exec "$first_node" cat /sys/class/net/chosen/address)
  docker exec "$second_node" "$native_ip" -4 addr del 198.51.100.1/30 dev chosen
  docker exec "$second_node" "$native_ip" -6 addr del 2001:db8:2::1/64 dev chosen
  docker exec "$second_node" "$native_ip" addr add 198.51.101.1/30 dev chosen
  docker exec "$second_node" "$native_ip" -6 addr add 2001:db8:12::1/64 dev chosen nodad
  docker exec "$second_exit" "$native_ip" -4 addr del 198.51.100.2/30 dev peer_chosen
  docker exec "$second_exit" "$native_ip" -6 addr del 2001:db8:2::2/64 dev peer_chosen
  docker exec "$second_exit" "$native_ip" addr add 198.51.101.2/30 dev peer_chosen
  docker exec "$second_exit" "$native_ip" -6 addr add 2001:db8:12::2/64 dev peer_chosen nodad
  docker exec "$second_exit" "$native_ip" -4 route replace 192.0.2.0/24 via 198.51.101.1
  docker exec "$second_exit" "$native_ip" -6 route replace 2001:db8:1::/64 via 2001:db8:12::1

  docker exec "$first_exit" "$native_ip" link set peer_chosen netns "$downstream_pid"
  docker exec -i "$second_node" /bin/sh -se -- "$upstream_mac" <<'SETUP'
ip=/tmp/native-toolkit/ip
"$ip" link set peer_chosen name transit
"$ip" link set transit up
"$ip" -4 addr flush dev transit
"$ip" -6 addr flush dev transit scope global
"$ip" addr add 198.51.100.2/30 dev transit
"$ip" -6 addr add 2001:db8:2::2/64 dev transit nodad
"$ip" -4 route replace 192.0.2.2/32 dev transit scope link
"$ip" -6 route replace 2001:db8:1::2/128 dev transit
"$ip" -4 neigh replace 192.0.2.2 lladdr "$1" nud permanent dev transit
"$ip" -6 neigh replace 2001:db8:1::2 lladdr "$1" nud permanent dev transit
sed -e 's/198\.51\.100\.2/198.51.101.2/g' -e 's/2001:db8:2::2/2001:db8:12::2/g' /tmp/bird.conf > /tmp/bird-transit.conf
mv /tmp/bird-transit.conf /tmp/bird.conf
SETUP
  node=$second_node
  native_bird_binary bird -p -c /tmp/bird.conf
  native_bird_binary birdc -s /tmp/bird.ctl configure
  downstream_routes_ready=false
  for attempt in $(seq 1 40); do
    if docker exec "$node" "$native_ip" -4 route show table 101 | grep -Fq 'via 198.51.101.2' &&
       docker exec "$node" "$native_ip" -6 route show table 101 | grep -Fq 'via 2001:db8:12::2'; then
      downstream_routes_ready=true
      break
    fi
    sleep .1
  done
  [ "$downstream_routes_ready" = true ]
  node=$first_node
  docker exec -i "$second_node" "$native_nft" -f - <<'NFT'
add counter inet route_fixture serial_chosen
add counter inet route_fixture serial_fallback
add rule inet route_fixture forward_guard iifname "transit" oifname "chosen" meta mark & 0xff == 0x12 counter name serial_chosen
add rule inet route_fixture forward_guard iifname "transit" oifname "fallback" counter name serial_fallback
NFT

  # The existing plan base protects the upstream ingress while waiting. The
  # fallback peer still serves the destination and would answer on a leak.
  docker exec -i "$first_node" "$native_nft" -f - <<'NFT'
add rule inet route_fixture managed_forwarding iifname "lan" ip saddr 192.0.2.2 drop
add rule inet route_fixture managed_forwarding iifname "lan" ip6 saddr 2001:db8:1::2 drop
NFT
  upstream_guard=$(docker exec "$first_node" "$native_nft" -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)
  jq --arg upstream "$upstream_guard" '
    .nodes[0].forwarding.baseDigest=$upstream |
    .nodes[1].egresses[0].gateway="198.51.101.2" |
    .nodes[1].egresses[1].gateway="2001:db8:12::2"
  ' "$work/route-capabilities.json" > "$work/deps-capabilities.json"
  jq '
    def downstream:
      (.path.trace.family == "ipv4") as $v4 |
      .path.trace.forward.states[0].ingressInterfaceId = "transit" |
      .path.forwardHops[0].gateway=(if $v4 then "198.51.101.2" else "2001:db8:12::2" end) |
      .path.forwardHops[0].connectedPrefix=(if $v4 then "198.51.101.0/30" else "2001:db8:12::/64" end) |
      .path.returnHops[0].gateway=(if $v4 then "198.51.101.1" else "2001:db8:12::1" end) |
      .path.returnHops[0].connectedPrefix=.path.forwardHops[0].connectedPrefix;
    def upstream($down):
      .path.trace.forward.states[1].nodeId="router-foreign" |
      .path.trace.forward.states[1].ingressInterfaceId="transit" |
      .path.trace.forward.states[1].routingContextId="table-101" |
      .path.trace.forward.goalStateId="final-peer-in" |
      .path.trace.forward.states += [($down.path.trace.forward.states[1] | .id="final-peer-in")] |
      .path.forwardHops[0].receivingInterfaceId="transit" |
      .path.forwardHops += [($down.path.forwardHops[0] | .selection.stateId="egress-in" | .selection.nextStateId="final-peer-in")] |
      .path.trace.forward.selections = [.path.forwardHops[].selection] |
      .path.trace.return.states[0] = $down.path.trace.return.states[0] |
      .path.trace.return.states |= .[:1] + [($down.path.trace.return.states[1] | .id="transit-return-in")] + .[1:] |
      .path.returnHops[0] = ($down.path.returnHops[0] | .selection.nextStateId="transit-return-in") |
      .path.ingressSourceRange as $origin |
      .path.returnHops += [{
        selection:{stateId:"transit-return-in",kind:"selected",nextStateId:"router-in",
          routeId:"return-origin",nextHopId:"direct-neighbor",outgoingInterfaceId:"transit",linkId:"router-link"},
        receivingInterfaceId:"chosen",link:"ip",selectedPrefix:$origin,connectedPrefix:$origin,outgoingMtu:1500,incomingMtu:1500}] |
      .path.trace.return.selections = [.path.returnHops[].selection];
    (.witnesses[2:] | map(downstream)) as $outward |
    .witnesses = [(.witnesses[0]|upstream($outward[0])),(.witnesses[1]|upstream($outward[1]))] + $outward |
    .ingress |= map(if .nodeId=="router-foreign" then .interface="transit" else . end)
  ' "$work/route-inventory.json" > "$work/deps-inventory.json"
  mv "$work/deps-capabilities.json" "$work/route-capabilities.json"
  mv "$work/deps-inventory.json" "$work/route-inventory.json"
}

load_dependency_config() {
  deps_target=$1
  deps_fixture=$2
  deps_seed=$3
  rm -rf "$work/$deps_fixture"
  docker cp "$ory:/tmp/$deps_fixture" "$work/"
  docker cp "$ory:/tmp/$deps_seed" "$work/$deps_seed"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$deps_fixture" "$deps_seed" | docker cp - "$deps_target:/tmp"
}

apply_dependency_config() {
  docker exec "$1" /tmp/switchyard node-routed-apply --config "/tmp/$2/node.json" --sign-key "/tmp/$3" > "$work/$4.json"
  transfer_routed_receipt "$4"
  docker exec --user 10000 "$ory" touch "/tmp/routed-preflight-$4"
}

exercise_routed_dependencies() {
  wait_published_node_marker routed-deps-downstream
  load_dependency_config "$second_node" switchyard-routed-dep-first-backend routed-foreign.seed
  apply_dependency_config "$second_node" switchyard-routed-dep-first-backend routed-foreign.seed deps-backend-first

  wait_published_node_marker routed-deps-invalidated
  load_dependency_config "$first_node" switchyard-routed-dep-stale routed-signing.seed
  if docker exec "$first_node" /tmp/switchyard node-routed-apply --config /tmp/switchyard-routed-dep-stale/node.json \
      --sign-key /tmp/routed-signing.seed > "$work/deps-stale.log" 2>&1; then
    echo 'the revoked upstream dependency still allowed native activation' >&2
    return 1
  fi
  grep -q 'routed assignment is stale or not authorized' "$work/deps-stale.log"
  docker exec "$first_node" test ! -e /tmp/native-routed-journal/routed.json
  node=$first_node
  sender=$first_sender
  routed_ping deps-before-proof 192.0.2.2 203.0.113.80 1
  routed_ping deps-before-proof-v6 2001:db8:1::2 2001:db8:80::1 1
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-deps-stale-native

  load_dependency_config "$second_node" switchyard-routed-dep-renewed-backend routed-foreign.seed
  apply_dependency_config "$second_node" switchyard-routed-dep-renewed-backend routed-foreign.seed deps-backend-renewed
  wait_published_node_marker routed-deps-upstream
  load_dependency_config "$first_node" switchyard-routed-dep-renewed routed-signing.seed
  apply_dependency_config "$first_node" switchyard-routed-dep-renewed routed-signing.seed deps-upstream-final
  routed_ping deps-installed-v4 192.0.2.2 203.0.113.80 0
  routed_ping deps-installed-v6 2001:db8:1::2 2001:db8:80::1 0
  [ "$(routed_counter via_chosen)" -gt 0 ]
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  node=$second_node
  [ "$(routed_counter serial_chosen)" -gt 0 ]
  [ "$(routed_counter serial_fallback)" -eq 0 ]
  node=$first_node
  docker exec "$second_node" "$native_nft" -j list chain inet route_fixture managed_forwarding |
    jq -e '[.nftables[].rule? | select(.expr[]? | .match?.right == "transit")] | length >= 2' >/dev/null
  echo 'real IPv4 and IPv6 traversed both authorized routers in serial; unavailable prerequisite blocked the old upstream permit'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-deps-flow
}
