#!/bin/sh
# Sourced only by the disposable PF -> Linux -> exit fixture.
prepare_reverse_mixed_nodes() {
  prepare_formal_opnsense_node
  cp "$pf_fixture/mixed_work_opnsense_guest.sh" "$work/pf-iso/mixed-work.sh"
  cp "$pf_fixture/mixed_work_pf_guard_guest.sh" "$work/pf-iso/reverse-guard.sh"
  touch "$work/pf-iso/mixed-reverse"
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/ethernetlab" ./internal/integration/virtual/ethernetlab
  start_native_node routed
  configure_routed_node lo routed-native-scope
  docker exec -i "$node" /bin/sh -se <<'NETWORK'
ip=/tmp/native-toolkit/ip
for interface in lan chosen; do "$ip" -4 addr flush dev "$interface"; "$ip" -6 addr flush dev "$interface"; done
"$ip" addr add 198.51.100.1/29 dev lan
"$ip" addr add 198.51.100.3/29 dev lan
"$ip" -6 addr add 2001:db8:2::1/64 dev lan nodad
"$ip" -6 addr add 2001:db8:2::3/64 dev lan nodad
"$ip" addr add 203.0.113.65/28 dev chosen
"$ip" -6 addr add 2001:db8:300::65/64 dev chosen nodad
"$ip" route add 192.0.2.0/24 via 198.51.100.2 dev lan
"$ip" -6 route add 2001:db8:1::/64 via 2001:db8:2::2 dev lan
"$ip" route add blackhole 203.0.113.80/32
"$ip" -6 route add blackhole 2001:db8:80::1/128
for family in -4 -6; do
  "$ip" "$family" rule add priority 120 fwmark 0x13/0xff table 102
  "$ip" "$family" rule add priority 130 fwmark 0x13/0xff type unreachable
done
"$ip" route add table 102 default via 203.0.113.66 dev chosen
"$ip" -6 route add table 102 default via 2001:db8:300::66 dev chosen
/tmp/native-toolkit/nft add rule inet route_fixture pre ip saddr 192.0.2.3 meta mark set 0x13
/tmp/native-toolkit/nft add rule inet route_fixture pre ip6 saddr 2001:db8:1::3 meta mark set 0x13
sed -i 's/198.51.100.2/203.0.113.66/g; s/2001:db8:2::2/2001:db8:300::66/g' /tmp/bird.conf
mkdir -m 0700 /tmp/linux-stage-journal
NETWORK
  native_bird_binary birdc -s /tmp/bird.ctl configure
  wait_routed_export -4 yes
  wait_routed_export -6 yes
  # Four simultaneous Go session probes need their own bounded thread and
  # memory allowance; all peer network and capability isolation stays intact.
  start_routed_peer '' --pids-limit 96 --memory 128m
  mixed_sender=$peer_container
  docker exec "$mixed_sender" "$native_ip" link add client-lan type veth peer name wire-client
  for interface in client-lan wire-client; do docker exec "$mixed_sender" "$native_ip" link set "$interface" up; done
  for address in 192.0.2.2/24 192.0.2.3/24; do docker exec "$mixed_sender" "$native_ip" addr add "$address" dev client-lan; done
  for address in 2001:db8:1::2/64 2001:db8:1::3/64; do docker exec "$mixed_sender" "$native_ip" -6 addr add "$address" dev client-lan nodad; done
  docker exec "$mixed_sender" "$native_ip" route add default via 192.0.2.1
  docker exec "$mixed_sender" "$native_ip" -6 route add default via 2001:db8:1::1
  docker exec "$mixed_sender" "$native_ip" -6 neigh replace 2001:db8:1::1 lladdr 52:54:00:12:34:10 dev client-lan nud permanent
  docker exec "$mixed_sender" "$native_ip" -j link show dev client-lan | jq -er '.[0].address' > "$work/pf-iso/client-mac"
  docker exec "$node" "$native_ip" -j link show dev lan | jq -er '.[0].address' > "$work/pf-iso/linux-lan-mac"
  docker exec "$node" "$native_ip" -6 neigh replace 2001:db8:2::2 lladdr 52:54:00:12:34:11 dev lan nud permanent
  start_routed_peer peer_chosen
  mixed_exit=$peer_container
  for address in 203.0.113.66/28 203.0.113.80/32; do docker exec "$mixed_exit" "$native_ip" addr add "$address" dev peer_chosen; done
  docker exec "$mixed_exit" "$native_ip" -6 addr add 2001:db8:300::66/64 dev peer_chosen nodad
  docker exec "$mixed_exit" "$native_ip" link set lo up
  docker exec "$mixed_exit" "$native_ip" -6 addr add 2001:db8:80::1/128 dev lo nodad
  docker exec "$mixed_exit" "$native_ip" route add 192.0.2.0/24 via 203.0.113.65
  docker exec "$mixed_exit" "$native_ip" -6 route add 2001:db8:1::/64 via 2001:db8:300::65
  exit_mac=$(docker exec "$mixed_exit" "$native_ip" -j link show dev peer_chosen | jq -er '.[0].address')
  chosen_mac=$(docker exec "$node" "$native_ip" -j link show dev chosen | jq -er '.[0].address')
  docker exec "$node" "$native_ip" -6 neigh replace 2001:db8:300::66 lladdr "$exit_mac" dev chosen nud permanent
  docker exec "$mixed_exit" "$native_ip" -6 neigh replace 2001:db8:300::65 lladdr "$chosen_mac" dev peer_chosen nud permanent
  for interface in lan lan-peer chosen; do docker exec "$node" /tmp/native-toolkit/ethtool -K "$interface" tx off tso off gso off gro off; done
  for interface in client-lan wire-client; do docker exec "$mixed_sender" /tmp/native-toolkit/ethtool -K "$interface" tx off tso off gso off gro off; done
  docker exec "$mixed_exit" /tmp/native-toolkit/ethtool -K peer_chosen tx off tso off gso off gro off
  docker exec "$node" "$native_ip" -j -4 route get fibmatch 192.0.2.2 from 203.0.113.80 iif chosen > "$work/reverse-return4.json"
  docker exec "$node" "$native_ip" -j -6 route get fibmatch 2001:db8:1::2 from 2001:db8:80::1 iif chosen > "$work/reverse-return6.json"
  docker exec "$node" "$native_ip" -j -4 route show table main > "$work/reverse-routes4.json"
  docker exec "$node" "$native_ip" -j -6 route show table main > "$work/reverse-routes6.json"
  jq -ec --slurpfile four "$work/reverse-return4.json" --slurpfile six "$work/reverse-return6.json" \
    --slurpfile routes4 "$work/reverse-routes4.json" --slurpfile routes6 "$work/reverse-routes6.json" '
    def routed($routes): .[] | select(.dev == "lan" and .gateway != null and ((.table // "main") == "main")) |
      . as $selected | [$routes[] | select(.dev == $selected.dev and .gateway == null and .protocol == "kernel")] as $connected |
      {interface:.dev,prefix:.dst,gateway:.gateway,
       gatewayPrefix:($connected[] | select(.dst == (if $selected.gateway | contains(":") then "2001:db8:2::/64" else "198.51.100.0/29" end)) | .dst)};
    .schemaVersion = "switchyard.compile-host-capabilities.v2" |
    .nodes[0] |= (.nodeId = "n1" | .namespaceId = "ns" |
      .egresses |= map(.gateway = (if .gateway | contains(":") then "2001:db8:300::66" else "203.0.113.66" end)) |
      .return = {table:254,routingContextId:"table-254",directRoutes:[],routedRoutes:[($four[0] | routed($routes4[0])),($six[0] | routed($routes6[0]))]}) |
    select(.nodes[0].return.routedRoutes | length == 2)' "$work/route-capabilities.json" > "$work/mixed-linux-capabilities.json" || {
      cat "$work/reverse-return4.json" "$work/reverse-return6.json" "$work/reverse-routes4.json" "$work/reverse-routes6.json" >&2
      return 1
    }
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - mixed-linux-capabilities.json | docker cp - "$ory:/tmp"
  for peer in "$mixed_sender" "$mixed_exit"; do tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - ethernetlab | docker cp - "$peer:/tmp"; done
  docker exec -d "$mixed_exit" /tmp/ethernetlab serve 203.0.113.80:18081 203.0.113.80:18082 '[2001:db8:80::1]:18081' '[2001:db8:80::1]:18082'
}

exercise_reverse_mixed_fault() {
  local family source target expected session_jobs='' index=0 handle session_job
  # Keep one managed and one independent TCP connection per address family.
  for family in four six; do
    for expected in drop allow; do
      index=$((index + 1))
      if [ "$family" = four ]; then
        source=192.0.2.2; target=203.0.113.80:18081
        if [ "$expected" = allow ]; then source=192.0.2.3; fi
      else
        source=2001:db8:1::2; target='[2001:db8:80::1]:18081'
        if [ "$expected" = allow ]; then source=2001:db8:1::3; fi
      fi
      docker exec -e GOMAXPROCS=2 "$mixed_sender" /tmp/ethernetlab session "$source" "$target" /tmp/reverse-session-after "/tmp/reverse-session-$index" "$expected" &
      session_jobs="$session_jobs $!"
    done
  done
  for index in 1 2 3 4; do
    for attempt in $(seq 1 40); do
      if docker exec "$mixed_sender" test -f "/tmp/reverse-session-$index"; then break; fi
      sleep .1
    done
    docker exec "$mixed_sender" test -f "/tmp/reverse-session-$index"
  done
  wait_mixed_marker mixed-authority-offline 350
  touch "$work/pf-exchange/check-offline"
  wait_mixed_marker mixed-authority-offline-checked 200
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  wait_mixed_marker mixed-authority-outage-complete 200
  # An operator edits only this disposable namespace. Insertion before the
  # installed pass rules changes actual forwarding and the owned-chain hash.
  docker exec "$node" "$native_nft" insert rule inet route_fixture managed_forwarding ip saddr 192.0.2.2 drop comment '"fixture:foreign-v4"'
  docker exec "$node" "$native_nft" insert rule inet route_fixture managed_forwarding ip6 saddr 2001:db8:1::2 drop comment '"fixture:foreign-v6"'
  docker exec --user 10000 "$ory" touch /tmp/mixed-confirmed-gateway-edited
  wait_mixed_marker mixed-confirmed-conflict-checked 300
  wait_mixed_marker mixed-upstream-held 300
  touch "$work/pf-exchange/check-held"
  wait_mixed_marker mixed-pf-native-held 200
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081
  docker exec "$node" "$native_nft" -j -a list chain inet route_fixture managed_forwarding > "$work/reverse-foreign-rules.json"
  for comment in fixture:foreign-v4 fixture:foreign-v6; do
    handle=$(jq -er --arg comment "$comment" '[.nftables[].rule? | select(.comment == $comment) | .handle] | if length == 1 then .[0] else error("missing exact foreign handle") end' "$work/reverse-foreign-rules.json")
    docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$handle"
  done
  docker exec --user 10000 "$ory" touch /tmp/mixed-confirmed-gateway-restored
  wait_mixed_marker mixed-pf-recovered 300
  # With Linux repaired, PF alone must keep both existing managed sessions and
  # new connections closed; unrelated established sessions must continue.
  docker exec "$mixed_sender" touch /tmp/reverse-session-after
  for session_job in $session_jobs; do wait "$session_job"; done
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
  touch "$work/pf-exchange/resume-guard"
  wait_mixed_marker mixed-confirmed-restoration-checked 300
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
}
