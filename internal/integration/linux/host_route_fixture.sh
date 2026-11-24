#!/bin/sh
# Sourced only by the checked private BIRD network fixture.

write_route_witness() {
  jq -cn --arg af "$1" --arg source "$2" --arg dest "$3" --arg next "$4" --arg peerlocal "$5" \
    --arg transit "$6" --arg default "$7" --arg returnprefix "$8" --arg exact "$9" '
    def state($id; $node; $iif; $routing; $packet):
      {id:$id,tenantId:"tenant-a",family:$af,nodeId:$node,ingressInterfaceId:$iif,routingContextId:$routing,packetContextId:$packet};
    def selection($from; $to; $iif):
      {stateId:$from,kind:"selected",nextStateId:$to,routeId:($from+"-native-route"),nextHopId:($from+"-next"),outgoingInterfaceId:$iif,linkId:"chosen-link"};
    def direction($from; $to; $states; $selection):
      {startStateId:$from,goalStateId:$to,complete:true,
        snapshot:{sourceId:($from+"-kernel"),version:"test-v1",digest:("a"*64)},states:$states,selections:[$selection]};
    def hop($selection; $receive; $prefix; $gateway):
      {selection:$selection,receivingInterfaceId:$receive,link:"ip",selectedPrefix:$prefix,
        gateway:$gateway,connectedPrefix:$transit,outgoingMtu:1500,incomingMtu:1500};
    selection("lan-in";"egress-in";"chosen") as $out |
    selection("reply-out";"router-in";"peer_chosen") as $back |
    {subjectId:"managed",egressId:"chosen-exit",namespaceId:"test-router",
      path:{ingressSourceRange:$exact,
        trace:{tenantId:"tenant-a",family:$af,
          forward:direction("lan-in";"egress-in";[
            state("lan-in";"router";"lan";"table-101";"forward"),
            state("egress-in";"egress-host";"peer_chosen";"main";"forward")
          ];$out),
          return:direction("reply-out";"router-in";[
            state("reply-out";"egress-host";"lo";"main";"return"),
            state("router-in";"router";"chosen";"main";"return")
          ];$back)},
        packetContexts:[{id:"forward",source:$source,destination:$dest,length:1500},
          {id:"return",source:$dest,destination:$source,length:1500}],
        forwardHops:[hop($out;"peer_chosen";$default;$next)],
        returnHops:[hop($back;"chosen";$returnprefix;$peerlocal)]}}'
}

compile_fixture_plan() {
  "$work/switchyard" compile --tenant tenant-a --compiler-version isolated-host-v1 \
    --intent "$1" --intent-version v1 --inventory "$2" --inventory-version v1 \
    --capabilities "$3" --capabilities-version v1 --rule-sources "$work/route-sources.json" --rule-sources-version v1
}

write_host_route_compile_inputs() {
  jq -cn --arg pre "$1" --arg forward "$2" --arg nft "$3" '
    def egress($gateway;$lease): {id:"chosen-exit",leaseId:$lease,interface:"chosen",routingContextId:"table-101",
      gateway:$gateway,mark:18,mask:255,table:101,lookupPriority:100,terminalPriority:110};
    {schemaVersion:"switchyard.compile-host-capabilities.v1",nodes:[{
      nodeId:"router",namespaceId:"test-router",ownerTenant:"tenant-a",nftVersion:$nft,
      prerouting:{table:"route_fixture",chain:"managed_classification",leaseId:"classified",baseDigest:$pre},
      forwarding:{table:"route_fixture",chain:"managed_forwarding",leaseId:"guarded",baseDigest:$forward},
      egresses:[egress("198.51.100.2";"routed-v4"),egress("2001:db8:2::2";"routed-v6")]}]}' > "$work/route-capabilities.json"
  write_route_witness ipv4 192.0.2.2 203.0.113.80 198.51.100.2 198.51.100.1 198.51.100.0/30 0.0.0.0/0 192.0.2.0/24 192.0.2.2/32 > "$work/path4.json"
  write_route_witness ipv6 2001:db8:1::2 2001:db8:80::1 2001:db8:2::2 2001:db8:2::1 2001:db8:2::/64 ::/0 2001:db8:1::/64 2001:db8:1::2/128 > "$work/path6.json"
  jq -cn --slurpfile path4 "$work/path4.json" --slurpfile path6 "$work/path6.json" '
    {schemaVersion:"switchyard.compile-host-inventory.v1",complete:true,
      ingress:[
        {tenantId:"tenant-a",subjectId:"managed",nodeId:"router",namespaceId:"test-router",interface:"lan",sources:["192.0.2.2/32","2001:db8:1::2/128"]},
        {tenantId:"tenant-b",subjectId:"unrelated",nodeId:"router",namespaceId:"test-router",interface:"lan",sources:["192.0.2.3/32","2001:db8:1::3/128"]}],
      witnesses:[$path4[0],$path6[0]]}' > "$work/route-inventory.json"
  cat > "$work/route-intent.json" <<'EOF_INTENT'
{"schemaVersion":"switchyard.intent.v1","tenantId":"tenant-a","defaultAction":{"kind":"block"},"addressGroups":[],"rules":[{"id":"host-pair","order":10,"match":{"destinations":["203.0.113.80","2001:db8:80::1"]},"action":{"kind":"route","egress":"chosen-exit"}}]}
EOF_INTENT
  printf '%s\n' '{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}' > "$work/route-sources.json"
}

install_compiled_route_fixture() {
  nft -a -j list chain inet route_fixture pre | jq -er '[.nftables[] | .rule | select(. != null) | .handle] | .[1:3][]' > "$work/manual-classifiers"
  while read -r fixture_handle; do
    nft delete rule inet route_fixture pre handle "$fixture_handle"
  done < "$work/manual-classifiers"
  nft add chain inet route_fixture managed_classification
  nft add chain inet route_fixture managed_forwarding
  nft add rule inet route_fixture pre jump managed_classification
  nft insert rule inet route_fixture observed jump managed_forwarding
  class_base=$(nft -j list chain inet route_fixture managed_classification | sha256sum | cut -d ' ' -f 1)
  guard_base=$(nft -j list chain inet route_fixture managed_forwarding | sha256sum | cut -d ' ' -f 1)
  write_host_route_compile_inputs "$class_base" "$guard_base" "$(nft --version | awk '{print $2}')"
  for repetition in first second; do
    compile_fixture_plan "$work/route-intent.json" "$work/route-inventory.json" "$work/route-capabilities.json" > "$work/$repetition-plan.json"
  done
  cmp "$work/first-plan.json" "$work/second-plan.json"
  jq -e '.schemaVersion == "switchyard.linux-host-plan.v1" and (.planHash | length == 64) and
    (.nativePlans[0].program.routes | length == 2) and (.steps[-1].prerequisites | length == 3)' "$work/first-plan.json" >/dev/null ||
    { jq '{schemaVersion, planHash, steps, nativePlans: (.nativePlans | length)}' "$work/first-plan.json" >&2; return 1; }
  jq '.witnesses[1].path.trace.return.selections=[]' "$work/route-inventory.json" > "$work/missing-return.json"
  if compile_fixture_plan "$work/route-intent.json" "$work/missing-return.json" "$work/route-capabilities.json" > "$work/bad-plan.json" 2> "$work/compile-rejection"; then
    echo 'compiler accepted a missing IPv6 return path' >&2
    return 1
  fi
  [ ! -s "$work/bad-plan.json" ]
  grep -q 'unreachable-path' "$work/compile-rejection" || { cat "$work/compile-rejection" >&2; return 1; }
  jq '.rules[0].match.destinations[0]="203.0.113.0/24"' "$work/route-intent.json" > "$work/overwide.json"
  if compile_fixture_plan "$work/overwide.json" "$work/route-inventory.json" "$work/route-capabilities.json" > "$work/bad-plan.json" 2> "$work/compile-rejection"; then
    echo 'compiler expanded host proof to a destination range' >&2
    return 1
  fi
  [ ! -s "$work/bad-plan.json" ]
  grep -q 'unsupported-capability' "$work/compile-rejection" || { cat "$work/compile-rejection" >&2; return 1; }
  jq '.nodes += [.nodes[0] | .ownerTenant="tenant-b"]' "$work/route-capabilities.json" > "$work/overlapping-leases.json"
  if compile_fixture_plan "$work/route-intent.json" "$work/route-inventory.json" "$work/overlapping-leases.json" > "$work/bad-plan.json" 2> "$work/compile-rejection"; then
    echo 'routed compiler accepted an overlapping native lease' >&2
    return 1
  fi
  [ ! -s "$work/bad-plan.json" ]
  grep -q 'ownership-conflict' "$work/compile-rejection" || { cat "$work/compile-rejection" >&2; return 1; }
  jq '.rules |= [{id:"deny-v4",order:1,match:{destinations:["203.0.113.80"]},action:{kind:"block"}}]+.' \
    "$work/route-intent.json" > "$work/shadowed.json"
  jq '.witnesses=[.witnesses[1]]' "$work/route-inventory.json" > "$work/shadowed-inventory.json"
  compile_fixture_plan "$work/shadowed.json" "$work/shadowed-inventory.json" "$work/route-capabilities.json" > "$work/shadowed-plan.json"
  jq -e '.nativePlans[0].program.routes | (length == 1 and .[0].destination == "2001:db8:80::1")' "$work/shadowed-plan.json" >/dev/null
  [ "$(jq -r .planHash "$work/shadowed-plan.json")" != "$(jq -r .planHash "$work/first-plan.json")" ]
  jq -c '.nativePlans[0].forwardingNft' "$work/first-plan.json" > "$work/nft-guard.json"
  jq -c '.nativePlans[0].preroutingNft' "$work/first-plan.json" > "$work/nft-classifier.json"
  nft -j -c -f "$work/nft-guard.json"
  nft -j -c -f "$work/nft-classifier.json"
  nft -j -f "$work/nft-guard.json"
  nft -j -f "$work/nft-classifier.json"
  echo 'two actual compile processes agreed on the routed PlanHash and both native nftables batches'
}
