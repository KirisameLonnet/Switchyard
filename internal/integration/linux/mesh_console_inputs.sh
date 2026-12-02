#!/bin/sh
# Register only the operator's three native scopes, chains and empty pools.
set -eu
state=$1
peer() {
  scope=$1
  device=$2
  local=$(ip netns exec "$scope" wg show "$device" public-key | base64 --decode | sha256sum | cut -d' ' -f1)
  remote=$(ip netns exec "$scope" wg show "$device" peers | base64 --decode | sha256sum | cut -d' ' -f1)
  endpoint=$(ip netns exec "$scope" wg show "$device" endpoints | awk 'NF==2 {print $2}')
  allowed=$(ip netns exec "$scope" wg show "$device" allowed-ips | awk '{for (i=2;i<=NF;i++) print $i}' | jq -R 'select(length>0)' | jq -s 'sort')
  mtu=$(ip -n "$scope" -j link show "$device" | jq -er '.[0].mtu')
  jq -n --arg interface "$device" --arg local "$local" --arg remote "$remote" --arg endpoint "$endpoint" \
    --argjson mtu "$mtu" --argjson allowed "$allowed" '
    {interface:$interface,localPublicKeySha256:$local,peerPublicKeySha256:$remote,endpoint:$endpoint,mtu:$mtu,allowedIps:$allowed}'
}
pair() {
  local=$(peer "$1" "$2")
  remote=$(peer "$3" "$4")
  jq -n --arg interface "$2" --argjson local "$local" --argjson remote "$remote" '
     {interface:$interface,wireGuard:{local:$local,remote:$remote,routeProtocol:"static"}}'
}
pair a wgab b wgba >"$state/ab.json"
pair b wgbc c wgcb >"$state/bc.json"
jq -nc --slurpfile a "$state/node/a/capability.json" --slurpfile b "$state/node/b/capability.json" \
  --slurpfile c "$state/node/c/capability.json" --slurpfile ab "$state/ab.json" --slurpfile bc "$state/bc.json" \
  --slurpfile pool "$state/node/a/pool.json" '
 def pool($n;$links): {scope:($n|{nodeId,namespaceId}),pool:$pool[0],uplinks:$links};
 {schemaVersion:"switchyard.compile-mixed-capabilities.v3",
  linux:{schemaVersion:"switchyard.compile-host-capabilities.v7",nodes:[$a[0],$b[0],$c[0]]},opnsense:null,mesh:null,
  meshPools:[pool($a[0];[$ab[0]]),pool($b[0];[$bc[0],{interface:"wan",connectedPrefix:"198.18.10.0/30"}]),
   pool($c[0];[{interface:"tun0",connectedPrefix:"198.18.20.0/30"}])]}
 ' | tr -d '\n' >"$state/capabilities.json"
printf '%s' '{"schemaVersion":"switchyard.compile-mixed-inventory.v2","linux":{"schemaVersion":"switchyard.compile-host-inventory.v7","complete":true,"ingress":[],"witnesses":[]}}' >"$state/inventory.json"
printf '%s' '{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"tenant-a","sources":[]}' >"$state/sources.json"
snapshot() {
  content=$(base64 -w0 "$state/$1.json")
  digest=$(sha256sum "$state/$1.json" | cut -d' ' -f1)
  jq -n --arg kind "$1" --arg digest "$digest" --arg content "$content" '
   {Kind:$kind,Version:"mesh-lab-scope",Digest:$digest,Content:$content}'
}
umask 077
jq -n --argjson inventory "$(snapshot inventory)" --argjson capabilities "$(snapshot capabilities)" --argjson sources "$(snapshot sources)" '
 {tenantId:"tenant-a",resourceId:"policy",generation:1,inventory:$inventory,capabilities:$capabilities,sources:$sources}' >"$state/inputs.json"
