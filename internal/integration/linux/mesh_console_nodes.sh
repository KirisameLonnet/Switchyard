#!/bin/sh
# Run inside the dedicated mesh fixture's user and mount namespaces.
set -eu
state=$1
bridge=$(cat "$state/bridge-path")
children=''
trap 'test -z "$children" || kill $children 2>/dev/null || :' EXIT HUP INT TERM
chmod 0700 "$state/node"
for scope in a b c; do
  node="$state/node/$scope"
  for service in inventory work intent recovery; do
    port=$(jq -er --arg service "$service" '.[$service] | split(":")[1] | tonumber' "$state/node/ports.json")
    ip netns exec "$scope" socat -T 35 "TCP4-LISTEN:$port,bind=127.0.0.1,reuseaddr,fork,max-children=8" \
      "UNIX-CONNECT:$bridge/$service.sock" >>"$node/relay-$service.log" 2>&1 &
    children="$children $!"
  done
  if [ "$scope" = c ]; then
    ip netns exec c socat -T 35 "TCP4-LISTEN:8443,bind=127.0.0.1,reuseaddr,fork,max-children=4" \
      "UNIX-CONNECT:$bridge/control.sock" >>"$node/relay-control.log" 2>&1 &
    children="$children $!"
  fi
  if ! ip netns exec "$scope" nft list table inet owned_mesh >/dev/null 2>&1; then
    ip netns exec "$scope" nft -f - <<'NFT'
table inet owned_mesh {
  chain preroute {
    type filter hook prerouting priority -150; policy accept;
    jump classify
  }
  chain forward {
    type filter hook forward priority -5; policy accept;
    jump protect
  }
  chain classify { comment "switchyard:mesh-prerouting"; }
  chain protect { comment "switchyard:mesh-forwarding"; }
}
NFT
  fi
  ip netns exec "$scope" stat -Lc '%d %i' /proc/self/ns/net >"$node/ns"
  read -r device inode <"$node/ns"
  mkdir -p -m 0700 "$node/stages" "$node/inventory"
  jq -n '{tableFirst:50000,priorityFirst:10000,markMask:3840,slots:8}' >"$node/pool.json"
  nftVersion=$(ip netns exec "$scope" nft --version | cut -d' ' -f2)
  pre=$(ip netns exec "$scope" nft -j list chain inet owned_mesh classify | sha256sum | cut -d' ' -f1)
  fwd=$(ip netns exec "$scope" nft -j list chain inet owned_mesh protect | sha256sum | cut -d' ' -f1)
  jq -n --slurpfile scope "$node/scope.json" --arg nftVersion "$nftVersion" --arg pre "$pre" --arg fwd "$fwd" '
   $scope[0]|{nodeId,namespaceId,ownerTenant:.tenantId,nftVersion:$nftVersion,
    prerouting:{table:"owned_mesh",chain:"classify",leaseId:"mesh-prerouting",baseDigest:$pre},
    forwarding:{table:"owned_mesh",chain:"protect",leaseId:"mesh-forwarding",baseDigest:$fwd},egresses:[]}' >"$node/capability.json"
  jq --arg original /tmp/mesh-console-fixture --arg nodeDir "$state/node" '
    (.etcd | .clientCertFile,.clientKeyFile) |= sub($original;$nodeDir) |
    (.recoveryAuthority.etcd | .clientCertFile,.clientKeyFile) |= sub($original;$nodeDir)' "$state/node/node-authority.json" >"$node/authority.json"
  jq -n --argjson dev "$device" --argjson ino "$inode" --slurpfile pool "$node/pool.json" \
    --slurpfile authority "$node/authority.json" --slurpfile scope "$node/scope.json" \
    --slurpfile ports "$state/node/ports.json" --rawfile pem "$state/server.pem" --arg path "$node" '
   def lease($id;$chain;$hook;$prio):
     $scope[0]+{namespaceDevice:$dev,namespaceInode:$ino,table:"owned_mesh",chain:$chain,hookChain:$hook,hookPriority:$prio,leaseId:$id};
   {authority:$authority[0],scope:$scope[0],journalDirectory:($path+"/stages"),nftPath:"/usr/bin/nft",returnTable:254,
    meshRoutePool:$pool[0],leases:{prerouting:lease("mesh-prerouting";"classify";"preroute";-150),
    forwarding:lease("mesh-forwarding";"protect";"forward";-5)},
    receiver:{address:$ports[0].work,caPem:$pem,clientCertFile:($path+"/machine.pem"),clientKeyFile:($path+"/machine-key.pem")}}' >"$node/stage.json"

  case "$scope" in
    a) probes='[["192.0.2.42","203.0.113.80","lanx"],["203.0.113.80","192.0.2.42","wgab"],["192.0.2.58","203.0.113.90","lany"],["203.0.113.90","192.0.2.58","wgab"]]'
       clients='["lanx","lany"]' ;;
    b) probes='[["192.0.2.42","203.0.113.80","wgba"],["203.0.113.80","192.0.2.42","wan"],["192.0.2.58","203.0.113.90","wgba"],["203.0.113.90","192.0.2.58","wgbc"]]'
       clients='[]' ;;
    c) probes='[["192.0.2.58","203.0.113.90","wgcb"],["203.0.113.90","192.0.2.58","tun0"]]'
       clients='[]' ;;
  esac
  if [ "$scope" = c ]; then
    mkdir -m 0700 "$node/enrolled"
    jq --argjson probes "$probes" 'del(.authority,.scope,.receiver) +
      {forwardingProbes:($probes|map({source:.[0],destination:.[1],ingress:.[2]}))}' \
      "$node/stage.json" >"$node/enrolled/route-executor.json"
    chmod 0600 "$node/enrolled/route-executor.json"
    rm -- "$node/stage.json" "$node/authority.json"
    enroll=$(cat "$node/enrollment.id")
    ip netns exec c "$state/switchyard" node-enroll --controller https://127.0.0.1:8443 --tenant tenant-a \
      --enrollment "$enroll" --platform linux --state-dir "$node/enrolled" --ca-file "$state/server.pem" \
      <"$node/enrollment.token" >"$node/last.json" 2>"$node/last.err" || {
        rm -f -- "$node/enrollment.token"
        cat "$node/last.err" >&2
        exit 1
      }
    rm -- "$node/enrollment.token"
    ip netns exec c "$state/switchyard" node-enrollment-agent --state-dir "$node/enrolled" >"$node/stages.log" 2>&1 &
    children="$children $!"
    continue
  fi
  jq -n --argjson dev "$device" --argjson ino "$inode" --slurpfile pool "$node/pool.json" \
    --slurpfile authority "$node/authority.json" --slurpfile scope "$node/scope.json" \
    --slurpfile ports "$state/node/ports.json" --rawfile pem "$node/server.pem" --arg path "$node" \
    --argjson probes "$probes" --argjson clients "$clients" '
   {authority:$authority[0],scope:($scope[0]+{ingressPointId:"native"}),sourceKey:"native",journalDirectory:($path+"/inventory"),
    receiver:{address:$ports[0].inventory,caPem:$pem,clientCertFile:($path+"/machine.pem"),clientKeyFile:($path+"/machine-key.pem")},
    collector:{namespaceDevice:$dev,namespaceInode:$ino,clientInterfaces:$clients,
      forwardingProbes:($probes|map({source:.[0],destination:.[1],ingress:.[2]})),
      meshForwarding:{tables:["owned_mesh"],pool:$pool[0]}}}' >"$node/inventory.json"
  chmod 0600 "$node/stage.json" "$node/inventory.json" "$node/authority.json"
  ip netns exec "$scope" "$state/switchyard" node-routed-follow-stages --config "$node/stage.json" --sign-key "$node/signing.seed" >"$node/stages.log" 2>&1 &
  children="$children $!"
done

# The node reporter obtains a signed grant and reports each live kernel census.
# Refresh every 8 seconds so an operator can confirm interfaces and paths.
while [ ! -f "$state/done" ]; do
  reports=''
  for scope in a b; do
    node="$state/node/$scope"
    (ip netns exec "$scope" "$state/switchyard" node-linux-inventory --config "$node/inventory.json" \
      --sign-key "$node/signing.seed" >"$node/next.json" 2>"$node/last.err" && mv "$node/next.json" "$node/last.json") &
    reports="$reports $!"
  done
  for report in $reports; do wait "$report" || :; done
  if [ -s "$state/node/a/last.json" ] && [ -s "$state/node/b/last.json" ] && [ -s "$state/node/c/last.json" ]; then
    while [ -f "$state/hold-reports" ] && [ ! -f "$state/done" ]; do sleep .2; done
  fi
  sleep 8
done
