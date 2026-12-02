#!/bin/sh
# Invoke inside the isolated namespace fixture after authenticated publication.
set -eu
state=$1
test -s "$state/work.json"
exit_node=$(jq -er .nodeId "$state/node/c/scope.json")
jq -e --arg exit "$exit_node" '.routedInstallation |
  .phase == "ROUTED_INSTALLATION_PHASE_CONFIRMED" and
  (.stages | length == 12 and all(.state == "confirmed")) and
  ([.stages[] | select(.stage == "activate-ingress")] | sort_by(.observedAt) | map(.nodeId) == [$exit, "b", "a"])' \
  "$state/work-progress.json" >/dev/null

probe() {
  client=$1
  address=$2
  want=$3
  code=0
  result=$(ip netns exec "$client" curl --noproxy '*' -fsS --connect-timeout 2 --max-time 3 "http://$address:8080/" 2>/dev/null) || code=$?
  if [ "$want" = blocked ]; then
    test "$code" -ne 0
    test -z "$result"
  else
    test "$code" -eq 0
    test "$result" = "$want"
  fi
  printf '%s -> %s: %s\n' "$client" "$address" "$want"
}

for node in a b c; do
  ip -n "$node" -j -4 rule show >"$state/$node-ip-rules.json"
  ip -n "$node" -j -4 route show table all >"$state/$node-routes.json"
done
for scope in 'a 2' 'b 2' 'c 1'; do
  set -- $scope
  jq -e --argjson size "$2" '[.[] | select((.protocol | tostring) == "243")] | length == $size' \
    "$state/$1-routes.json" >/dev/null
done
probe x 203.0.113.80 B
probe y 203.0.113.90 C
probe x 203.0.113.90 blocked
probe y 203.0.113.80 blocked

ip -n b link set wgbc down
trap 'ip -n b link set wgbc up' EXIT HUP INT TERM
probe y 203.0.113.90 blocked
probe y 203.0.113.80 blocked
probe x 203.0.113.80 B
