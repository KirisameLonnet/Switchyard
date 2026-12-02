#!/bin/sh
# Browser-to-packet Linux mesh acceptance in a network-none control fixture and
# a separate user/network namespace. The parent machine receives no new routes.
set -eu
: "${SWITCHYARD_ETCD_TEST_BINARY:?provide the verified isolated etcd binary}"
: "${SWITCHYARD_CHROMIUM:?provide Chromium for the isolated browser}"
: "${SWITCHYARD_MESH_RESULTS:?set an existing mesh evidence directory}"
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
results=$(cd "$SWITCHYARD_MESH_RESULTS" && pwd)
work=$(mktemp -d)
state="$work/control"
underlay="$work/native"
mkdir -m 0700 "$state" "$underlay"
console=''; nodes=''; topology=''; browser=''
cleanup() {
  touch "$state/done" "$underlay/done"
  for process in "$browser" "$nodes" "$console" "$topology"; do
    if [ -n "$process" ]; then wait "$process" || :; fi
  done
  rm -rf -- "$work"
}
trap cleanup EXIT HUP INT TERM
umask 077
cd "$root"
go build -o "$underlay/lab" ./internal/integration/virtual/personallab
unshare --user --map-root-user --mount --net --fork \
  sh "$root/internal/integration/linux/mesh_console_underlay.sh" "$underlay" "$underlay/lab" >"$results/underlay.log" 2>&1 &
topology=$!
SWITCHYARD_MESH_CONSOLE=1 SWITCHYARD_MESH_CONSOLE_STATE="$state" \
  sh "$root/internal/integration/orykratos/test_isolated.sh" serve-inventory-console >"$results/control.log" 2>&1 &
console=$!

until [ -f "$state/ready" ] && [ -f "$underlay/underlay-ready" ]; do
  kill -0 "$topology" "$console" 2>/dev/null || exit 1
  sleep .2
done
enter() {
  nsenter -t "$(cat "$underlay/underlay.pid")" -U -m -n --preserve-credentials "$@"
}
# Prepare from one fresh, real observation batch. The signed evidence goes
# through the normal authority checks. Continuous node followers run throughout.
enter sh -ec '
  ip -n a link set wgab down
  ip -n b link set wgbc down
  ip -n a link set wgab up
  ip -n b link set wgbc up
  ip -n a route replace 203.0.113.80/32 dev wgab proto static
  ip -n a route replace 203.0.113.90/32 dev wgab proto static
  ip -n b route replace 203.0.113.90/32 dev wgbc proto static
  test "$(ip netns exec x curl -fsS --max-time 3 http://203.0.113.80:8080/)" = B
  test "$(ip netns exec y curl -fsS --max-time 3 http://203.0.113.90:8080/)" = C
'
bridge=$(cat "$state/bridge-path")
spki=$(openssl x509 -in "$state/server.pem" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64 -A)
TEST_MESH_STATE="$state" TEST_CHROMIUM="$SWITCHYARD_CHROMIUM" TEST_CERT_SPKI="$spki" \
  enter sh -ec '
    socat -T 35 TCP4-LISTEN:8443,bind=127.0.0.1,reuseaddr,fork,max-children=12 "UNIX-CONNECT:$1/control.sock" &
    relay=$!
    trap "kill $relay 2>/dev/null || :" EXIT
    sleep .2
    node "$2"
  ' -- "$bridge" "$root/internal/integration/orybrowser/mesh.cjs" >"$results/browser.log" 2>&1 &
browser=$!
until [ -s "$state/node/c/enrollment.token" ]; do
  kill -0 "$browser" "$console" 2>/dev/null || exit 1
  sleep .2
done
touch "$state/hold-reports"
enter sh "$root/internal/integration/linux/mesh_console_nodes.sh" "$state" >"$results/nodes.log" 2>&1 &
nodes=$!
until [ -s "$state/node/a/last.json" ] && [ -s "$state/node/b/last.json" ] && [ -s "$state/node/c/last.json" ]; do
  kill -0 "$nodes" "$console" 2>/dev/null || exit 1
  sleep .2
done
enter sh "$root/internal/integration/linux/mesh_console_inputs.sh" "$state"
docker exec -i --user 10000 "$(cat "$state/container")" sh -ec '
  umask 077
  cat >/tmp/mesh-console-fixture/inputs.json
  /tmp/switchyard register-compilation-inputs --config /tmp/mesh-console-fixture/operator.json --inputs /tmp/mesh-console-fixture/inputs.json
' <"$state/inputs.json"
touch "$state/native-inputs-ready"
wait "$browser" || browser_status=$?
browser=''
for artifact in mesh-node-enrolled.png X-prepared.png Y-prepared.png mesh-policy-preview.png mesh-installation.png mesh-failed.png work.json work-progress.json traffic-diagnostic.json traffic-diagnostic.png; do
  if [ -f "$state/$artifact" ]; then cp "$state/$artifact" "$results/$artifact"; fi
done
for node in a b c; do
  cp "$state/node/$node/stages.log" "$results/$node-stages.log"
done
test "${browser_status:-0}" = 0
mv "$state/hold-reports" "$state/browser-finished"
enter sh "$root/internal/integration/linux/mesh_console_packets.sh" "$state" >"$results/packets.log"
for node in a b c; do
  cp "$state/$node-ip-rules.json" "$state/$node-routes.json" "$results/"
done
touch "$state/done" "$underlay/done"
wait "$console"
console=''
