# Sourced only by the explicit isolated console-debug launcher.
run_console_debug() {
  mkdir -p "$SWITCHYARD_CONSOLE_DEBUG_STATE"
  chmod 0700 "$SWITCHYARD_CONSOLE_DEBUG_STATE"
  docker exec --user 10000 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_CONSOLE_DEBUG=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP="${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-$SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP}" \
    -e SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT="${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8443}" -e SWITCHYARD_PERSONAL_NETWORK="${SWITCHYARD_PERSONAL_NETWORK:-0}" \
    -e SWITCHYARD_PERSONAL_PORT_OFFSET="${SWITCHYARD_PERSONAL_PORT_OFFSET:-0}" \
    "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 0 &
  control_test=$!
  ready=0
  for attempt in $(seq 1 300); do
    if [ -S "$work/bridge/control.sock" ] && docker exec --user 10000 "$ory" test -f /tmp/console-ready; then ready=1; break; fi
    kill -0 "$control_test" 2>/dev/null || break
    sleep .2
  done
  if [ "$ready" != 1 ]; then echo 'debug control plane did not become ready' >&2; wait "$control_test"; return 1; fi
  docker cp "$ory:/tmp/inventory-console-data.json" "$SWITCHYARD_CONSOLE_DEBUG_STATE/scopes.json"
  printf '%s\n' "$ory" > "$SWITCHYARD_CONSOLE_DEBUG_STATE/container"
  cp "$work/cert.pem" "$SWITCHYARD_CONSOLE_DEBUG_STATE/ca.pem"
  TEST_BRIDGE_SOCKET="$work/bridge/control.sock" TEST_BRIDGE_GROUP="$bridge_group" \
    SWITCHYARD_CONSOLE_DEBUG=1 "$work/browser-helper" relay-debug &
  browser_sync=$!
  printf 'Switchyard debug: https://%s:%s/login (development account admin / admin)\n' "${SWITCHYARD_CONSOLE_DEBUG_ORIGIN_IP:-$SWITCHYARD_CONSOLE_DEBUG_LISTEN_IP}" "${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8443}"
  printf 'Scope metadata: %s/scopes.json\n' "$SWITCHYARD_CONSOLE_DEBUG_STATE"
  signature=$(stat -c '%Y:%s' "$root/web/dist/index.html")
  while kill -0 "$control_test" 2>/dev/null && kill -0 "$browser_sync" 2>/dev/null; do
    # Umi removes dist while rebuilding, then emits index.html last. Keep
    # serving the previous build during that interval.
    next_signature=$(stat -c '%Y:%s' "$root/web/dist/index.html" 2>/dev/null || :)
    if [ -z "$next_signature" ]; then sleep 2; continue; fi
    if [ "$next_signature" != "$signature" ]; then
      tar -C "$root/web" --transform='s,^dist,web-dist,' --owner=10000 --group=10000 --numeric-owner -cf - dist | docker cp - "$ory:/tmp"
      signature=$next_signature
      printf 'Updated frontend build in running debug environment.\n'
    fi
    sleep 2
  done
  wait "$control_test"
}
