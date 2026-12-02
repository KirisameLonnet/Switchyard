#!/bin/sh
# Sourced after the disposable console starts its regular browser relay.
run_mesh_console() {
  : "${SWITCHYARD_MESH_CONSOLE_STATE:?set a private mesh console state directory}"
  state=$(cd "$SWITCHYARD_MESH_CONSOLE_STATE" && pwd)
  test "$(stat -c '%u:%a' "$state")" = "$(id -u):700"
  test -z "$(find "$state" -mindepth 1 -maxdepth 1 -print -quit)"
  docker exec --user 10000 -e GOMAXPROCS=2 -e SWITCHYARD_SERVE_ISOLATED=1 -e SWITCHYARD_SERVE_TEST_MODE="$mode" \
    -e SWITCHYARD_MESH_CONSOLE=1 "$ory" /tmp/bootstrap-test -test.run '^TestIsolatedServeBrowser$' -test.v -test.timeout 16m &
  control_test=$!
  until [ -S "$work/bridge/control.sock" ] && docker exec --user 10000 "$ory" test -f /tmp/console-ready; do
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .2
  done

  docker cp "$ory:/tmp/mesh-console-fixture" "$state/node"
  ports=$(cat "$state/node/ports.json")
  sidecar=$(docker create --pull=never --network "container:$pg" --user "$bridge_user" \
    -e TEST_BRIDGE_GROUP="$bridge_group" -e TEST_PERSONAL_PORTS="$ports" --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 32 --memory 64m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m \
    --mount "type=bind,src=$work/bridge,dst=/bridge" --entrypoint /tmp/helper "$pgimage" bridge-mesh)
  mixed_sidecars="$mixed_sidecars $sidecar"
  tar -C "$work" --owner="${bridge_user%%:*}" --group="${bridge_user#*:}" --numeric-owner \
    --transform='s,^browser-helper$,helper,' -cf - browser-helper | docker cp - "$sidecar:/tmp"
  docker start "$sidecar" >/dev/null
  for service in inventory work intent recovery; do
    until [ -S "$work/bridge/$service.sock" ]; do
      kill -0 "$control_test" 2>/dev/null || return 1
      sleep .1
    done
  done

  cp "$work/cert.pem" "$state/server.pem"
  cp "$work/password" "$state/password"
  cp "$work/switchyard" "$state/switchyard"
  printf '%s\n' "$ory" >"$state/container"
  printf '%s\n' "$work/bridge" >"$state/bridge-path"
  touch "$state/ready"
  printf 'Private mesh console ready at %s\n' "$state"

  while [ ! -f "$state/done" ]; do
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .2
  done
  docker exec --user 10000 "$ory" touch /tmp/console-done
  wait "$control_test"
  control_test=''
}
