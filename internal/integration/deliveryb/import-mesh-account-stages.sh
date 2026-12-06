#!/bin/sh
set -eu
lab=${SWITCHYARD_PERSONAL_LAB:?}
export SWY_OFFICIAL_SCREENSHOTS="${SWY_OFFICIAL_SCREENSHOTS:-$lab/screenshots}"
mkdir -p "$SWY_OFFICIAL_SCREENSHOTS"
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
record() {
  phase=$1
  shift
  if "$@" > "$lab/$phase.log" 2>&1; then
    printf '0\n' > "$lab/$phase-exit"
    return 0
  else
    printf '%s\n' "$?" > "$lab/$phase-exit"
    case "$phase" in
        binding|import|import-install|home)
            node "$lab/snapshot-route-state.cjs" "$phase-first-failure" openwrt opnsense > "$lab/$phase-first-failure-snapshot.log" 2>&1 || true
            ;;
        mesh)
            node "$lab/snapshot-route-state.cjs" "$phase-first-failure" relay-a relay-b residential > "$lab/$phase-first-failure-snapshot.log" 2>&1 || true
            ;;
    esac
    return 1
  fi
}
storage() {
  docker exec "$(cat "$lab/controller-state/container")" df -Pk /dev/shm
}
node "$lab/tunnel-preflight.cjs" import > "$lab/tunnel-preflight-import.log" 2>&1
record import-install env SWY_NATIVE_IMPORT_INSTALL_ONLY=1 node "$lab/browser-import.cjs" || :
storage > "$lab/etcd-shm-before-mesh.txt"
record mesh sh -c '
    node "$1/swy1188-final-mesh.cjs" native &&
    node "$1/swy1188-final-mesh-enroll.cjs" &&
    node "$1/swy1188-final-mesh.cjs" profile &&
    node "$1/swy1188-final-mesh-browser.cjs" &&
    node "$1/swy1188-final-mesh.cjs" packets
' -- "$lab" || :
storage > "$lab/etcd-shm-after-mesh.txt"
record accounts node "$lab/swy1188-final-accounts.cjs" || :
storage > "$lab/etcd-shm-end.txt"
touch "$lab/rehearsal.finished"
