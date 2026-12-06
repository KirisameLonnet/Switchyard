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
node "$lab/stop-unused-batch-a-clients.cjs" > "$lab/batch-a-client-schedule.json" 2> "$lab/batch-a-client-schedule.log"
node "$lab/tunnel-preflight.cjs" local > "$lab/tunnel-preflight-local.log" 2>&1
record binding node "$lab/browser-bind.cjs"
node "$lab/tunnel-preflight.cjs" cross-site > "$lab/tunnel-preflight-cross-site.log" 2>&1
home_passed=0
if record home node "$lab/browser-home.cjs"; then home_passed=1; fi
node "$lab/personal_network_lab.cjs" command opnsense 'grep -E "pf_activation_timing|OPNsense active PF observation" /var/log/system/latest.log || true' > "$lab/pf-activation-native-log.json" 2> "$lab/pf-activation-native-log.stderr" || :
test "$home_passed" = 1
storage > "$lab/etcd-shm-end.txt"
touch "$lab/rehearsal.finished"
