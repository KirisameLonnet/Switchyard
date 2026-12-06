#!/bin/sh
set -eu
lab=${SWITCHYARD_PERSONAL_LAB:?}
fixture_dir=${SWITCHYARD_DELIVERY_B_DIR:-$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)}
export SWY_OFFICIAL_SCREENSHOTS="${SWY_OFFICIAL_SCREENSHOTS:-$lab/screenshots}"
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"
mkdir -p "$SWY_OFFICIAL_SCREENSHOTS"
run() {
    phase=$1
    shift
    printf '%s %s\n' "$(date -Is)" "$phase" >> "$lab/delivery-b-progress.log"
    if "$@" > "$lab/$phase.log" 2>&1; then
        printf '0\n' > "$lab/$phase-exit"
    else
        code=$?
        printf '%s\n' "$code" > "$lab/$phase-exit"
        return "$code"
    fi
}
run local-underlay node "$lab/tunnel-preflight.cjs" local
run binding node "$lab/browser-bind.cjs"
run import-underlay node "$lab/tunnel-preflight.cjs" import
run import-install env SWY_NATIVE_IMPORT_INSTALL_ONLY=1 node "$lab/browser-import.cjs"
run cross-site-underlay node "$lab/tunnel-preflight.cjs" cross-site
run home node "$lab/browser-home.cjs"
run mesh-native node "$lab/swy1188-final-mesh.cjs" native
run mesh-enroll node "$lab/swy1188-final-mesh-enroll.cjs"
run mesh-profile node "$lab/swy1188-final-mesh.cjs" profile
run mesh-browser node "$lab/swy1188-final-mesh-browser.cjs"
run mesh-traffic-recovery node "$lab/swy1188-final-mesh.cjs" packets
run accounts node "$lab/swy1188-final-accounts.cjs"
if [ ! -f "$lab/browser-lifecycle.cjs" ] && [ -f "$fixture_dir/browser-lifecycle.cjs" ]; then
    cp "$fixture_dir/browser-lifecycle.cjs" "$lab/"
fi
run lifecycle node "$lab/browser-lifecycle.cjs"
run native-recovery env SWY_NATIVE_RECOVERY_AFTER_HOME=1 node "$lab/browser-import.cjs"
touch "$lab/delivery-b-main-flow.ready"
