#!/bin/sh
set -eu
umask 077

prep=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)
repo_root=${SWITCHYARD_REPO_ROOT:-$(CDPATH= cd -- "$prep/../../.." && pwd -P)}
export SWITCHYARD_DELIVERY_B_DIR="$prep"
export SWITCHYARD_REPO_ROOT="$repo_root"

lab_parent=${SWITCHYARD_LAB_PARENT:-${TMPDIR:-/var/tmp}}
lab=${SWITCHYARD_PERSONAL_LAB:-$(mktemp -d "$lab_parent/swy-delivery-b-run.XXXXXX")}
mkdir -p "$lab/source" "$lab/packages" "$lab/media" "$lab/state" "$lab/controller-state" "$lab/bin"
if [ -n "${SWITCHYARD_LIVE_LAB_FILE:-}" ]; then
  printf '%s\n' "$lab" > "$SWITCHYARD_LIVE_LAB_FILE"
fi

candidate=$(git -C "$repo_root" rev-parse --verify "${SWITCHYARD_NIGHT_CANDIDATE:-HEAD}^{commit}")
printf '%s\n' "$candidate" > "$lab/candidate-commit"
git -C "$repo_root" archive "$candidate" | tar -x -C "$lab/source"

for name in \
  boot-after-digest.sh \
  cleanup-ab.sh \
  configure-ab.sh \
  controller-run.sh \
  qemu-system-x86_64 \
  personal_network_native_openwrt.sh \
  official-login.cjs \
  browser-onboarding.cjs \
  browser-devices.cjs \
  tunnel-preflight.cjs \
  personal_network_lab.cjs \
  personal_network_configure.cjs \
  dual-underlay.cjs \
  openwrt-diagnostics.cjs; do
  cp "$prep/$name" "$lab/$name"
done
cp "$repo_root/internal/integration/virtual/personal_network_assets.cjs" "$lab/personal_network_assets.cjs"

cp "$prep/pf-neutral.php" "$prep/wrt-neutral.sh" "$prep/wrt-underlay-boot.sh" \
   "$prep/pf-underlay-boot" "$prep/pf-dns-underlay.php" "$prep/pf-dns-masq.conf" \
   "$prep/pf-unbound-forward.php" "$lab/media/"

# Build Go witness binary into lab media directory
(cd "$repo_root" && CGO_ENABLED=0 GOARCH=amd64 GOOS=linux go build -o "$lab/media/dns-witness" ./internal/integration/deliveryb/cmd/dns-witness)

# Optional prebuilt lab assets from SWITCHYARD_PRIOR_LAB (payload.iso, enrollment-transport-*, personallab, personal-bridge, mesh-http-witness)
if [ -n "${SWITCHYARD_PRIOR_LAB:-}" ]; then
  for item in enrollment-transport-linux enrollment-transport-freebsd personallab mesh-http-witness; do
    if [ -f "$SWITCHYARD_PRIOR_LAB/media/$item" ]; then
      cp "$SWITCHYARD_PRIOR_LAB/media/$item" "$lab/media/"
    elif [ -f "$SWITCHYARD_PRIOR_LAB/$item" ]; then
      cp "$SWITCHYARD_PRIOR_LAB/$item" "$lab/media/"
    fi
  done
  if [ -f "$SWITCHYARD_PRIOR_LAB/personal-bridge" ]; then
    cp "$SWITCHYARD_PRIOR_LAB/personal-bridge" "$lab/"
  fi
fi

# GNS3 uses the normal priority profile so it does not reset the wrapper's nice value.
sed -i 's/linked_clone: true,/linked_clone: true, process_priority: "normal",/' "$lab/personal_network_lab.cjs"
sed -i '/^exec .*qemu-system-x86_64/s/^exec /renice -n 10 -p "$$" >\/dev\/null || exit 77\nexec ionice -c 3 taskset -c 0-9 /' "$lab/qemu-system-x86_64"

ln -sf "$(command -v qemu-img)" "$lab/qemu-img"
if [ -n "${SWITCHYARD_PAYLOAD_ISO:-}" ]; then
  ln -sf "$SWITCHYARD_PAYLOAD_ISO" "$lab/payload.iso"
elif [ -n "${SWITCHYARD_PRIOR_LAB:-}" ] && [ -e "$SWITCHYARD_PRIOR_LAB/payload.iso" ]; then
  ln -sf "$SWITCHYARD_PRIOR_LAB/payload.iso" "$lab/payload.iso"
fi
if [ -n "${SWITCHYARD_BROWSER_DIR:-}" ]; then
  ln -sf "$SWITCHYARD_BROWSER_DIR" "$lab/browser"
fi

bundle=${SWITCHYARD_NIGHT_RELEASE_BUNDLE:-}
if [ -n "$bundle" ]; then
  jq -e --arg sha "$candidate" '.candidateCommit == $sha' "$bundle/build.json" >/dev/null
  (cd "$bundle/packages" && sha256sum -c "$bundle/latest-cross-build.sha256")
  (cd "$bundle/web-dist" && sha256sum -c "$bundle/web-sha256sums.txt") > "$lab/frontend-bundle-check.log"
  cp -a "$bundle/web-dist" "$lab/source/web/dist"
  cp "$bundle/packages/switchyard-linux-amd64" "$bundle/packages/switchyard-freebsd-amd64" "$lab/packages/"
  cp "$bundle/latest-cross-build.sha256" "$bundle/build.json" "$lab/"
  node -e '
    const fs = require("fs"), path = require("path");
    const root = process.argv[1];
    const entry = path.join(root, "test_isolated.sh");
    const data = fs.readFileSync(entry, "utf8");
    const old = "  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off \"${GO:-go}\" build -o \"$work/switchyard\" ./cmd/switchyard";
    if (data.split(old).length - 1 !== 1) throw new Error("expected 1 match in test_isolated.sh");
    fs.writeFileSync(entry, data.replace(old, "  install -m 0700 \"$SWITCHYARD_PERSONAL_LAB/packages/switchyard-linux-amd64\" \"$work/switchyard\""));
    const hook = path.join(root, "console_debug.sh");
    const hdata = fs.readFileSync(hook, "utf8");
    const start = hdata.indexOf("    CGO_ENABLED=0 GOOS=freebsd");
    const end = hdata.indexOf("    tar -C \"$work\"", start);
    if (start < 0 || end < 0) throw new Error("expected freebsd build block in console_debug.sh");
    fs.writeFileSync(hook, hdata.slice(0, start) + "    install -m 0700 \"$SWITCHYARD_PERSONAL_LAB/packages/switchyard-freebsd-amd64\" \"$work/console-node-packages/switchyard-freebsd-amd64\"\n" + hdata.slice(end));
  ' "$lab/source/internal/integration/orykratos"
else
  cp -a "$repo_root/web/dist" "$lab/source/web/dist"
  (
    cd "$lab/source"
    export GOFLAGS=-buildvcs=false CGO_ENABLED=0 GOARCH=amd64
    GOOS=linux go build -o "$lab/packages/switchyard-linux-amd64" ./cmd/switchyard &
    linux=$!
    GOOS=freebsd go build -o "$lab/packages/switchyard-freebsd-amd64" ./cmd/switchyard &
    freebsd=$!
    wait "$linux"
    wait "$freebsd"
  )
  (cd "$lab/packages" && sha256sum switchyard-*) > "$lab/latest-cross-build.sha256"
  jq -Rn --arg sha "$candidate" '[inputs|split("  ")|{key:.[1],value:.[0]}] | {candidateCommit:$sha,latestCrossBuildSha256:from_entries}' < "$lab/latest-cross-build.sha256" > "$lab/build.json"
fi

export SWITCHYARD_PERSONAL_LAB="$lab"
export SWITCHYARD_PERSONAL_ASSETS_PORT="${SWITCHYARD_PERSONAL_ASSETS_PORT:-18117}"
export SWITCHYARD_PERSONAL_PORT_OFFSET="${SWITCHYARD_PERSONAL_PORT_OFFSET:-100}"
export SWITCHYARD_PERSONAL_SEQUENTIAL_BOOT=1
test "$(findmnt -no FSTYPE --target /dev/shm)" = tmpfs
unset SWITCHYARD_PERSONAL_PROJECT_TMPFS
export SWITCHYARD_PERSONAL_PF_CONSOLE_FACTORY=opnsense
export SWY_PLAYWRIGHT="${SWY_PLAYWRIGHT:-$lab/browser/node_modules/playwright}"
if [ -z "${SWY_CHROME:-}" ]; then
  SWY_CHROME=$(find "${HOME}/.cache/ms-playwright" -maxdepth 4 -type f -name chrome-headless-shell 2>/dev/null | head -n 1 || true)
fi
export SWY_CHROME
export DOCKER_HOST="${DOCKER_HOST:-unix://${HOME}/.cache/switchyard/rootless-docker-29.9.3/run/docker.sock}"

setsid -f sh -c 'echo "$$" > "$1/assets.pid"; exec node "$1/personal_network_assets.cjs"' -- "$lab" > "$lab/assets.log" 2>&1

# Patch origin port env var propagation in isolated console scripts
node -e '
  const fs = require("fs"), path = require("path");
  const root = process.argv[1];
  const old = "SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8443";
  const repl = "SWITCHYARD_CONSOLE_DEBUG_ORIGIN_PORT:-${SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT:-8443}";
  for (const name of ["test_isolated.sh", "console_debug.sh"]) {
    const p = path.join(root, name);
    let src = fs.readFileSync(p, "utf8");
    if (name === "test_isolated.sh") {
      if (src.split(old).length - 1 !== 1) throw new Error("expected 1 match in test_isolated.sh");
      src = src.replace(old, repl);
    } else {
      const line = src.split("\n").find(l => l.includes("-e SWITCHYARD_CONSOLE_DEBUG_LISTEN_PORT="));
      if (!line) throw new Error("missing listen port line in console_debug.sh");
      src = src.replace(line, line.replace(old, repl));
    }
    fs.writeFileSync(p, src);
  }
' "$lab/source/internal/integration/orykratos"

setsid -f sh "$lab/controller-run.sh" > "$lab/controller.log" 2>&1
for tick in $(seq 1 90); do [ ! -s "$lab/controller-state/container" ] || break; sleep 2; done
test -s "$lab/controller-state/container"
cp "$lab/controller-state/scopes.json" "$lab/initial-scope.json"
jq -e '.tenantDataKeys == 0' "$lab/initial-scope.json" >/dev/null
controller=$(cat "$lab/controller-state/container")
docker exec "$controller" df -Pk /dev/shm > "$lab/etcd-shm-start.txt"
awk 'NR==2 { exit !($2 >= 1572864 && $4 >= 1048576) }' "$lab/etcd-shm-start.txt"
grep -F 'personal network etcd ' "$lab/controller.log" > "$lab/etcd-health-start.txt"
test "$(wc -l < "$lab/etcd-health-start.txt")" -ge 2
docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{.HostConfig.ShmSize}}' "$controller" > "$lab/controller-resources.txt"
sh "$prep/tune-controller.sh" > "$lab/controller-scheduler.txt"
sh "$prep/start-etcd-sampling.sh"

setsid -f sh "$lab/boot-after-digest.sh" > "$lab/gns3.log" 2>&1
node "$lab/source/internal/integration/virtual/personal_network_controller.cjs" --relay-only > "$lab/node-bridge.log" 2>&1
sh "$lab/configure-ab.sh" > "$lab/underlay.log" 2>&1
node "$lab/personal_network_lab.cjs" command openwrt "wget -q -O /tmp/wrt-neutral.sh http://10.0.2.2:$SWITCHYARD_PERSONAL_ASSETS_PORT/wrt-neutral.sh && sh /tmp/wrt-neutral.sh" > "$lab/wrt-neutral.log"
jq -e '.code == 0' "$lab/wrt-neutral.log" >/dev/null
node "$lab/dual-underlay.cjs" > "$lab/dual-underlay.log" 2>&1
node "$lab/tunnel-preflight.cjs" > "$lab/tunnel-preflight.log" 2>&1
sh "$prep/use-acceptance-8445.sh"
sh "$prep/guest-controller-routes.sh" "$lab"
node "$lab/browser-onboarding.cjs" > "$lab/browser-onboarding.log" 2>&1
node "$lab/personal_network_lab.cjs" command opnsense 'sha256 -q /conf/switchyard-node/switchyard-agent' > "$lab/opnsense-installed.sha.json"
node "$lab/personal_network_lab.cjs" command openwrt 'sha256sum /etc/switchyard-node/switchyard-agent' > "$lab/openwrt-installed.sha.json"
node "$lab/personal_network_lab.cjs" command relay-a 'sha256sum /etc/switchyard-node/switchyard-agent' > "$lab/relay-a-installed.sha.json"
for node in opnsense openwrt relay-a; do
  package=switchyard-linux-amd64
  [ "$node" != opnsense ] || package=switchyard-freebsd-amd64
  expected=$(jq -er --arg package "$package" '.latestCrossBuildSha256[$package]' "$lab/build.json")
  jq -er '.output' "$lab/$node-installed.sha.json" | grep -Fq "$expected"
done
find "$lab/source/web/dist" -type f -print0 | sort -z | xargs -0 sha256sum | sed "s|$lab/source/web/dist/||" > "$lab/web-sha256sums.txt"
sha256sum "$lab/web-sha256sums.txt" > "$lab/web-build.sha256"
sort "$lab/latest-cross-build.sha256" > "$lab/expected-packages.sorted"
sort "$lab/served-package-sha256.txt" > "$lab/served-packages.sorted"
cmp "$lab/expected-packages.sorted" "$lab/served-packages.sorted"
node "$lab/openwrt-diagnostics.cjs" arm > "$lab/wrt-diagnostic-arm.log" 2>&1
touch "$lab/onboarding.ready"
node "$lab/browser-devices.cjs" > "$lab/browser-devices.log" 2>&1
touch "$lab/devices.ready"

if [ -n "${SWITCHYARD_NIGHT_STAGES_READY:-}" ]; then
  for i in $(seq 1 120); do
    if [ -f "$SWITCHYARD_NIGHT_STAGES_READY" ]; then break; fi
    sleep 5
  done
  test -f "$SWITCHYARD_NIGHT_STAGES_READY"
fi

for name in \
  browser-bind.cjs \
  browser-home.cjs \
  browser-import.cjs \
  browser-lifecycle.cjs \
  snapshot-route-state.cjs \
  swy1188-final-accounts.cjs \
  official-screenshots.cjs \
  swy1188-final-mesh.cjs \
  swy1188-final-mesh-enroll.cjs \
  swy1188-final-mesh-browser.cjs \
  rehearsal-stages.sh; do
  cp "$prep/$name" "$lab/"
done
test ! -f "$prep/acceptance-selection.cjs" || cp "$prep/acceptance-selection.cjs" "$lab/"
runner=${SWITCHYARD_NIGHT_RUNNER:-rehearsal-stages.sh}
if [ "$runner" != rehearsal-stages.sh ]; then
  case "$runner" in
    cross-site-dns-stages.sh) cp "$prep/stop-unused-batch-a-clients.cjs" "$lab/" ;;
    import-mesh-account-stages.sh) ;;
    *) exit 2 ;;
  esac
  cp "$prep/$runner" "$lab/"
fi
sh "$lab/$runner"
