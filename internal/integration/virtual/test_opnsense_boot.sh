#!/bin/sh
# Start a pinned community OPNsense image through the actual GNS3/QEMU API.
set -eu
if [ "${1:-}" != --inside ]; then
  : "${SWITCHYARD_GNS3_ROOT:?set the private GNS3 virtualenv directory}"
  : "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
  : "${SWITCHYARD_UBRIDGE:?set the verified uBridge binary path}"
  : "${SWITCHYARD_OPNSENSE_IMAGE:?set the verified raw OPNsense 26.7 Nano image path}"
  [ -x "$SWITCHYARD_GNS3_ROOT/bin/gns3server" ] && [ -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64" ]
  [ -x "$SWITCHYARD_UBRIDGE" ] && [ -r "$SWITCHYARD_OPNSENSE_IMAGE" ] && [ -r /dev/kvm ]
  [ "$(sha256sum < "$SWITCHYARD_OPNSENSE_IMAGE" | cut -d ' ' -f 1)" = c376b498338e9e0ddd785ac447f933e940f7d556810779475eecef30d37fcb98 ]
  umask 077
  work=$(mktemp -d)
  cleanup() {
    if [ "${SWITCHYARD_KEEP_TEST_LOGS:-0}" = 1 ]; then
      printf 'Private VM test logs retained at %s\n' "$work"
    else
      rm -rf -- "$work"
    fi
  }
  trap cleanup EXIT
  mkdir -p "$work/images/QEMU" "$work/projects"
  : > "$work/images/QEMU/OPNsense-26.7-nano-amd64.img"
  cp -- "$0" "$work/run"
  cat > "$work/qemu-system-x86_64" <<'EOF_QEMU'
#!/bin/sh
export LD_LIBRARY_PATH="$SWITCHYARD_QEMU_ROOT/usr/lib"
exec "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64" -L "$SWITCHYARD_QEMU_ROOT/usr/share/qemu" "$@"
EOF_QEMU
  chmod 0700 "$work/qemu-system-x86_64"
  ln -s /usr/bin/qemu-img "$work/qemu-img"
  cat > "$work/gns3.conf" <<EOF_CONFIG
[Server]
host = 127.0.0.1
port = 18719
images_path = $work/images
projects_path = $work/projects
ubridge_path = $SWITCHYARD_UBRIDGE
report_errors = false
local = true
[Qemu]
enable_kvm = true
require_kvm = true
EOF_CONFIG
  bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
    --setenv SWITCHYARD_QEMU_ROOT "$SWITCHYARD_QEMU_ROOT" \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
    --ro-bind "$SWITCHYARD_GNS3_ROOT" "$SWITCHYARD_GNS3_ROOT" --ro-bind "$SWITCHYARD_QEMU_ROOT" "$SWITCHYARD_QEMU_ROOT" \
    --ro-bind "$SWITCHYARD_UBRIDGE" "$SWITCHYARD_UBRIDGE" --bind "$work" "$work" \
    --ro-bind "$SWITCHYARD_OPNSENSE_IMAGE" "$work/images/QEMU/OPNsense-26.7-nano-amd64.img" \
    --chdir "$work" sh "$work/run" --inside "$SWITCHYARD_GNS3_ROOT" "$work"
  exit
fi

work=$3
endpoint=http://127.0.0.1:18719/v2
test "$(ip -j link show | jq -r 'map(.ifname) | join(",")')" = lo
test ! -S /run/docker.sock
"$2/bin/gns3server" --host 127.0.0.1 --port 18719 --config "$work/gns3.conf" > "$work/server.log" 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || :; wait "$server" 2>/dev/null || :' EXIT HUP INT TERM
for attempt in $(seq 1 100); do
  if curl --max-time 1 -fsS "$endpoint/version" > "$work/version.json" 2>/dev/null; then break; fi
  if ! kill -0 "$server" 2>/dev/null; then tail -n 15 "$work/server.log" >&2; exit 1; fi
  sleep .1
done
jq -er '.version | select(. == "2.2.61")' "$work/version.json"
curl --max-time 5 --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary '{"name":"Disposable OPNsense boot"}' "$endpoint/projects" > "$work/project.json"
project=$(jq -er .project_id "$work/project.json")
jq -n --arg qemu "$work/qemu-system-x86_64" '{
  node_type:"qemu",compute_id:"local",name:"OPNsense lab",x:0,y:0,console_type:"telnet",
  properties:{platform:"x86_64",qemu_path:$qemu,hda_disk_image:"OPNsense-26.7-nano-amd64.img",hda_disk_interface:"virtio",
     linked_clone:true,ram:2048,cpus:1,adapters:2,adapter_type:"virtio-net-pci"}
}' > "$work/create.json"
curl --max-time 20 --fail-with-body -sS -H 'Content-Type: application/json' \
  --data-binary "@$work/create.json" "$endpoint/projects/$project/nodes" > "$work/node.json" || { cat "$work/node.json"; exit 1; }
nodeid=$(jq -er .node_id "$work/node.json")
console=$(jq -er '.console | select(. >= 1024 and . <= 65535)' "$work/node.json")
curl --max-time 20 --fail-with-body -sS -X POST "$endpoint/projects/$project/nodes/$nodeid/start" > "$work/start.json" ||
  { cat "$work/start.json"; exit 1; }
grep -q -- '-enable-kvm' "$work/server.log"
node - "$console" "$work/serial.log" <<'EOF_SERIAL'
const { createConnection } = require('node:net');
const { createWriteStream } = require('node:fs');
const serial = createWriteStream(process.argv[3], { mode: 0o600 });
const socket = createConnection({ host: '127.0.0.1', port: Number(process.argv[2]) });
let buffer = '';
let observed = false;
const timeout = setTimeout(() => socket.destroy(), 110000);
socket.pipe(serial);
socket.on('data', chunk => {
  buffer = (buffer + chunk.toString('utf8')).slice(-32768);
  if (/OPNsense 26\.7.*amd64/i.test(buffer) && /login:/i.test(buffer)) {
    observed = true;
    socket.destroy();
  }
});
socket.on('error', error => { console.error(error.code); socket.destroy(); });
socket.on('close', () => {
  clearTimeout(timeout);
  serial.end();
  if (!observed) process.exitCode = 1;
  else console.log('Verified OPNsense 26.7 guest reached its serial login through GNS3 and QEMU with KVM');
});
EOF_SERIAL
curl --max-time 20 --fail-with-body -sS -X POST "$endpoint/projects/$project/nodes/$nodeid/stop" > "$work/stop.json"
curl --max-time 5 -fsS "$endpoint/projects/$project/nodes/$nodeid" | jq -e '.status == "stopped"' >/dev/null
