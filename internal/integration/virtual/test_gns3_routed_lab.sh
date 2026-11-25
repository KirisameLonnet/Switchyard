#!/bin/sh
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
: "${SWITCHYARD_GNS3_ROOT:?set the private GNS3 virtualenv directory}"
: "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
: "${SWITCHYARD_UBRIDGE:?set the verified uBridge binary path}"
: "${SWITCHYARD_ALPINE_VIRT_IMAGE:?set the verified Alpine 3.24.4 virt ISO}"
: "${SWITCHYARD_OPNSENSE_LAB_DISK:?use the disk produced by test_opnsense_offline_upgrade.sh export-lab}"
: "${SWITCHYARD_OPNSENSE_LAB_SHA256:?set the validated private lab disk digest from its export}"
test "$(id -u)" -ne 0
test -r /dev/kvm && test -w /dev/kvm
test -x "$SWITCHYARD_GNS3_ROOT/bin/gns3server" && test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
test -x "$SWITCHYARD_UBRIDGE"
case "$SWITCHYARD_OPNSENSE_LAB_SHA256" in *[!0-9a-f]*|'') exit 2 ;; esac
test "${#SWITCHYARD_OPNSENSE_LAB_SHA256}" -eq 64
printf '%s  %s\n' "$SWITCHYARD_OPNSENSE_LAB_SHA256" "$SWITCHYARD_OPNSENSE_LAB_DISK" | sha256sum -c -
printf '%s  %s\n' 157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f "$SWITCHYARD_ALPINE_VIRT_IMAGE" | sha256sum -c -
qemu-img info --output=json "$SWITCHYARD_OPNSENSE_LAB_DISK" |
  jq -e '.format == "qcow2" and (has("backing-filename") | not)' >/dev/null

work=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-gns3-routed.XXXXXX")
cleanup() {
  if [ "${SWITCHYARD_KEEP_TEST_LOGS:-0}" = 1 ]; then
    printf 'Private GNS3 routed test logs retained at %s\n' "$work"
  else
    rm -rf -- "$work"
  fi
}
trap cleanup EXIT HUP INT TERM
mkdir -p "$work/images/QEMU" "$work/projects"
bsdtar -xf "$SWITCHYARD_ALPINE_VIRT_IMAGE" -C "$work" boot/vmlinuz-virt boot/initramfs-virt
mv "$work/boot/vmlinuz-virt" "$work/boot/initramfs-virt" "$work/images/QEMU/"
: > "$work/images/QEMU/opnsense-lab.qcow2"
: > "$work/images/QEMU/alpine-virt.iso"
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
  --ro-bind "$SWITCHYARD_OPNSENSE_LAB_DISK" "$work/images/QEMU/opnsense-lab.qcow2" \
  --ro-bind "$SWITCHYARD_ALPINE_VIRT_IMAGE" "$work/images/QEMU/alpine-virt.iso" \
  --ro-bind "$root/internal/integration/virtual/gns3_routed_lab.cjs" "$work/lab.cjs" \
  --chdir "$work" /bin/sh -ec '
    test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
    test ! -S /run/docker.sock
    exec node ./lab.cjs "$1/bin/gns3server"
  ' sh "$SWITCHYARD_GNS3_ROOT"
