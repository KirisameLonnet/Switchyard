#!/bin/sh
set -eu

: "${SWITCHYARD_OPENWRT_BASE_IMAGE:?signed OpenWrt x86/64 ext4 raw image required}"
: "${SWITCHYARD_OPENWRT_BASE_SHA256:?verified raw image checksum required}"
: "${SWITCHYARD_QEMU_ROOT:?isolated QEMU toolkit required}"
mode=${1:-boundary}
case "$#:$mode" in
  0:boundary|1:boundary|1:observation|1:inventory|1:include|1:lease|1:lease-prepare) ;;
  *) echo 'usage: test_openwrt_native_boundary.sh [boundary|observation|inventory|include|lease|lease-prepare]' >&2; exit 2 ;;
esac
test -r /dev/kvm && test -w /dev/kvm
test "$(sha256sum "$SWITCHYARD_OPENWRT_BASE_IMAGE" | cut -d ' ' -f1)" = "$SWITCHYARD_OPENWRT_BASE_SHA256"
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/payload"
if [ "$mode" = inventory ]; then
  install -m 0500 "$root/internal/integration/virtual/openwrt_inventory_guest.sh" "$work/payload/verify.sh"
elif [ "$mode" = lease-prepare ]; then
  install -m 0500 "$root/internal/integration/virtual/openwrt_lease_prepare_guest.sh" "$work/payload/verify.sh"
elif [ "$mode" = include ] || [ "$mode" = lease ]; then
  install -m 0500 "$root/internal/integration/virtual/openwrt_native_include_guest.sh" "$work/payload/verify.sh"
else
  install -m 0500 "$root/internal/integration/virtual/openwrt_native_boundary_guest.sh" "$work/payload/verify.sh"
fi
if [ "$mode" != include ]; then
  (cd "$root" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$work/payload/switchyard" ./cmd/switchyard)
fi
if [ "$mode" = observation ]; then touch "$work/payload/inspect-only"; fi
mkfs.ext4 -q -d "$work/payload" "$work/payload.img" 128M
rm -r -- "$work/payload"

bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
  --ro-bind "$SWITCHYARD_QEMU_ROOT" /toolkit --bind "$work" /work \
  --ro-bind "$SWITCHYARD_OPENWRT_BASE_IMAGE" /media/base.img \
  --ro-bind "$root/internal/integration/virtual/openwrt_native_boundary_console.cjs" /work/console.cjs \
  --chdir /work /bin/sh -ec '
    test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
    export LD_LIBRARY_PATH=/toolkit/usr/lib
    /toolkit/usr/bin/qemu-system-x86_64 --version | head -n 1
    qemu-img create -f qcow2 -F raw -b /media/base.img os.qcow2
    if ! node console.cjs "$1"; then
      tail -60 serial.log >&2
      cat qemu.log >&2
      exit 1
    fi
    sha256sum serial.log
    tr -d "\r" < serial.log | sed -n "/^SWY_OPENWRT_BOUNDARY_BEGIN$/,/^SWY_OPENWRT_BOUNDARY_END=0$/{ /^SWY_OPENWRT_BOUNDARY_/!p; }"
  ' sh "$mode"
