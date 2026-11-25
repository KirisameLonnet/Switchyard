#!/bin/sh
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
: "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
: "${SWITCHYARD_ALPINE_VIRT_IMAGE:?set the verified Alpine virt 3.24.4 amd64 ISO}"
: "${SWITCHYARD_ALPINE_OFFLINE_PACKAGES:?set the private directory of verified Alpine packages}"
test "$(id -u)" -ne 0
mode=${1:-native}
case "$#:$mode" in
  0:native|1:native|1:observation|1:direct|1:program|1:release-inputs) ;;
  *) echo 'usage: test_linux_wireguard.sh [native|observation|direct|program|release-inputs]' >&2; exit 2 ;;
esac
test -r /dev/kvm && test -w /dev/kvm
test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
printf '%s  %s\n' 157d353f8e54252cad2d9812a0d56bb7fa2231fc154a110e1d180d7480ef8b4f "$SWITCHYARD_ALPINE_VIRT_IMAGE" | sha256sum -c -
packages=$(CDPATH= cd -- "$SWITCHYARD_ALPINE_OFFLINE_PACKAGES" && pwd)
printf '%s  %s\n' 61050e2d9411dea7408f443168822f50fae6e2de51056c8e2edc89ce6fc6df9b "$packages/manifest.sha256" | sha256sum -c -
(cd "$packages" && sha256sum -c manifest.sha256)

work=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-linux-wireguard.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/media"
bsdtar -xf "$SWITCHYARD_ALPINE_VIRT_IMAGE" -C "$work" boot/vmlinuz-virt boot/initramfs-virt
while read -r digest package; do cp "$packages/$package" "$work/media/"; done < "$packages/manifest.sha256"
cp "$root/internal/integration/virtual/linux_wireguard_guest.sh" "$work/media/fixture.sh"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go build -o "$work/media/routedprobe" ./internal/integration/linux/routedprobe)
if [ "$mode" != native ]; then
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go build -o "$work/media/switchyard" ./cmd/switchyard)
fi
if [ "$mode" = direct ] || [ "$mode" = program ] || [ "$mode" = release-inputs ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_direct_guest.sh" "$work/media/direct.sh"
fi
if [ "$mode" = program ] || [ "$mode" = release-inputs ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_program_guest.sh" "$work/media/program.sh"
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go test -tags switchyard_isolated_test -c \
    -o "$work/media/wireguard-program.test" ./internal/platform/linuxnft)
fi
if [ "$mode" = release-inputs ]; then touch "$work/media/export-inputs"; fi
mkisofs -quiet -R -o "$work/fixture.iso" "$work/media"

bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
  --setenv SWITCHYARD_WG_MODE "$mode" \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
  --ro-bind "$SWITCHYARD_QEMU_ROOT" /toolkit --bind "$work" /work \
  --ro-bind "$SWITCHYARD_ALPINE_VIRT_IMAGE" /media/alpine.iso \
  --ro-bind "$root/internal/integration/virtual/linux_wireguard_serial.cjs" /work/serial.cjs \
  --chdir /work /bin/sh -ec '
    test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
    test ! -S /run/docker.sock
    LD_LIBRARY_PATH=/toolkit/usr/lib /toolkit/usr/bin/qemu-system-x86_64 --version | head -n 1
    if ! node /work/serial.cjs; then
      [ ! -f /work/wireguard-serial.log ] || tr -d "\r" < /work/wireguard-serial.log | tail -40 >&2
      exit 1
    fi
    sha256sum /work/wireguard-serial.log
    if [ "$SWITCHYARD_WG_MODE" = observation ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|Switchyard observed|SWY_WG_RESULT=0)"
      tr -d "\r" < /work/wireguard-serial.log | grep -q "^Switchyard observed both real WireGuard peers"
      exit 0
    fi
    if [ "$SWITCHYARD_WG_MODE" = direct ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|Switchyard verified the direct|SWY_WG_RESULT=0)"
      tr -d "\r" < /work/wireguard-serial.log | grep -q "^Switchyard verified the direct WireGuard FIB"
      exit 0
    fi
    if [ "$SWITCHYARD_WG_MODE" = program ] || [ "$SWITCHYARD_WG_MODE" = release-inputs ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|Switchyard native WireGuard program|SWY_WG_RESULT=0|--- PASS:)|shipped compile and node scope verification"
      tr -d "\r" < /work/wireguard-serial.log | grep -q "^Switchyard native WireGuard program"
      if [ "$SWITCHYARD_WG_MODE" = release-inputs ]; then
        tr -d "\r" < /work/wireguard-serial.log | sed -n "s/^SWY_WG_FROZEN_INPUTS=//p" |
          jq -ce -s "select(length == 1) | .[0] | select(keys == [\"capabilities\",\"intent\",\"inventory\",\"rule-sources\"])"
      fi
      exit 0
    fi
    tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|nftables|WireGuard native|Native WireGuard|Native dual-stack|SWY_WG_RESULT=0|[{])"
    tr -d "\r" < /work/wireguard-serial.log | jq -Rse '\''
      split("\n") | map(fromjson? | select(.switchyardFixture == "wireguard-native")) |
      length == 1 and (.[0] | .tunnelMtu == 1420 and .underlayMtu == 1500 and
        (.senderAllowed | length == 2) and (.receiverAllowed | length == 2))
    '\'' >/dev/null
  '
