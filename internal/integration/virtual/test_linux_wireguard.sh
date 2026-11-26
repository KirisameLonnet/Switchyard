#!/bin/sh
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
: "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
test "$(id -u)" -ne 0
mode=${1:-native}
case "$#:$mode" in
  0:native|1:native|1:observation|1:direct|1:program|1:release-inputs|1:interval|1:interval-program) ;;
  *) echo 'usage: test_linux_wireguard.sh [native|observation|direct|program|release-inputs|interval|interval-program]' >&2; exit 2 ;;
esac
test -r /dev/kvm && test -w /dev/kvm
test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
work=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-linux-wireguard.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
mkdir "$work/media"
. "$root/internal/integration/virtual/linux_wireguard_media.sh"
stage_wireguard_alpine_media "$work" "$work/media"
cp "$root/internal/integration/virtual/linux_wireguard_guest.sh" "$work/media/fixture.sh"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go build -o "$work/media/routedprobe" ./internal/integration/linux/routedprobe)
if [ "$mode" != native ]; then
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go build -o "$work/media/switchyard" ./cmd/switchyard)
fi
if [ "$mode" != native ] && [ "$mode" != observation ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_direct_guest.sh" "$work/media/direct.sh"
fi
if [ "$mode" = program ] || [ "$mode" = release-inputs ] || [ "$mode" = interval ] || [ "$mode" = interval-program ]; then
  (cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go test -tags switchyard_isolated_test -c \
    -o "$work/media/wireguard-program.test" ./internal/platform/linuxnft)
fi
if [ "$mode" = program ] || [ "$mode" = release-inputs ] || [ "$mode" = interval-program ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_program_guest.sh" "$work/media/program.sh"
fi
if [ "$mode" = interval ] || [ "$mode" = interval-program ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_interval_guest.sh" "$work/media/interval.sh"
fi
if [ "$mode" = interval-program ]; then
  cp "$root/internal/integration/virtual/linux_wireguard_interval_program_guest.sh" "$work/media/interval-program.sh"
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
    if [ "$SWITCHYARD_WG_MODE" = interval ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|nftables|Native WireGuard interval|Testing|SWY_WG_RESULT=0|--- PASS:)|native interval guard JSON|nft JSON (readback|check)|kernel validation"
      tr -d "\r" < /work/wireguard-serial.log | grep -q "^Native WireGuard interval guard verified real packets"
      exit 0
    fi
    if [ "$SWITCHYARD_WG_MODE" = interval-program ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "Compiled WireGuard v8|shipped compile and node scope verification|native PrepareEgress WireGuard|--- PASS:|SWY_WG_RESULT=0"
      tr -d "\r" < /work/wireguard-serial.log | grep -q "^Compiled WireGuard v8"
      exit 0
    fi
    if [ "$SWITCHYARD_WG_MODE" = program ] || [ "$SWITCHYARD_WG_MODE" = release-inputs ]; then
      tr -d "\r" < /work/wireguard-serial.log | grep -E "^(6[.]18[.]|wireguard-tools|Switchyard native WireGuard program|SWY_WG_RESULT=0|--- PASS:)|shipped compile and node scope verification|native PrepareEgress WireGuard"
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
