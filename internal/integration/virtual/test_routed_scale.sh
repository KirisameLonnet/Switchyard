#!/bin/sh
set -eu
umask 077
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
nodes=20
parallel=4
seconds=20
warmup=3
repeats=4
while [ "$#" -gt 0 ]; do
  case "$1" in
    --nodes) nodes=$2 ;;
    --parallel) parallel=$2 ;;
    --seconds) seconds=$2 ;;
    --warmup) warmup=$2 ;;
    --repeats) repeats=$2 ;;
    *) echo 'usage: test_routed_scale.sh [--nodes N] [--parallel N] [--seconds N] [--warmup N] [--repeats N]' >&2; exit 2 ;;
  esac
  case "$2" in ''|*[!0-9]*) exit 2 ;; esac
  shift 2
done
test "$nodes" -ge 1 && test "$nodes" -le 20
test "$parallel" -ge 1 && test "$parallel" -le 20
test "$seconds" -ge 1 && test "$seconds" -le 60
test "$warmup" -ge 1 && test "$warmup" -le 30
test "$repeats" -ge 1 && test "$repeats" -le 10
test "$(id -u)" -ne 0
test -r /dev/kvm && test -w /dev/kvm
: "${SWITCHYARD_QEMU_ROOT:?set the verified QEMU toolkit prefix}"
: "${SWITCHYARD_ALPINE_VIRT_IMAGE:?set the verified Alpine virt ISO}"
test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
birdroot=${SWITCHYARD_BIRD_ROOT:-$SWITCHYARD_QEMU_ROOT}
test -x "$birdroot/usr/bin/bird"
work=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-routed-scale.XXXXXX")
printf 'Raw routed scale transcripts: %s\n' "$work"
mkdir -p "$work/media/birdlib"
. "$root/internal/integration/virtual/linux_wireguard_media.sh"
stage_wireguard_alpine_media "$work" "$work/media"
cp "$root/internal/integration/virtual/routed_scale_guest.sh" "$work/media/fixture.sh"
cp "$birdroot/usr/bin/bird" "$work/media/birdlib/"
LD_LIBRARY_PATH="$birdroot/usr/lib" ldd "$birdroot/usr/bin/bird" > "$work/bird-ldd"
awk '$2 == "=>" && substr($3,1,1)=="/" {print $3} $1 ~ /^\// {print $1}' "$work/bird-ldd" |
  while IFS= read -r library; do cp -L "$library" "$work/media/birdlib/"; done
test -x "$work/media/birdlib/ld-linux-x86-64.so.2"
(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOPROXY=off GOSUMDB=off go build -o "$work/media/routedscale" ./internal/integration/virtual/routedscale)
mkisofs -quiet -R -o "$work/fixture.iso" "$work/media"
git -C "$root" rev-parse HEAD > "$work/checkout"
git -C "$root" status --short > "$work/worktree-status"
go version > "$work/go-version"
uname -a > "$work/host"
lscpu -J > "$work/host-cpu.json"
sha256sum "$work/media/birdlib/"* "$work/media/routedscale" > "$work/native-tools.sha256"

bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
  --ro-bind "$SWITCHYARD_QEMU_ROOT" /toolkit --bind "$work" /work \
  --ro-bind "$SWITCHYARD_ALPINE_VIRT_IMAGE" /media/alpine.iso \
  --ro-bind "$root/internal/integration/virtual/routed_scale_serial.cjs" /work/serial.cjs \
  --chdir /work /bin/sh -ec '
    test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
    test ! -S /run/docker.sock
    LD_LIBRARY_PATH=/toolkit/usr/lib /toolkit/usr/bin/qemu-system-x86_64 --version | head -n 1
    node /work/serial.cjs "$@"
  ' sh "$nodes" "$parallel" "$seconds" "$repeats" "$warmup"
