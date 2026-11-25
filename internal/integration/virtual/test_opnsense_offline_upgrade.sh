#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
mode=${1:-upgrade}
case "$mode" in
  upgrade|export-lab) stages='sets packages verify' ;;
  inspect) stages='sets packages inspect' ;;
  rollback-scope) stages='sets packages inspect' ;;
  scoped-rule|scoped-batch|scoped-packet-path|scoped-compile|scoped-compile-v6) stages='sets packages inspect' ;;
  *) exit 2 ;;
esac
if [ "$mode" = export-lab ]; then
  : "${SWITCHYARD_OPNSENSE_LAB_DISK:?set a new absolute path for the verified private lab disk}"
  case "$SWITCHYARD_OPNSENSE_LAB_DISK" in /*.qcow2) ;; *) exit 2 ;; esac
  test ! -e "$SWITCHYARD_OPNSENSE_LAB_DISK"
  test -d "$(dirname -- "$SWITCHYARD_OPNSENSE_LAB_DISK")"
fi
: "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
: "${SWITCHYARD_OPNSENSE_BASE_IMAGE:?set the signed OPNsense 26.1.6 Nano raw image}"
: "${SWITCHYARD_OPNSENSE_OFFLINE_ISO:?set the 26.1.11 signed sets and packages media}"
test "$(id -u)" -ne 0
test -r /dev/kvm && test -w /dev/kvm
test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
command -v qemu-img >/dev/null

# The release signatures and signed package closure used to prepare these
# inputs are recorded in the verification evidence. The guest also uses
# OPNsense's signature-checking updater and fingerprint-pinned pkg client.
printf '%s  %s\n' 0ca821a4d785be4180b7509a231a118225234fe437e8ccb60a560b7997b5bbb4 "$SWITCHYARD_OPNSENSE_BASE_IMAGE" | sha256sum -c -
printf '%s  %s\n' 93c90f1392a7161f2b6091846eaa02443d0fb309590f77c34c5fa6b6b6bb9da7 "$SWITCHYARD_OPNSENSE_OFFLINE_ISO" | sha256sum -c -

work=$(mktemp -d "${TMPDIR:-/tmp}/switchyard-opnsense-upgrade.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
if [ "$mode" != upgrade ] && [ "$mode" != export-lab ]; then
  mkdir "$work/observer"
  (cd "$root" && GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -o "$work/observer/switchyard" ./cmd/switchyard)
  cp "$root/internal/integration/virtual/opnsense_observe_guest.sh" "$work/observer/observe.sh"
  if [ "$1" = rollback-scope ]; then
    cp "$root/internal/integration/virtual/opnsense_rollback_scope_guest.sh" "$work/observer/rollback-scope.sh"
  fi
  if [ "$1" = scoped-rule ] || [ "$1" = scoped-batch ] || [ "$1" = scoped-packet-path ] || [ "$1" = scoped-compile ] || [ "$1" = scoped-compile-v6 ]; then
    cp "$root/internal/integration/virtual/opnsense_scoped_rule_guest.sh" "$work/observer/scoped-rule.sh"
    cp "$root/internal/platform/opnsense/native/scoped_filter.php" "$work/observer/scoped-filter.php"
  fi
  if [ "$1" = scoped-batch ]; then
    cp "$root/internal/integration/virtual/opnsense_scoped_batch_guest.sh" "$work/observer/scoped-batch.sh"
    (cd "$root" && GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go test -c -o "$work/observer/opnsense.test" ./internal/platform/opnsense)
  fi
  if [ "$1" = scoped-packet-path ] || [ "$1" = scoped-compile ] || [ "$1" = scoped-compile-v6 ]; then
    cp "$root/internal/integration/virtual/opnsense_scoped_packet_path_guest.sh" "$work/observer/scoped-packet-path.sh"
    (cd "$root" && GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build -o "$work/observer/pf-traffic" ./internal/integration/virtual/pftraffic)
  fi
  if [ "$1" = scoped-compile ]; then
    touch "$work/observer/emit-compile-evidence"
  fi
  if [ "$1" = scoped-compile-v6 ]; then
    cp "$root/internal/integration/virtual/opnsense_scoped_ipv6_guest.sh" "$work/observer/scoped-packet-ipv6.sh"
  fi
  mkisofs -quiet -R -o "$work/observer.iso" "$work/observer"
  rm -r -- "$work/observer"
fi
bwrap --unshare-all --die-with-parent --clearenv --setenv PATH /usr/bin \
  --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
  --dev /dev --dev-bind /dev/kvm /dev/kvm --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
  --ro-bind "$SWITCHYARD_QEMU_ROOT" /toolkit --bind "$work" /work \
  --ro-bind "$SWITCHYARD_OPNSENSE_BASE_IMAGE" /media/base.img \
  --ro-bind "$SWITCHYARD_OPNSENSE_OFFLINE_ISO" /media/offline.iso \
  --ro-bind "$root/internal/integration/virtual/opnsense_offline_console.cjs" /work/console.cjs \
  --chdir /work /bin/sh -ec '
    test "$(ip -j link show | jq -r "map(.ifname) | join(\",\")")" = lo
    test ! -S /run/docker.sock
    export LD_LIBRARY_PATH=/toolkit/usr/lib
    /toolkit/usr/bin/qemu-system-x86_64 --version | head -n 1
    qemu-img create -f qcow2 -F raw -b /media/base.img os.qcow2
    mode=$1
    shift
    for stage do
      if ! node console.cjs "$stage"; then
        tr "\r" "\n" < "/work/$stage-serial.log" | tail -45 >&2
        cat "/work/$stage-qemu.log" >&2
        exit 1
      fi
      sha256sum "$stage-serial.log"
      tr "\r" "\n" < "$stage-serial.log" |
        awk "(/^(Fetching (base|kernel)|Installing (base|kernel)|SwitchyardOffline repository update completed|14[.]3-RELEASE-p16|OPNsense 26[.]1[.]11_10 \(amd64\)|opnsense 26[.]1[.]11_10|frr10 10[.]6[.]1|os-frr 1[.]53_3|Status: Enabled|zebra version 10[.]6[.]1|bgpd version 10[.]6[.]1|26[.]1[.]11|SWY_GUEST_STEP_OK)/)"
      if [ "$stage" = inspect ]; then
        tr -d "\r" < "$stage-serial.log" | grep -E "^(native authenticated Automation|official observer|shipped OPNsense inspection|native (IPv6 UDP|scoped rule|scoped batch|gateway preflight|ingress boundary|scoped packets|savepoint response|unacknowledged rollback|explicit revert|rollback removed)|[{])" || :
        if [ "$mode" = scoped-compile ] || [ "$mode" = scoped-compile-v6 ]; then
          family=inet
          if [ "$mode" = scoped-compile-v6 ]; then family=inet6; fi
          tr -d "\r" < "$stage-serial.log" | jq -Rse --arg family "$family" '"'"'
            split("\n") | map(fromjson? | select(.switchyardFixture == "pf-scoped-release")) |
            length == 1 and (.[0].candidates | length == 2 and all(.rule.family == $family))
          '"'"' >/dev/null
        fi
      fi
    done
    if [ "$mode" = export-lab ]; then
      qemu-img convert -f qcow2 -O qcow2 /work/os.qcow2 /work/lab.qcow2
      qemu-img check /work/lab.qcow2
    fi
  ' sh "$mode" $stages
if [ "$mode" = export-lab ]; then
  target_dir=$(dirname -- "$SWITCHYARD_OPNSENSE_LAB_DISK")
  staging=$(mktemp "$target_dir/.switchyard-opnsense-lab.XXXXXX")
  if cp --sparse=always "$work/lab.qcow2" "$staging" && ln -T -- "$staging" "$SWITCHYARD_OPNSENSE_LAB_DISK"; then
    unlink -- "$staging"
    sha256sum "$SWITCHYARD_OPNSENSE_LAB_DISK"
  else
    unlink -- "$staging"
    exit 1
  fi
fi
