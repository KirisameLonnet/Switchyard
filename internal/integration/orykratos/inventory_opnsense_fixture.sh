#!/bin/sh
# Sourced only by the disposable network-none control-plane fixture.
prepare_inventory_opnsense() {
  : "${SWITCHYARD_OPNSENSE_LAB_DISK:?verified OPNsense lab disk required}"
  : "${SWITCHYARD_OPNSENSE_LAB_SHA256:?verified lab checksum required}"
  : "${SWITCHYARD_QEMU_ROOT:?isolated QEMU toolkit required}"
  test -r /dev/kvm && test -w /dev/kvm
  test "$(sha256sum "$SWITCHYARD_OPNSENSE_LAB_DISK" | cut -d ' ' -f1)" = "$SWITCHYARD_OPNSENSE_LAB_SHA256"
  mkdir -m 0700 "$work/inventory-pf-payload" "$work/inventory-pf-exchange"
  GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/inventory-pf-payload/switchyard" ./cmd/switchyard
  cp "$root/internal/integration/virtual/opnsense_inventory_formal_guest.sh" "$work/inventory-pf-payload/verify.sh"
}

exercise_inventory_opnsense() {
  wait_published_node_marker inventory-native-ready
  docker cp "$ory:/tmp/inventory-node-fixture" "$work/inventory-pf-payload/"
  mkisofs -quiet -R -o "$work/inventory-pf-exchange/payload.iso" "$work/inventory-pf-payload"
  qemu-img create -f qcow2 -F qcow2 -b "$SWITCHYARD_OPNSENSE_LAB_DISK" "$work/inventory-pf-exchange/os.qcow2" >/dev/null
  qemu-img rebase -u -F qcow2 -b /lab.qcow2 "$work/inventory-pf-exchange/os.qcow2"
  opnsense=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 3g --tmpfs /tmp:rw,nosuid,nodev,size=192m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/inventory-pf-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_OPNSENSE_LAB_DISK,target=/lab.qcow2,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -m 2048 -smp 2 -nodefaults -display none \
    -L /toolkit/usr/share/qemu -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -drive if=virtio,format=qcow2,cache=writethrough,file=/exchange/os.qcow2 \
    -drive if=virtio,format=raw,readonly=on,file=/exchange/payload.iso \
    -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management)
  case "$opnsense" in *[!0-9a-f]*|'') opnsense=''; return 1 ;; esac
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$opnsense")" = "container:$pg|false|0"
  docker start "$opnsense" >/dev/null
  result=0
  node "$root/internal/integration/virtual/openwrt_inventory_formal_console.cjs" "$work/inventory-pf-exchange" "$ory" opnsense || result=$?
  if [ -n "${SWITCHYARD_PF_TEST_SERIAL_COPY:-}" ] && [ -f "$work/inventory-pf-exchange/native.serial" ]; then
    install -m 0600 "$work/inventory-pf-exchange/native.serial" "$SWITCHYARD_PF_TEST_SERIAL_COPY"
  fi
  if [ "$result" != 0 ]; then
    docker logs --tail 15 "$opnsense" >&2
    tail -35 "$work/inventory-pf-exchange/native.serial" >&2
    return 1
  fi
  sha256sum "$work/inventory-pf-exchange/native.serial"
}
