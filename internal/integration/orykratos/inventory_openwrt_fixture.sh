#!/bin/sh
# Sourced only in the existing disposable network-none control-plane lab.
prepare_inventory_openwrt() {
  : "${SWITCHYARD_OPENWRT_BASE_IMAGE:?verified OpenWrt raw image required}"
  : "${SWITCHYARD_OPENWRT_BASE_SHA256:?verified image checksum required}"
  : "${SWITCHYARD_QEMU_ROOT:?isolated QEMU toolkit required}"
  test -r /dev/kvm && test -w /dev/kvm
  test "$(sha256sum "$SWITCHYARD_OPENWRT_BASE_IMAGE" | cut -d ' ' -f1)" = "$SWITCHYARD_OPENWRT_BASE_SHA256"
  mkdir -m 0700 "$work/inventory-openwrt-payload" "$work/inventory-openwrt-exchange"
  cp "$work/switchyard" "$work/inventory-openwrt-payload/switchyard"
  cp "$root/internal/integration/virtual/openwrt_inventory_formal_guest.sh" "$work/inventory-openwrt-payload/verify.sh"
}

exercise_inventory_openwrt() {
  wait_published_node_marker inventory-native-ready
  docker cp "$ory:/tmp/inventory-node-fixture" "$work/inventory-openwrt-payload/"
  mkfs.ext4 -q -d "$work/inventory-openwrt-payload" "$work/inventory-openwrt-exchange/payload.img" 128M
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none
  openwrt=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 1g --tmpfs /tmp:rw,nosuid,nodev,size=192m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/inventory-openwrt-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_OPENWRT_BASE_IMAGE,target=/openwrt.img,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -m 512 -smp 2 -nodefaults -display none \
    -L /toolkit/usr/share/qemu -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -snapshot -drive if=virtio,format=raw,file=/openwrt.img -drive if=virtio,format=raw,readonly=on,file=/exchange/payload.img \
    -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management)
  case "$openwrt" in *[!0-9a-f]*|'') openwrt=''; return 1 ;; esac
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$openwrt")" = "container:$pg|false|0"
  docker start "$openwrt" >/dev/null
  result=0
  node "$root/internal/integration/virtual/openwrt_inventory_formal_console.cjs" "$work/inventory-openwrt-exchange" "$ory" || result=$?
  if [ -n "${SWITCHYARD_OPENWRT_TEST_SERIAL_COPY:-}" ] && [ -f "$work/inventory-openwrt-exchange/native.serial" ]; then
    install -m 0600 "$work/inventory-openwrt-exchange/native.serial" "$SWITCHYARD_OPENWRT_TEST_SERIAL_COPY"
  fi
  if [ "$result" != 0 ]; then
    docker logs --tail 15 "$openwrt" >&2
    tail -35 "$work/inventory-openwrt-exchange/native.serial" >&2
    return 1
  fi
  sha256sum "$work/inventory-openwrt-exchange/native.serial"
}
