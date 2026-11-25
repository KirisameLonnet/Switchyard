# Sourced by the disposable local-control-plane fixture.
prepare_formal_wireguard_node() {
  : "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
  test "$(id -u)" -ne 0
  test -r /dev/kvm && test -w /dev/kvm
  test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none
  case "$(docker info --format '{{json .SecurityOptions}}')" in
    *rootless*) ;;
    *) echo 'the WireGuard guest fixture requires rootless Docker' >&2; return 1 ;;
  esac
  mkdir -m 0700 "$work/wg-iso" "$work/wg-exchange"
  virtual="$root/internal/integration/virtual"
  . "$virtual/linux_wireguard_media.sh"
  stage_wireguard_alpine_media "$work/wg-exchange" "$work/wg-iso"
  for part in direct program formal; do
    cp "$virtual/linux_wireguard_${part}_guest.sh" "$work/wg-iso/$part.sh"
  done
  if [ "$mode" != serve-wireguard-node ]; then
    cp "$virtual/linux_wireguard_interval_guest.sh" "$work/wg-iso/interval.sh"
    cp "$virtual/linux_wireguard_interval_program_guest.sh" "$work/wg-iso/interval-program.sh"
  fi
  if [ "$mode" = serve-wireguard-choice-node ]; then
    cp "$virtual/linux_wireguard_choice_guest.sh" "$work/wg-iso/choice.sh"
  fi
  cp "$virtual/linux_wireguard_guest.sh" "$work/wg-iso/fixture.sh"
  cp "$work/switchyard" "$work/wg-iso/switchyard"
  touch "$work/wg-iso/export-inputs"
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build \
    -o "$work/wg-iso/routedprobe" ./internal/integration/linux/routedprobe
  GOOS=linux GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -tags switchyard_isolated_test -c \
    -o "$work/wg-iso/wireguard-program.test" ./internal/platform/linuxnft
}

exercise_formal_wireguard_node() {
  for attempt in $(seq 1 150); do
    if docker exec --user 10000 "$ory" test -f /tmp/wg-client-ready; then break; fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .2
  done
  docker exec --user 10000 "$ory" test -f /tmp/wg-client-ready
  docker cp "$ory:/tmp/wg-node-client" "$work/wg-iso/wg-client"
  mkisofs -quiet -R -o "$work/wg-exchange/fixture.iso" "$work/wg-iso"
  wireguard=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 1536m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/wg-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_ALPINE_VIRT_IMAGE,target=/alpine.iso,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -enable-kvm -cpu host -m 768 -no-reboot -L /toolkit/usr/share/qemu \
    -display none -monitor none -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -kernel /exchange/boot/vmlinuz-virt -initrd /exchange/boot/initramfs-virt -cdrom /alpine.iso \
    -drive file=/exchange/fixture.iso,format=raw,if=ide,index=3,media=cdrom,readonly=on \
    -append 'console=ttyS0,115200 quiet modules=loop,squashfs,sd-mod,cdrom,sr-mod alpine_dev=sr0:iso9660' \
    -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management)
  case "$wireguard" in *[!0-9a-f]*|'') wireguard=''; return 1 ;; esac
  state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$wireguard")
  test "$state" = "container:$pg|false|0"
  docker start "$wireguard" >/dev/null
  if ! node "$virtual/linux_wireguard_formal_console.cjs" "$work/wg-exchange" "$ory" "$mode"; then
    docker logs --tail 20 "$wireguard" >&2
    if [ -f "$work/wg-exchange/native.serial" ]; then
      tail -35 "$work/wg-exchange/native.serial" | sed '/^[A-Za-z0-9+/=]\{100,\}/d; /^SWY_WG_FROZEN_INPUTS=/d' >&2
    fi
    return 1
  fi
  sha256sum "$work/wg-exchange/native.serial"
}
