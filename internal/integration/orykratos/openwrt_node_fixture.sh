# Sourced by the disposable local-control-plane fixture.
prepare_formal_openwrt_node() {
  : "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
  : "${SWITCHYARD_OPENWRT_BASE_IMAGE:?set the signed OpenWrt raw image}"
  : "${SWITCHYARD_OPENWRT_BASE_SHA256:?set the verified OpenWrt raw image digest}"
  test "$(id -u)" -ne 0
  test -r /dev/kvm && test -w /dev/kvm
  printf '%s  %s\n' "$SWITCHYARD_OPENWRT_BASE_SHA256" "$SWITCHYARD_OPENWRT_BASE_IMAGE" | sha256sum -c -
  test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
  mkdir -m 0700 "$work/openwrt-payload" "$work/openwrt-exchange"
  cp "$work/switchyard" "$work/openwrt-payload/switchyard"
  cp "$root/internal/integration/virtual/openwrt_formal_node_guest.sh" "$work/openwrt-payload/verify.sh"
  cp "$root/internal/integration/virtual/openwrt_formal_reboot_guest.sh" "$work/openwrt-payload/verify-reboot.sh"
  cp "$root/internal/platform/openwrt/native/switchyard_fw4" "$work/openwrt-payload/switchyard_fw4"
  printf '{"leaseId":"probe","networkInterface":"swy_probe"}\n' > "$work/openwrt-payload/openwrt-lease.json"
  case "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" in
    traffic|traffic-uci|traffic-luci|routed-lease)
      . "$root/internal/integration/orykratos/openwrt_packet_fixture.sh"
      prepare_openwrt_packet_fixture
      if [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" = routed-lease ]; then
        cp "$root/internal/integration/virtual/openwrt_routed_lease_guest.sh" "$work/openwrt-payload/routed-lease.sh"
        cp "$root/internal/integration/virtual/openwrt_report_guest.sh" "$work/openwrt-payload/report.sh"
        if [ "${SWITCHYARD_OPENWRT_ROUTED_REBOOT:-0}" = 1 ]; then
          cp "$root/internal/integration/virtual/openwrt_routed_reboot_guest.sh" "$work/openwrt-payload/routed-reboot.sh"
        fi
      fi
      ;;
    signed-receipt) cp "$root/internal/integration/virtual/openwrt_report_guest.sh" "$work/openwrt-payload/report.sh" ;;
    successor)
      . "$root/internal/integration/orykratos/openwrt_packet_fixture.sh"
      prepare_openwrt_packet_fixture
      cp "$root/internal/integration/virtual/openwrt_report_guest.sh" "$work/openwrt-payload/report.sh"
      cp "$root/internal/integration/virtual/openwrt_successor_guest.sh" "$work/openwrt-payload/successor.sh"
      ;;
    health) cp "$root/internal/integration/virtual/openwrt_fw4_health_guest.sh" "$work/openwrt-payload/health.sh" ;;
    normal|timeout|conflict|confirmed-reboot|pending-reboot) ;;
    *) return 1 ;;
  esac
  if [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" = traffic-luci ]; then
    : "${SWITCHYARD_OPENWRT_CHROMIUM:?set a pinned Chromium executable for the LuCI fixture}"
    test -x "$SWITCHYARD_OPENWRT_CHROMIUM"
    openssl rand -hex 24 > "$work/openwrt-exchange/browser-password"
    install -m 0400 "$work/openwrt-exchange/browser-password" "$work/openwrt-payload/browser-password"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=openwrt.internal' \
      -addext 'subjectAltName=DNS:openwrt.internal' -keyout "$work/openwrt-payload/luci.key" \
      -out "$work/openwrt-payload/luci.crt" >/dev/null 2>&1
    openssl x509 -in "$work/openwrt-payload/luci.crt" -pubkey -noout | openssl pkey -pubin -outform der |
      openssl dgst -sha256 -binary | openssl base64 -A > "$work/openwrt-exchange/browser-pin"
  fi
  printf '%s\n' "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" > "$work/openwrt-payload/profile"
}

exercise_formal_openwrt_node() {
  for attempt in $(seq 1 150); do
    if docker exec --user 10000 "$ory" test -f /tmp/swy-openwrt-node/ready; then break; fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .2
  done
  docker exec --user 10000 "$ory" test -f /tmp/swy-openwrt-node/ready
  docker cp "$ory:/tmp/swy-openwrt-node" "$work/openwrt-payload/swy-openwrt-node"
  mkfs.ext4 -q -d "$work/openwrt-payload" "$work/openwrt-exchange/payload.img" 128M
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none
  case "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" in
    confirmed-reboot|pending-reboot) set -- ;;
    traffic|traffic-uci|traffic-luci|successor|routed-lease)
      run_openwrt_packet_peers
      set -- \
        -netdev dgram,id=ingress,local.type=unix,local.path=/exchange/in-router.sock,remote.type=unix,remote.path=/exchange/in-peer.sock \
        -device virtio-net-pci,netdev=ingress,mac=52:54:00:31:00:01 \
        -netdev dgram,id=egress,local.type=unix,local.path=/exchange/out-router.sock,remote.type=unix,remote.path=/exchange/out-peer.sock \
        -device virtio-net-pci,netdev=egress,mac=52:54:00:31:00:02
      if [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" != successor ] &&
         { [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" != routed-lease ] || [ "${SWITCHYARD_OPENWRT_ROUTED_REBOOT:-0}" != 1 ]; }; then
        set -- -no-reboot "$@"
      fi
      ;;
    *) set -- -no-reboot ;;
  esac
  if [ "${final_topology:-0}" = 1 ]; then
    touch "$work/gns3/openwrt-media-ready"
    run_formal_openwrt_console
    return
  fi
  openwrt_management=user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2
  if [ "${SWITCHYARD_OPENWRT_TEST_APPLY:-normal}" = traffic-luci ]; then
    openwrt_management="$openwrt_management,hostfwd=unix:/exchange/luci.sock-10.0.2.15:443"
  fi
  openwrt=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 1g --tmpfs /tmp:rw,nosuid,nodev,size=192m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/openwrt-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_OPENWRT_BASE_IMAGE,target=/openwrt.img,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -m 512 -smp 2 -nodefaults -display none \
    -L /toolkit/usr/share/qemu -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -snapshot -drive if=virtio,format=raw,file=/openwrt.img -drive if=virtio,format=raw,readonly=on,file=/exchange/payload.img \
    -netdev "$openwrt_management" -device virtio-net-pci,netdev=management "$@")
  case "$openwrt" in *[!0-9a-f]*|'') openwrt=''; return 1 ;; esac
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$openwrt")" = "container:$pg|false|0"
  docker start "$openwrt" >/dev/null
  run_formal_openwrt_console
}

run_formal_openwrt_console() {
  console_status=0
  node "$root/internal/integration/virtual/openwrt_formal_node_console.cjs" "$work/openwrt-exchange" "$ory" || console_status=$?
  if [ -n "${SWITCHYARD_OPENWRT_TEST_SERIAL_COPY:-}" ] && [ -f "$work/openwrt-exchange/native.serial" ]; then
    install -m 0600 "$work/openwrt-exchange/native.serial" "$SWITCHYARD_OPENWRT_TEST_SERIAL_COPY"
  fi
  if [ "$console_status" -ne 0 ]; then
    if [ -n "$openwrt" ]; then docker logs --tail 20 "$openwrt" >&2; fi
    if [ "${final_topology:-0}" = 1 ]; then docker logs --tail 20 "$final_gns3_container" >&2 || :; fi
    if [ -f "$work/openwrt-exchange/native.serial" ]; then tail -32 "$work/openwrt-exchange/native.serial" >&2; fi
    if [ -n "$openwrt_packet_ingress_pid" ]; then
      cat "$work/openwrt-exchange/packet-in.log" "$work/openwrt-exchange/packet-out.log" >&2
    fi
    return 1
  fi
  if [ -n "$openwrt_packet_ingress_pid" ]; then finish_openwrt_packet_peers; fi
  sha256sum "$work/openwrt-exchange/native.serial"
}
