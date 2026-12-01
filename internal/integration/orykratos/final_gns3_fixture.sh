#!/bin/sh
# Sourced for the final three-platform topology in the network-none fixture.

prepare_final_topology() {
  : "${SWITCHYARD_GNS3_ROOT:?set the private GNS3 virtualenv directory}"
  : "${SWITCHYARD_QEMU_ROOT:?set the verified QEMU toolkit}"
  : "${SWITCHYARD_UBRIDGE:?set the verified uBridge executable}"
  : "${SWITCHYARD_ALPINE_VIRT_IMAGE:?set the verified Alpine virt ISO}"
  test -x "$SWITCHYARD_GNS3_ROOT/bin/gns3server" && test -x "$SWITCHYARD_UBRIDGE"
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none

  prepare_formal_opnsense_node
  cp "$pf_fixture/mixed_work_opnsense_guest.sh" "$work/pf-iso/mixed-work.sh"
  prepare_formal_openwrt_node
  chmod 0755 "$work/ethernetlab"
  start_native_node routed
  native_ip=/tmp/native-toolkit/ip
  start_routed_peer ''
  mixed_sender=$peer_container
  start_routed_peer ''
  mixed_exit=$peer_container
  build_final_topology_media
  configure_final_mixed_packet_peers
  start_final_gns3
  node "$root/internal/integration/virtual/final_gns3_linux_console.cjs" "$work/gns3" &
  final_linux_console=$!
  wait_final_file linux-readback.json 1200
  publish_final_linux_readback
}

build_final_topology_media() {
  local media="$work/gns3/linux-media" images="$work/gns3/images/QEMU"
  mkdir -p "$images" "$work/gns3/projects" "$media"
  . "$root/internal/integration/virtual/linux_wireguard_media.sh"
  stage_wireguard_alpine_media "$work/gns3" "$media"
  cp "$work/gns3/boot/vmlinuz-virt" "$work/gns3/boot/initramfs-virt" "$images/"
  # The base images are read only. GNS3 creates writable linked clones.
  : > "$images/alpine-virt.iso"
  : > "$images/opnsense-lab.qcow2"
  qemu-img convert -f raw -O qcow2 "$SWITCHYARD_OPENWRT_BASE_IMAGE" "$images/openwrt-lab.qcow2"
  chmod 0400 "$images/openwrt-lab.qcow2"
  cp -R "$work/native-toolkit" "$media/"
  cp "$work/switchyard" "$media/"
  cp "$root/internal/integration/virtual/routed_native_baseline.sh" \
    "$root/internal/integration/virtual/final_gns3_linux_guest.sh" "$media/"
  mkisofs -quiet -R -o "$work/gns3/linux-payload.iso" "$media"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - ethernetlab | docker cp - "$mixed_sender:/tmp"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - ethernetlab | docker cp - "$mixed_exit:/tmp"
}

configure_final_mixed_packet_peers() {
  docker exec "$mixed_sender" "$native_ip" link add lan-peer type veth peer name wire-in
  for iface in lan-peer wire-in; do docker exec "$mixed_sender" "$native_ip" link set "$iface" up; done
  for addr in 192.0.2.2/24 192.0.2.3/24; do docker exec "$mixed_sender" "$native_ip" addr add "$addr" dev lan-peer; done
  for addr in 2001:db8:1::2/64 2001:db8:1::3/64; do docker exec "$mixed_sender" "$native_ip" -6 addr add "$addr" dev lan-peer nodad; done
  docker exec "$mixed_sender" "$native_ip" -4 route add 203.0.113.80/32 via 192.0.2.1
  docker exec "$mixed_sender" "$native_ip" -6 route add 2001:db8:80::1/128 via 2001:db8:1::1

  docker exec "$mixed_exit" "$native_ip" link add exit-lan type veth peer name wire-exit
  for iface in exit-lan wire-exit; do docker exec "$mixed_exit" "$native_ip" link set "$iface" up; done
  for addr in 203.0.113.66/28 203.0.113.67/28 203.0.113.80/32; do docker exec "$mixed_exit" "$native_ip" addr add "$addr" dev exit-lan; done
  for addr in 2001:db8:300::66/64 2001:db8:300::67/64; do docker exec "$mixed_exit" "$native_ip" -6 addr add "$addr" dev exit-lan nodad; done
  docker exec "$mixed_exit" "$native_ip" link set lo up
  docker exec "$mixed_exit" "$native_ip" -6 addr add 2001:db8:80::1/128 dev lo nodad
  docker exec "$mixed_exit" "$native_ip" -4 route add 192.0.2.0/24 via 203.0.113.65
  docker exec "$mixed_exit" "$native_ip" -6 route add 2001:db8:1::/64 via 2001:db8:300::65
  local ethtool=/tmp/native-toolkit/ethtool
  for iface in lan-peer wire-in; do docker exec "$mixed_sender" "$ethtool" -K "$iface" tx off tso off gso off gro off; done
  for iface in exit-lan wire-exit; do docker exec "$mixed_exit" "$ethtool" -K "$iface" tx off tso off gso off gro off; done
  docker exec -d "$mixed_exit" /tmp/ethernetlab serve \
    203.0.113.80:18081 203.0.113.80:18082 '[2001:db8:80::1]:18081' '[2001:db8:80::1]:18082'
  start_mixed_relay "$mixed_sender" wire-in ingress
  start_mixed_relay "$mixed_exit" wire-exit exit
}

start_final_gns3() {
  # Import a disposable filesystem skeleton so the read-only host toolchain
  # uses its own dynamic linker. Docker still supplies this container's /proc
  # and /dev and joins only the dedicated control network namespace.
  local skeleton="$work/gns3-root" container_user
  container_user="$(id -u):$(id -g)"
  set --
  if docker info --format '{{json .SecurityOptions}}' | grep -q '"name=rootless"'; then
    container_user=0:0
  else
    set -- --group-add "$(stat -c %g /dev/kvm)"
  fi
  mkdir -p "$skeleton/usr" "$skeleton/dev" "$skeleton/proc" "$skeleton/sys" "$skeleton/tmp" "$skeleton/work" "$skeleton/etc"
  chmod 0755 "$skeleton" "$skeleton/usr" "$skeleton/dev" "$skeleton/proc" "$skeleton/sys" "$skeleton/tmp" "$skeleton/work" "$skeleton/etc"
  ln -s usr/bin "$skeleton/bin"
  ln -s usr/lib "$skeleton/lib"
  ln -s usr/lib "$skeleton/lib64"
  final_gns3_image=$(tar -C "$skeleton" --owner=0 --group=0 --numeric-owner -cf - . | docker import --message 'disposable Switchyard GNS3 appliance test skeleton' -)
  case "$final_gns3_image" in sha256:[0-9a-f]*) ;; *) final_gns3_image=''; return 1 ;; esac
  cat > "$work/gns3/qemu-system-x86_64" <<'QEMU'
#!/bin/sh
set -eu
export LD_LIBRARY_PATH=/toolkit/usr/lib
if [ "${1:-}" = -name ]; then
  case "${2:-}" in
    openwrt)
      set -- -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management "$@"
      ;;
    opnsense)
      # The real recovery service needs UFS writes to be durable. Set the
      # cache mode only on GNS3's linked boot disk, leaving the media read only.
      remaining=$#
      changed=0
      while [ "$remaining" -gt 0 ]; do
        argument=$1
        shift
        remaining=$((remaining - 1))
        case "$argument" in
          file=/work/gns3/projects/*/hda_disk.qcow2,*id=drive0)
            case "$argument" in *,cache=*) exit 2 ;; esac
            argument="$argument,cache=writethrough"
            changed=$((changed + 1))
            ;;
        esac
        set -- "$@" "$argument"
      done
      test "$changed" -eq 1
      ;;
  esac
fi
exec /toolkit/usr/bin/qemu-system-x86_64 -L /toolkit/usr/share/qemu "$@"
QEMU
  chmod 0700 "$work/gns3/qemu-system-x86_64"
  ln -s /usr/bin/qemu-img "$work/gns3/qemu-img"
  cat > "$work/gns3/gns3.conf" <<'CONFIG'
[Server]
host = 127.0.0.1
port = 18719
images_path = /work/gns3/images
projects_path = /work/gns3/projects
ubridge_path = /work/gns3/ubridge
report_errors = false
local = true
[Qemu]
enable_kvm = true
require_kvm = true
allow_unsafe_options = true
CONFIG
  cp "$SWITCHYARD_UBRIDGE" "$work/gns3/ubridge"
  cp "$root/internal/integration/virtual/final_gns3_topology.cjs" "$work/gns3/topology.cjs"
  final_gns3_container=$(docker create --pull=never --network "container:$pg" --user "$container_user" "$@" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --memory 5g --pids-limit 256 --tmpfs /tmp:rw,nosuid,nodev,size=128m,mode=1777 \
    --mount type=bind,source=/usr,target=/usr,readonly \
    --mount "type=bind,source=$work/gns3,target=/work/gns3" \
    --mount "type=bind,source=$work/pf-exchange,target=/work/pf-exchange" \
    --mount "type=bind,source=$work/openwrt-exchange,target=/work/openwrt-exchange" \
    --mount "type=bind,source=$work/ethernetlab,target=/work/ethernetlab,readonly" \
    --mount "type=bind,source=$SWITCHYARD_GNS3_ROOT,target=$SWITCHYARD_GNS3_ROOT,readonly" \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=$SWITCHYARD_OPNSENSE_LAB_DISK,target=/work/gns3/images/QEMU/opnsense-lab.qcow2,readonly" \
    --mount "type=bind,source=$SWITCHYARD_ALPINE_VIRT_IMAGE,target=/work/gns3/images/QEMU/alpine-virt.iso,readonly" \
    --workdir /work --env PATH=/work/gns3:/usr/bin --env HOME=/tmp --env OPENSSL_CONF=/dev/null \
    --entrypoint /usr/bin/node "$final_gns3_image" /work/gns3/topology.cjs "$SWITCHYARD_GNS3_ROOT/bin/gns3server")
  case "$final_gns3_container" in *[!0-9a-f]*|'') final_gns3_container=''; return 1 ;; esac
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{len .HostConfig.PortBindings}}' "$final_gns3_container")" = "container:$pg|false|0"
  docker start "$final_gns3_container" >/dev/null
}

wait_final_file() {
  local marker=$1 attempts=$2
  for attempt in $(seq 1 "$attempts"); do
    if [ -f "$work/gns3/$marker" ]; then return; fi
    if [ -f "$work/gns3/failed" ] || [ -f "$work/gns3/linux-failed" ]; then break; fi
    if [ -n "$control_test" ] && ! kill -0 "$control_test" 2>/dev/null; then break; fi
    if [ "$(docker inspect --format '{{.State.Running}}' "$final_gns3_container")" != true ]; then break; fi
    sleep .1
  done
  echo "GNS3 did not reach $marker" >&2
  docker logs --tail 35 "$final_gns3_container" >&2 || :
  tail -25 "$work/gns3/server.log" >&2 || :
  tail -20 "$work/gns3/linux.serial" >&2 || :
  return 1
}

publish_final_linux_readback() {
  local readback="$work/gns3/linux-readback.json"
  jq -ec '.scope | select(.device > 0 and .inode > 0)' "$readback" > "$work/routed-native-scope.json"
  write_host_route_compile_inputs "$(jq -er .classification "$readback")" "$(jq -er .forwarding "$readback")" "$(jq -er .nft "$readback")"
  jq -ec --slurpfile observed "$readback" '
    def connected: .[] | select(.dev == "lan" and .gateway == null and ((.table // "main") == "main")) |
      {interface:.dev,prefix:.dst};
    .schemaVersion = "switchyard.compile-host-capabilities.v2" |
    .nodes[0] |= (.nodeId = "n1" | .namespaceId = "ns" |
      .return = {table:254,transitRoutingContextId:"table-254",directRoutes:[($observed[0].return4 | connected), ($observed[0].return6 | connected)]}) |
    select(.nodes[0].return.directRoutes | length == 2)' "$work/route-capabilities.json" > "$work/mixed-linux-capabilities.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - routed-native-scope.json mixed-linux-capabilities.json | docker cp - "$ory:/tmp"
}

exercise_final_topology() {
  wait_published_node_marker pf-node-client/ready
  docker cp "$ory:/tmp/pf-node-client" "$work/pf-iso/pf-node-client"
  mkisofs -quiet -R -o "$work/pf-exchange/observer.iso" "$work/pf-iso"
  touch "$work/gns3/pf-media-ready"
  node "$pf_fixture/mixed_work_console.cjs" "$work/pf-exchange" "$ory" '' &
  mixed_console=$!
  for port in 18081 18082; do
    docker exec "$mixed_exit" /tmp/ethernetlab probe 203.0.113.66 "203.0.113.80:$port" allow
    docker exec "$mixed_exit" /tmp/ethernetlab probe 2001:db8:300::66 "[2001:db8:80::1]:$port" allow
  done
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
  wait_mixed_marker mixed-linux-start 780
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf "$work/gns3/linux-client.tar" linux-stage-fixture
  touch "$work/gns3/linux-client-ready"
  wait_final_file linux-following 150
  wait_mixed_marker mixed-work-confirmed 650
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
  touch "$work/gns3/suspend-transit"
  wait_final_file transit-down 100
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
  touch "$work/gns3/resume-transit"
  wait_final_file transit-up 100
  # The GNS3 link reports up before both guests relearn IPv6 neighbors.
  wait_final_transit_packets
  touch "$work/gns3/linux-read-rules" "$work/pf-exchange/traffic-complete"
  wait "$final_linux_console"
  final_linux_console=''
  wait "$mixed_console"
  mixed_console=''
  docker exec --user 10000 "$ory" touch /tmp/mixed-packets-verified
  exercise_formal_openwrt_node
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  if [ "$routed_console" = 4 ]; then
    run_control_browser
    docker exec --user 10000 "$ory" sh -c 'printf "verified\n" > /tmp/console-done'
  fi
  touch "$work/gns3/complete"
  docker wait "$final_gns3_container" | grep -qx '0'
  cat "$work/gns3/topology.json"
  docker logs "$final_gns3_container"
  sha256sum "$work/gns3/server.log" "$work/gns3/linux.serial" "$work/pf-exchange/opnsense.serial"
}

wait_final_transit_packets() {
  local attempt
  for attempt in $(seq 1 8); do
    if mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081 &&
       mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081; then
      return
    fi
    sleep .25
  done
  echo 'GNS3 transit did not resume both TCP paths after link restoration' >&2
  return 1
}
