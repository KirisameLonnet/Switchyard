# Sourced only for the disposable OpenWrt dual-stack data plane test.
prepare_openwrt_packet_fixture() {
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/ethernetlab" ./internal/integration/virtual/ethernetlab
  cp "$root/internal/integration/virtual/openwrt_packet_native_guest.sh" "$work/openwrt-payload/packets.sh"
}

run_openwrt_packet_peers() {
  openwrt_host_ns=$(readlink /proc/self/ns/net)
  launch_openwrt_packet_peer in > "$work/openwrt-exchange/packet-in.log" 2>&1 &
  openwrt_packet_ingress_pid=$!
  launch_openwrt_packet_peer out > "$work/openwrt-exchange/packet-out.log" 2>&1 &
  openwrt_packet_egress_pid=$!
  for packet_attempt in $(seq 1 50); do
    if [ -S "$work/openwrt-exchange/in-peer.sock" ] && [ -S "$work/openwrt-exchange/out-peer.sock" ]; then return; fi
    if ! kill -0 "$openwrt_packet_ingress_pid" || ! kill -0 "$openwrt_packet_egress_pid"; then break; fi
    sleep .1
  done
  cat "$work/openwrt-exchange/packet-in.log" "$work/openwrt-exchange/packet-out.log" >&2
  return 1
}

launch_openwrt_packet_peer() {
  local peer_name="/exchange/$1-router.sock"
  if [ "${final_topology:-0}" = 1 ]; then peer_name="/work/openwrt-exchange/$1-router.sock"; fi
  exec bwrap --unshare-all --die-with-parent --clearenv --uid 0 --gid 0 --cap-add CAP_NET_ADMIN --cap-add CAP_NET_RAW \
    --setenv PATH /usr/bin --setenv TEST_PARENT_NET_NS "$openwrt_host_ns" \
    --ro-bind /usr /usr --symlink usr/bin /bin --symlink usr/lib /lib --symlink usr/lib /lib64 \
    --dev /dev --proc /proc --tmpfs /run --tmpfs /tmp --tmpfs /etc \
    --bind "$work/openwrt-exchange" /exchange --ro-bind "$work/ethernetlab" /probe \
    --ro-bind "$root/internal/integration/virtual/openwrt_packet_peer.sh" /peer.sh \
    --chdir /exchange /bin/sh /peer.sh "$1" "${SWITCHYARD_OPENWRT_TEST_APPLY:-traffic}" "${SWITCHYARD_OPENWRT_ROUTED_REBOOT:-0}" "$peer_name"
}

finish_openwrt_packet_peers() {
  wait "$openwrt_packet_ingress_pid"
  openwrt_packet_ingress_pid=''
  kill -0 "$openwrt_packet_egress_pid"
  cat "$work/openwrt-exchange/packet-in.log"
}
