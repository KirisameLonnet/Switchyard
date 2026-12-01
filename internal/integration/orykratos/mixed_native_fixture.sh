#!/bin/sh
# Sourced only for a disposable mixed Work with no host network attachment.

prepare_formal_mixed_nodes() {
  if [ "$mixed_fault" = linux-confirmed ]; then prepare_reverse_mixed_nodes; return; fi
  prepare_formal_opnsense_node
  cp "$pf_fixture/mixed_work_opnsense_guest.sh" "$work/pf-iso/mixed-work.sh"
  if [ "$mixed_fault" = recovery-source ] || [ "$mixed_fault" = recovery-takeover ]; then
    cp "$pf_fixture/mixed_work_recovery_guest.sh" "$work/pf-iso/mixed-recovery.sh"
    if [ "$mixed_fault" = recovery-takeover ]; then
      cp "$pf_fixture/mixed_work_takeover_guest.sh" "$work/pf-iso/mixed-takeover.sh"
      cp "$pf_fixture/mixed_work_upgrade_guest.sh" "$work/pf-iso/mixed-upgrade.sh"
      . "$root/internal/integration/orykratos/mixed_takeover_fixture.sh"
    fi
  fi
  if [ "$mixed_fault" = upgrade ]; then
    cp "$pf_fixture/mixed_work_upgrade_guest.sh" "$work/pf-iso/mixed-upgrade.sh"
    . "$root/internal/integration/orykratos/mixed_stage_upgrade_fixture.sh"
  fi
  if [ "$mixed_fault" = opnsense-unsigned ]; then
    cp "$pf_fixture/mixed_work_pf_fault_guest.sh" "$work/pf-iso/unsigned-fault.sh"
  fi
  if [ "$mixed_fault" = opnsense-confirmed ]; then
    cp "$pf_fixture/mixed_work_pf_conflict_guest.sh" "$work/pf-iso/confirmed-conflict.sh"
  fi
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/ethernetlab" ./internal/integration/virtual/ethernetlab
  chmod 0755 "$work/ethernetlab"

  start_native_node routed
  configure_routed_node lo routed-native-scope
  start_routed_peer lan-peer
  mixed_sender=$peer_container
  docker exec "$mixed_sender" "$native_ip" link set lan-peer mtu 1500
  docker exec "$mixed_sender" "$native_ip" addr add 192.0.2.2/24 dev lan-peer
  docker exec "$mixed_sender" "$native_ip" -6 addr add 2001:db8:1::2/64 dev lan-peer nodad
  docker exec "$mixed_sender" "$native_ip" addr add 192.0.2.3/24 dev lan-peer
  docker exec "$mixed_sender" "$native_ip" -6 addr add 2001:db8:1::3/64 dev lan-peer nodad
  for family in -4 -6; do
    docker exec "$node" "$native_ip" "$family" rule add priority 120 fwmark 0x13/0xff table 102
    docker exec "$node" "$native_ip" "$family" rule add priority 130 fwmark 0x13/0xff type unreachable
  done
  docker exec "$node" "$native_ip" -4 route add table 102 default via 198.51.100.2 dev chosen
  docker exec "$node" "$native_ip" -6 route add table 102 default via 2001:db8:2::2 dev chosen
  docker exec "$node" "$native_nft" add rule inet route_fixture pre ip saddr 192.0.2.3 meta mark set 0x13
  docker exec "$node" "$native_nft" add rule inet route_fixture pre ip6 saddr 2001:db8:1::3 meta mark set 0x13
  docker exec "$mixed_sender" "$native_ip" route add default via 192.0.2.1
  docker exec "$mixed_sender" "$native_ip" -6 route add default via 2001:db8:1::1
  # Only the installed classifier can select the BIRD table and bypass these
  # fail-closed main-table entries. They are local to this test namespace.
  docker exec "$node" "$native_ip" route add blackhole 203.0.113.80/32
  docker exec "$node" "$native_ip" -6 route add blackhole 2001:db8:80::1/128
  docker exec "$node" mkdir -m 0700 /tmp/linux-stage-journal
  if [ "$mixed_fault" = opnsense-confirmed ]; then prepare_mixed_guard_fault; fi
  if [ "$mixed_fault" = linux-unsigned ] || [ "$mixed_fault" = upgrade ]; then
    prepare_linux_stage_activation
  fi
  if [ "$mixed_fault" = linux-unsigned ]; then
    docker exec "$node" touch /tmp/linux-stage-stop-activation
  fi

  start_routed_peer ''
  mixed_exit=$peer_container
  docker exec "$mixed_exit" "$native_ip" link add exit-lan type veth peer name wire-exit
  docker exec "$mixed_exit" "$native_ip" link set exit-lan up
  docker exec "$mixed_exit" "$native_ip" link set wire-exit up
  for address in 203.0.113.66/28 203.0.113.67/28 203.0.113.80/32; do
    docker exec "$mixed_exit" "$native_ip" addr add "$address" dev exit-lan
  done
  for address in 2001:db8:300::66/64 2001:db8:300::67/64; do
    docker exec "$mixed_exit" "$native_ip" -6 addr add "$address" dev exit-lan nodad
  done
  # Keep the routed service address off the Ethernet interface so Linux
  # solicits the directly attached return gateway from an on-link source.
  docker exec "$mixed_exit" "$native_ip" link set lo up
  docker exec "$mixed_exit" "$native_ip" -6 addr add 2001:db8:80::1/128 dev lo nodad
  docker exec "$mixed_exit" "$native_ip" route add 192.0.2.0/24 via 203.0.113.65
  docker exec "$mixed_exit" "$native_ip" -6 route add 2001:db8:1::/64 via 2001:db8:300::65

  mixed_offload_tool=/tmp/native-toolkit/ethtool
  for iface in chosen peer_chosen; do docker exec "$node" "$mixed_offload_tool" -K "$iface" tx off tso off gso off gro off; done
  for iface in exit-lan wire-exit; do docker exec "$mixed_exit" "$mixed_offload_tool" -K "$iface" tx off tso off gso off gro off; done

  docker exec "$node" "$native_ip" -j -4 route get fibmatch 192.0.2.2 from 203.0.113.80 iif chosen > "$work/mixed-return4.json"
  docker exec "$node" "$native_ip" -j -6 route get fibmatch 2001:db8:1::2 from 2001:db8:80::1 iif chosen > "$work/mixed-return6.json"
  jq -ec --slurpfile four "$work/mixed-return4.json" --slurpfile six "$work/mixed-return6.json" '
    def connected: .[] | select(.dev == "lan" and .gateway == null and ((.table // "main") == "main")) |
      {interface:.dev,prefix:.dst};
    .schemaVersion = "switchyard.compile-host-capabilities.v2" |
    .nodes[0] |= (.nodeId = "n1" | .namespaceId = "ns" |
      .return = {table:254,transitRoutingContextId:"table-254",directRoutes:[($four[0] | connected), ($six[0] | connected)]}) |
    select(.nodes[0].return.directRoutes | length == 2)' "$work/route-capabilities.json" > "$work/mixed-linux-capabilities.json"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - mixed-linux-capabilities.json | docker cp - "$ory:/tmp"
  for peer in "$mixed_sender" "$mixed_exit"; do
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - ethernetlab | docker cp - "$peer:/tmp"
  done
  docker exec -d "$mixed_exit" /tmp/ethernetlab serve \
    203.0.113.80:18081 203.0.113.80:18082 '[2001:db8:80::1]:18081' '[2001:db8:80::1]:18082'
}

start_mixed_relay() {
  local namespace=$1 interface=$2 link=$3 relay peer_name
  peer_name="/exchange/$link.vm"
  if [ "${final_topology:-0}" = 1 ]; then peer_name="/work/pf-exchange/$link.vm"; fi
  relay=$(docker create --pull=never --network "container:$namespace" --cap-drop ALL --cap-add NET_RAW \
    --security-opt no-new-privileges --pids-limit 24 --memory 48m --tmpfs /var/lib/postgresql/data:rw,nosuid,nodev,size=1m \
    --mount "type=bind,source=$work/pf-exchange,target=/exchange" \
    --mount "type=bind,source=$work/ethernetlab,target=/ethernetlab,readonly" \
    --entrypoint /ethernetlab "$pgimage" link "$interface" "/exchange/$link.peer" "/exchange/$link.vm" "$peer_name")
  mixed_sidecars="$mixed_sidecars $relay"
  local state
  state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{len .HostConfig.PortBindings}}' "$relay")
  test "$state" = "container:$namespace|false|0"
  docker start "$relay" >/dev/null
  for attempt in $(seq 1 40); do
    if [ -S "$work/pf-exchange/$link.peer" ]; then return; fi
    sleep .1
  done
  docker logs "$relay" >&2
  return 1
}

start_mixed_opnsense() {
  wait_published_node_marker pf-node-client/ready
  docker cp "$ory:/tmp/pf-node-client" "$work/pf-iso/pf-node-client"
  mkisofs -quiet -R -o "$work/pf-exchange/observer.iso" "$work/pf-iso"
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none
  qemu-img create -f qcow2 -F qcow2 -b "$SWITCHYARD_OPNSENSE_LAB_DISK" "$work/pf-exchange/native.qcow2" >/dev/null
  qemu-img rebase -u -F qcow2 -b /lab.qcow2 "$work/pf-exchange/native.qcow2"
  opnsense=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 3g --tmpfs /tmp:rw,nosuid,nodev,size=192m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/pf-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_OPNSENSE_LAB_DISK,target=/lab.qcow2,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -m 2048 -smp 2 -nodefaults -display none -no-reboot \
    -L /toolkit/usr/share/qemu -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -drive if=virtio,format=qcow2,cache=writethrough,file=/exchange/native.qcow2 -drive if=virtio,format=raw,readonly=on,file=/exchange/observer.iso \
    -netdev dgram,id=transit,local.type=unix,local.path=/exchange/transit.vm,remote.type=unix,remote.path=/exchange/transit.peer \
    -device virtio-net-pci,netdev=transit,mac=52:54:00:12:34:10 \
    -netdev dgram,id=exit,local.type=unix,local.path=/exchange/exit.vm,remote.type=unix,remote.path=/exchange/exit.peer \
    -device virtio-net-pci,netdev=exit,mac=52:54:00:12:34:11 \
    -netdev user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2 -device virtio-net-pci,netdev=management)
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{len .HostConfig.PortBindings}}' "$opnsense")" = "container:$pg|false|0"
  docker start "$opnsense" >/dev/null
  node "$pf_fixture/mixed_work_console.cjs" "$work/pf-exchange" "$ory" "$mixed_fault" &
  mixed_console=$!
}

mixed_assert_packets() {
  local expected=$1 source=$2 destination=$3 port=$4
  if ! docker exec "$mixed_sender" /tmp/ethernetlab probe "$source" "$destination:$port" "$expected"; then
    if [ "$mixed_fault" = linux-confirmed ]; then
      docker exec "$node" "$native_ip" -6 neigh show >&2
      docker exec "$mixed_sender" "$native_ip" -6 neigh show >&2
      docker exec "$mixed_exit" "$native_ip" -6 neigh show >&2
    fi
    return 1
  fi
}

wait_mixed_marker() {
  local marker=$1 attempts=$2
  for attempt in $(seq 1 "$attempts"); do
    if docker exec --user 10000 "$ory" test -f "/tmp/$marker"; then return; fi
    if [ -f "$work/pf-exchange/opnsense-failed" ] || ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  printf 'mixed fixture did not reach %s\n' "$marker" >&2
  return 1
}

start_mixed_linux_follower() {
  docker exec -d "$node" /bin/sh -ec '
    printf "%s\n" "$$" > /tmp/mixed-linux-follower.pid
    exec /tmp/switchyard node-routed-follow-stages \
      --config /tmp/linux-stage-fixture/first.json --sign-key /tmp/linux-stage-fixture/signing.seed \
      >>/tmp/mixed-linux-follower.jsonl 2>>/tmp/mixed-linux-follower.err'
}

interrupt_mixed_linux_first_receipt() {
  for attempt in $(seq 1 440); do
    if docker exec "$node" test -s /tmp/linux-stage-activation-stopped; then break; fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .1
  done
  docker exec "$node" /bin/sh -ec '
    stopped=$(cat /tmp/linux-stage-activation-stopped)
    test "$stopped" = "$(cat /tmp/mixed-linux-follower.pid)"
    grep -q "^State:.*T (stopped)" "/proc/$stopped/status"
    kill -KILL "$stopped"
    rm /tmp/linux-stage-stop-activation
    set -- /tmp/linux-stage-journal/route-activate-*.json
    test "$#" -eq 1
    cat "$1"
  ' > "$work/mixed-linux-interrupted.json"
  jq -ce 'select(.receipt == null and (.intent.batchId | length == 64)) | .intent.permit' \
    "$work/mixed-linux-interrupted.json" > "$work/mixed-unsigned-activation.json"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - mixed-unsigned-activation.json | docker cp - "$node:/tmp"
  tar -C "$work" --owner=10000 --group=10000 --numeric-owner -cf - mixed-unsigned-activation.json | docker cp - "$ory:/tmp"
  echo 'Linux activation was killed after the native write and before signing its first receipt'
}

exercise_mixed_first_receipt_gap() {
  local packet_state=deny
  if [ "$mixed_fault" = linux-unsigned ]; then
    interrupt_mixed_linux_first_receipt
    packet_state=allow
  fi
  wait_mixed_marker mixed-unsigned-checked 440
  mixed_assert_packets "$packet_state" 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets "$packet_state" 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082 &
  local deny_ipv4=$!
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082 &
  local deny_ipv6=$!
  wait "$deny_ipv4"
  wait "$deny_ipv6"
  if [ "$mixed_fault" = linux-unsigned ]; then
    docker exec "$node" /tmp/switchyard node-routed-activate-ingress --config /tmp/linux-stage-fixture/first.json \
      --sign-key /tmp/linux-stage-fixture/signing.seed --permit /tmp/mixed-unsigned-activation.json > "$work/linux-restarted-receipt.json"
    jq -e --slurpfile original "$work/mixed-unsigned-activation.json" \
      '.receipt.permit == $original[0] and (.signature | length > 0)' "$work/linux-restarted-receipt.json" >/dev/null
    start_mixed_linux_follower
  else
    wait_mixed_marker mixed-unsigned-expired 500
    touch "$work/pf-exchange/resume-unsigned"
  fi
}

exercise_formal_mixed_nodes() {
  if [ "$mixed_fault" = linux-confirmed ]; then
    start_mixed_relay "$mixed_sender" wire-client transit
    start_mixed_relay "$node" lan-peer exit
  else
    start_mixed_relay "$node" peer_chosen transit
    start_mixed_relay "$mixed_exit" wire-exit exit
  fi
  start_mixed_opnsense

  # Prove that both ports are serving before testing the routers' denial.
  for port in 18081 18082; do
    docker exec "$mixed_exit" /tmp/ethernetlab probe 203.0.113.66 "203.0.113.80:$port" allow
    docker exec "$mixed_exit" /tmp/ethernetlab probe 2001:db8:300::66 "[2001:db8:80::1]:$port" allow
  done
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081

  wait_mixed_marker mixed-linux-start 780
  docker cp "$ory:/tmp/linux-stage-fixture" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture | docker cp - "$node:/tmp"
  start_mixed_linux_follower
  case "$mixed_fault" in
    linux-unsigned|opnsense-unsigned) exercise_mixed_first_receipt_gap ;;
  esac
  if ! wait_mixed_marker mixed-work-confirmed 530; then
    docker exec "$node" cat /tmp/mixed-linux-follower.jsonl /tmp/mixed-linux-follower.err >&2 || :
    if [ -f "$work/pf-exchange/opnsense.serial" ]; then tail -35 "$work/pf-exchange/opnsense.serial" >&2; fi
    return 1
  fi
  for attempt in $(seq 1 30); do
    if [ -f "$work/pf-exchange/opnsense-active" ]; then break; fi
    kill -0 "$mixed_console" 2>/dev/null || return 1
    sleep .1
  done
  test -f "$work/pf-exchange/opnsense-active"
  mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
  mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
  mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
  mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
  if [ "$mixed_fault" = linux-confirmed ]; then exercise_reverse_mixed_fault; fi
  if [ "$mixed_fault" = opnsense-confirmed ]; then
    mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081
    wait_mixed_marker mixed-authority-offline 350
    docker exec "$node" /bin/sh -ec 'kill -TERM "$(cat /tmp/mixed-linux-follower.pid)"'
    for attempt in $(seq 1 100); do
      if ! docker exec "$node" /bin/sh -ec 'kill -0 "$(cat /tmp/mixed-linux-follower.pid)"' 2>/dev/null; then break; fi
      sleep .1
    done
    read_activation_chain managed_forwarding > "$work/mixed-before-offline-guard"
    read_activation_chain managed_classification > "$work/mixed-before-offline-classifier"
    if docker exec "$node" /tmp/switchyard node-routed-change-guard --config /tmp/linux-stage-fixture/first.json \
      --sign-key /tmp/linux-stage-fixture/signing.seed --action protect > "$work/mixed-offline-out" 2> "$work/mixed-offline-error"; then
      echo 'a communication outage authorized native protection' >&2; return 1
    fi
    test ! -s "$work/mixed-offline-out"
    mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
    read_activation_chain managed_forwarding | cmp - "$work/mixed-before-offline-guard"
    read_activation_chain managed_classification | cmp - "$work/mixed-before-offline-classifier"
    docker exec --user 10000 "$ory" touch /tmp/mixed-authority-offline-checked
    wait_mixed_marker mixed-authority-outage-complete 200
    arm_mixed_guard_interruption protect
    touch "$work/pf-exchange/edit-confirmed"
    wait_mixed_marker mixed-confirmed-conflict-checked 400
    run_mixed_guard_change protect > "$work/mixed-protect-interrupted.out" 2> "$work/mixed-protect-interrupted.err" &
    native_work=$!
    recover_interrupted_mixed_guard protect
    start_mixed_linux_follower
    wait_mixed_marker mixed-upstream-held 300
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
    mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081
    touch "$work/pf-exchange/restore-confirmed"
    wait_mixed_marker mixed-pf-recovered 350
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18081
    stop_mixed_linux_follower
    arm_mixed_guard_interruption resume
    run_mixed_guard_change resume > "$work/mixed-resume-interrupted.out" 2> "$work/mixed-resume-interrupted.err" &
    native_work=$!
    recover_interrupted_mixed_guard resume
    start_mixed_linux_follower
    local resumed=0
    for attempt in $(seq 1 40); do
      if docker exec "$node" /tmp/switchyard node-routed-change-guard --config /tmp/linux-stage-fixture/second.json \
        --sign-key /tmp/linux-stage-fixture/signing.seed --action resume > "$work/mixed-resumed" 2> "$work/mixed-resume-error"; then
        resumed=1; break
      fi
      grep -Eq 'locked by another operation|route stage verification failed' "$work/mixed-resume-error" || break
      sleep .1
    done
    if [ "$resumed" != 1 ]; then
      cat "$work/mixed-resume-error" >&2
      docker exec "$node" /bin/sh -ec 'set -- /tmp/linux-stage-journal/route-guard-change-*.json; cat "$1"' >&2 || :
      read_activation_chain managed_classification >&2 || :
      read_activation_chain managed_forwarding >&2 || :
      docker exec "$node" /bin/sh -ec 'cat /sys/fs/cgroup/pids.events /sys/fs/cgroup/memory.events' >&2 || :
      return 1
    fi
    cat "$work/mixed-resumed"
    wait_mixed_marker mixed-confirmed-restoration-checked 350
    mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
  fi
  if [ "$mixed_fault" = upgrade ]; then exercise_mixed_stage_upgrade; fi
  if [ "$mixed_fault" = recovery-source ] || [ "$mixed_fault" = recovery-takeover ]; then
	if [ "$mixed_fault" = recovery-takeover ]; then
      wait_mixed_marker route-identity-sealed 400
      restore_identity_database identity_exact
      docker exec --user 10000 "$ory" touch /tmp/route-identity-restored
    fi
    wait_mixed_marker mixed-native-recovery-ready 300
    stop_mixed_linux_follower
    docker cp "$ory:/tmp/mixed-native-recovery-linux-projection.json" "$work/"
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - mixed-native-recovery-linux-projection.json | docker cp - "$node:/tmp"
    jq '. + {recoveryId:"native-route-recovery-1"}' "$work/linux-stage-fixture/first.json" > "$work/linux-stage-fixture/recovery.json"
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - linux-stage-fixture/recovery.json | docker cp - "$node:/tmp"
    for pass in first replay; do
      docker exec "$node" /tmp/switchyard node-routed-inspect-recovery --config /tmp/linux-stage-fixture/recovery.json \
        --sign-key /tmp/linux-stage-fixture/signing.seed --projection /tmp/mixed-native-recovery-linux-projection.json > "$work/mixed-native-recovery-linux-$pass.json"
    done
    cmp "$work/mixed-native-recovery-linux-first.json" "$work/mixed-native-recovery-linux-replay.json"
    cp "$work/mixed-native-recovery-linux-first.json" "$work/mixed-native-recovery-linux.json"
    transfer_routed_receipt mixed-native-recovery-linux
    touch "$work/pf-exchange/recovery-source-start"
    wait_mixed_marker mixed-native-recovery-checked 350
    mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
  fi
  if [ "$mixed_fault" = recovery-takeover ]; then exercise_mixed_native_takeover; fi
  docker exec "$node" "$native_nft" list chain inet route_fixture managed_classification
  docker exec "$node" "$native_nft" list chain inet route_fixture managed_forwarding
  docker exec "$node" cat /tmp/mixed-linux-follower.jsonl
  touch "$work/pf-exchange/traffic-complete"
  wait "$mixed_console"
  mixed_console=''
  grep -E '^\{"stage":|^SWY_MIXED_PF_ACTIVE|^pass in|^block drop in|^OPNsense |^14\.' "$work/pf-exchange/opnsense.serial" | tr -d '\r'
  sha256sum "$work/pf-exchange/opnsense.serial"
  docker exec --user 10000 "$ory" touch /tmp/mixed-packets-verified
}
