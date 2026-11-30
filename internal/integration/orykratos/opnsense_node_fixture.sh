# Sourced by the disposable local-control-plane fixture.
prepare_formal_opnsense_node() {
  : "${SWITCHYARD_QEMU_ROOT:?set the private QEMU toolkit prefix}"
  : "${SWITCHYARD_OPNSENSE_LAB_DISK:?set the export-lab qcow2 disk}"
  : "${SWITCHYARD_OPNSENSE_LAB_SHA256:?set the derived lab disk SHA256}"
  test "$(id -u)" -ne 0
  test -r /dev/kvm && test -w /dev/kvm
  printf '%s  %s\n' "$SWITCHYARD_OPNSENSE_LAB_SHA256" "$SWITCHYARD_OPNSENSE_LAB_DISK" | sha256sum -c -
  test -x "$SWITCHYARD_QEMU_ROOT/usr/bin/qemu-system-x86_64"
  mkdir -m 0700 "$work/pf-iso" "$work/pf-exchange"
  pf_fixture="$root/internal/integration/virtual"
  cp "$pf_fixture/opnsense_observe_guest.sh" "$work/pf-iso/observe.sh"
  cp "$pf_fixture/opnsense_scoped_rule_guest.sh" "$work/pf-iso/scoped-rule.sh"
  cp "$pf_fixture/opnsense_scoped_packet_path_guest.sh" "$work/pf-iso/scoped-packet-path.sh"
  if [ "${SWITCHYARD_PF_TEST_RETURN_ROUTE:-0}" = 1 ]; then
    cp "$pf_fixture/opnsense_return_route_guest.sh" "$work/pf-iso/return-route.sh"
  fi
  cp "$pf_fixture/opnsense_formal_node_guest.sh" "$work/pf-iso/formal-node.sh"
  cp "$root/internal/platform/opnsense/native/scoped_filter.php" "$work/pf-iso/scoped-filter.php"
  cp "$root/internal/platform/opnsense/native/actions_switchyard.conf" "$work/pf-iso/actions_switchyard.conf"
  cp "$root/internal/platform/opnsense/native/switchyard_gateway" "$work/pf-iso/switchyard_gateway"
  cp "$root/internal/platform/opnsense/native/switchyard_gateway.rc.conf" "$work/pf-iso/switchyard_gateway.rc.conf"
  case "${SWITCHYARD_PF_TEST_FAMILY:-inet}" in
    inet) touch "$work/pf-iso/emit-compile-evidence" ;;
    inet6) cp "$pf_fixture/opnsense_scoped_ipv6_guest.sh" "$work/pf-iso/scoped-packet-ipv6.sh" ;;
    *) echo 'expected SWITCHYARD_PF_TEST_FAMILY to be inet or inet6' >&2; return 1 ;;
  esac
  case "${SWITCHYARD_PF_TEST_WEBUI:-0}:${SWITCHYARD_PF_TEST_APPLY:-0}" in
    0:*) ;;
    1:observe-receipt)
      : "${SWITCHYARD_CHROMIUM:?set the Chromium binary for the native Web UI fixture}"
      test -x "$SWITCHYARD_CHROMIUM"
      openssl rand -hex 24 > "$work/pf-exchange/browser-password"
      install -m 0400 "$work/pf-exchange/browser-password" "$work/pf-iso/browser-password"
      cp "$pf_fixture/opnsense_apply_gui_guest.sh" "$work/pf-iso/browser-apply.sh"
      ;;
    *) echo 'the Web UI fixture requires observe-receipt mode' >&2; return 1 ;;
  esac
  case "${SWITCHYARD_PF_TEST_GUARDED:-0}:${SWITCHYARD_PF_TEST_FAMILY:-inet}" in
    0:*) ;;
    1:inet)
      touch "$work/pf-iso/guarded-ingress"
      GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/pf-iso/agent.test" ./internal/agent
      ;;
    *) echo 'guarded ingress fixture requires inet' >&2; return 1 ;;
  esac
  case "${SWITCHYARD_PF_TEST_APPLY:-0}:${SWITCHYARD_PF_TEST_GUARDED:-0}" in
    0:*) ;;
    stage-return:0|stage-return:1)
      test "${SWITCHYARD_PF_TEST_FAMILY:-inet}" = inet
      touch "$work/pf-iso/sign-gateway-receipt"
      cp "$pf_fixture/opnsense_stage_return_guest.sh" "$work/pf-iso/staged-return.sh"
      if [ "${SWITCHYARD_PF_TEST_STAGE_FOLLOW:-0}" = 1 ]; then
        test "${SWITCHYARD_PF_TEST_GUARDED:-0}" = 1
        touch "$work/pf-iso/follow-route-stages"
      fi
      case "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" in
        1|follow|abort|upgrade|power-cut|power-cut-conflict)
          test "${SWITCHYARD_PF_TEST_GUARDED:-0}" = 1
          touch "$work/pf-iso/activate-route-stage" "$work/pf-iso/apply-gateway" ;;
      esac
      if [ "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" = follow ]; then touch "$work/pf-iso/follow-activate-route-stage"; fi
      if [ "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" = upgrade ]; then
        cp "$pf_fixture/opnsense_stage_upgrade_guest.sh" "$work/pf-iso/staged-successor.sh"
      fi
      if [ "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" = abort ]; then
        cp "$pf_fixture/opnsense_stage_abort_guest.sh" "$work/pf-iso/staged-activation-abort.sh"
      fi
      case "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" in
        power-cut|power-cut-conflict)
          cp "$pf_fixture/opnsense_reboot_guest.sh" "$work/pf-iso/reboot.sh"
          cp "$pf_fixture/opnsense_power_cut_guest.sh" "$work/pf-iso/staged-activation-power-cut.sh"
          GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/pf-iso/sync-files" ./internal/integration/virtual/syncfiles ;;
      esac
      if [ "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" = power-cut-conflict ]; then touch "$work/pf-iso/power-cut-conflict"; fi
      ;;
    1:1) touch "$work/pf-iso/apply-gateway" ;;
    sign-receipt:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/sign-gateway-receipt" ;;
    observe-receipt:1|observe-readiness:1|observe-successor:1|observe-reboot:1|observe-transport:1|observe-ack-loss:1|observe-follow:1|observe-follow-expiry:1|observe-follow-conflict:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/sign-gateway-receipt"
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-readiness ]; then touch "$work/pf-iso/observe-readiness"; fi
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-successor ]; then
        cp "$pf_fixture/opnsense_successor_guest.sh" "$work/pf-iso/successor.sh"
      fi
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-reboot ]; then
        cp "$pf_fixture/opnsense_reboot_guest.sh" "$work/pf-iso/reboot.sh"
      fi
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-transport ] || [ "$SWITCHYARD_PF_TEST_APPLY" = observe-ack-loss ]; then
        cp "$pf_fixture/opnsense_report_guest.sh" "$work/pf-iso/report.sh"
      fi
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-ack-loss ]; then
        cp "$pf_fixture/opnsense_ack_loss_guest.sh" "$work/pf-iso/ack-loss.sh"
      fi
      case "$SWITCHYARD_PF_TEST_APPLY" in
        observe-follow*) cp "$pf_fixture/opnsense_follow_guest.sh" "$work/pf-iso/follow.sh" ;;
      esac
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-follow-expiry ]; then touch "$work/pf-iso/initial-permit-expiry"; fi
      if [ "$SWITCHYARD_PF_TEST_APPLY" = observe-follow-conflict ]; then touch "$work/pf-iso/native-follow-conflict"; fi
      cp "$pf_fixture/opnsense_confirmation_guest.sh" "$work/pf-iso/confirm-readback.sh" ;;
    fail-reload:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/reload-noop" ;;
    crash-reload:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/crash-reload" ;;
    timeout-reload:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/crash-reload" "$work/pf-iso/timeout-reload" ;;
    conflict-reload:1) touch "$work/pf-iso/apply-gateway" "$work/pf-iso/crash-reload" "$work/pf-iso/timeout-reload" "$work/pf-iso/conflict-reload" ;;
    *) echo 'gateway application fixture requires the guarded ingress' >&2; return 1 ;;
  esac
  GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/pf-iso/switchyard" ./cmd/switchyard
  GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/pf-iso/pf-traffic" ./internal/integration/virtual/pftraffic
  if [ "${SWITCHYARD_PF_TEST_ROUTE_GUARD:-0}" = 1 ]; then
    test "${SWITCHYARD_PF_TEST_STAGE_ACTIVATE:-0}" = 1
    GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" test -c -o "$work/pf-iso/route-guard.test" ./internal/platform/opnsense
  fi
}

exercise_formal_opnsense_node() {
  for attempt in $(seq 1 150); do
    if docker exec --user 10000 "$ory" test -f /tmp/pf-node-client/ready; then break; fi
    kill -0 "$control_test" 2>/dev/null || return 1
    sleep .2
  done
  docker exec --user 10000 "$ory" test -f /tmp/pf-node-client/ready
  docker cp "$ory:/tmp/pf-node-client" "$work/pf-iso/pf-node-client"
  mkisofs -quiet -R -o "$work/pf-exchange/observer.iso" "$work/pf-iso"
  test "$(docker inspect --format '{{.HostConfig.NetworkMode}}' "$pg")" = none
  pf_management=user,id=management,ipv6=off,net=10.0.2.0/24,host=10.0.2.2
  if [ -f "$work/pf-exchange/browser-password" ]; then
    pf_management="$pf_management,hostfwd=unix:/exchange/native-gui.sock-10.0.2.15:443"
  fi
  set -- -no-reboot
  if [ "${SWITCHYARD_PF_TEST_APPLY:-0}" = observe-reboot ]; then set --; fi
  qemu-img create -f qcow2 -F qcow2 -b "$SWITCHYARD_OPNSENSE_LAB_DISK" "$work/pf-exchange/power-cut.qcow2" >/dev/null
  qemu-img rebase -u -F qcow2 -b /lab.qcow2 "$work/pf-exchange/power-cut.qcow2"
  # FreeBSD UFS fsync does not flush a volatile disk cache. An explicit
  # disposable write-through layer preserves the required storage semantics.
  # QEMU -snapshot would silently force unsafe caching.
  set -- "$@" -drive if=virtio,format=qcow2,cache=writethrough,file=/exchange/power-cut.qcow2
  opnsense=$(docker create --pull=never --network "container:$pg" --device /dev/kvm --cap-drop ALL \
    --security-opt no-new-privileges --pids-limit 96 --memory 3g --tmpfs /tmp:rw,nosuid,nodev,size=192m \
    --mount "type=bind,source=$SWITCHYARD_QEMU_ROOT,target=/toolkit,readonly" \
    --mount "type=bind,source=/usr/lib,target=/isolated-host-libs,readonly" \
    --mount "type=bind,source=$work/pf-exchange,target=/exchange" \
    --mount "type=bind,source=$SWITCHYARD_OPNSENSE_LAB_DISK,target=/lab.qcow2,readonly" \
    --entrypoint /isolated-host-libs/ld-linux-x86-64.so.2 "$pgimage" \
    --library-path /toolkit/usr/lib:/isolated-host-libs /toolkit/usr/bin/qemu-system-x86_64 \
    -machine q35,accel=kvm -cpu host -m 2048 -smp 2 -nodefaults -display none "$@" \
    -L /toolkit/usr/share/qemu -chardev socket,id=console,path=/exchange/console.sock,server=on,wait=on -serial chardev:console \
    -drive if=virtio,format=raw,readonly=on,file=/exchange/observer.iso \
    -netdev "$pf_management" -device virtio-net-pci,netdev=management)
  case "$opnsense" in *[!0-9a-f]*|'') opnsense=''; return 1 ;; esac
  state=$(docker inspect --format '{{.HostConfig.NetworkMode}}|{{.HostConfig.Privileged}}|{{if .HostConfig.PortBindings}}{{len .HostConfig.PortBindings}}{{else}}0{{end}}' "$opnsense")
  test "$state" = "container:$pg|false|0"
  docker start "$opnsense" >/dev/null
  console_status=0
  node "$pf_fixture/opnsense_formal_node_console.cjs" "$work/pf-exchange" "$ory" "${SWITCHYARD_PF_TEST_APPLY:-0}" "$opnsense" || console_status=$?
  if [ -n "${SWITCHYARD_PF_TEST_SERIAL_COPY:-}" ] && [ -f "$work/pf-exchange/native.serial" ]; then
    install -m 0600 "$work/pf-exchange/native.serial" "$SWITCHYARD_PF_TEST_SERIAL_COPY"
  fi
  if [ "$console_status" -ne 0 ]; then
    docker logs --tail 20 "$opnsense" >&2
    if [ -f "$work/pf-exchange/native.serial" ]; then tail -25 "$work/pf-exchange/native.serial" >&2; fi
    return 1
  fi
  sha256sum "$work/pf-exchange/native.serial"
  if [ -n "${SWITCHYARD_PF_TEST_SERIAL_COPY:-}" ]; then
    if [ "${SWITCHYARD_PF_TEST_APPLY:-0}" = stage-return ]; then
      grep -q '^native OPNsense return stage rejected' "$SWITCHYARD_PF_TEST_SERIAL_COPY"
    elif [ "${SWITCHYARD_PF_TEST_RETURN_ROUTE:-0}" = 1 ]; then
      grep -q '^native FIB-0 return observation bound both families' "$SWITCHYARD_PF_TEST_SERIAL_COPY"
    else
      grep -q '^--- PASS: TestAdvancingOPNsenseRevision' "$SWITCHYARD_PF_TEST_SERIAL_COPY"
    fi
  fi
}
