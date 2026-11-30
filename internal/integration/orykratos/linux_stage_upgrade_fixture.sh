#!/bin/sh
# Sourced inside the checked private Docker network; never targets host routes.

prepare_linux_stage_upgrade() {
  prepare_routed_peers
  CGO_ENABLED=0 GOPROXY=off GOSUMDB=off "${GO:-go}" build -o "$work/routedprobe" ./internal/integration/linux/routedprobe
  for peer in "$sender" "$chosen" "$fallback"; do
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - routedprobe | docker cp - "$peer:/tmp"
  done
  for peer in "$chosen" "$fallback"; do
    start_transport_echo "$peer" echo udp4 '203.0.113.80:8443' udp6 '[2001:db8:80::1]:8443' \
      udp4 '203.0.113.80:8444' udp6 '[2001:db8:80::1]:8444'
  done
}

check_linux_upgrade_packets() {
  probe_transport "$1" udp4 '203.0.113.80:8443' 96
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96
  probe_transport 1 udp4 '203.0.113.80:8444' 96
  probe_transport 1 udp6 '[2001:db8:80::1]:8444' 96
  probe_transport 0 udp4 '203.0.113.80:8443' 96 192.0.2.3
  probe_transport 0 udp6 '[2001:db8:80::1]:8443' 96 2001:db8:1::3
  test "$(routed_counter managed_leaks)" -eq 0
}

copy_linux_upgrade_permits() {
  docker cp "$ory:/tmp/linux-stage-fixture/upgrade-$1" "$work/"
  tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "upgrade-$1" | docker cp - "$node:/tmp/linux-stage-fixture"
}

recover_linux_upgrade_offline() {
  docker exec "$node" /tmp/switchyard node-routed-recover-activation --config /tmp/linux-stage-fixture/first.json \
    --sign-key /tmp/linux-stage-fixture/signing.seed
}

exercise_linux_stage_upgrade() {
  check_linux_upgrade_packets 0
  for version in 2 3; do
    read_activation_chain managed_classification > "$work/upgrade-$version-before-classifier"
    read_activation_chain managed_forwarding > "$work/upgrade-$version-before-guard"
    pre_base=$(sha256sum "$work/upgrade-$version-before-classifier" | cut -d ' ' -f 1)
    fwd_base=$(sha256sum "$work/upgrade-$version-before-guard" | cut -d ' ' -f 1)
    jq --arg pre "$pre_base" --arg fwd "$fwd_base" '.nodes[0].prerouting.baseDigest=$pre | .nodes[0].forwarding.baseDigest=$fwd' \
      "$work/linux-return-capabilities.json" > "$work/linux-upgrade-$version-capabilities.json"
    transfer_routed_receipt "linux-upgrade-$version-capabilities"
    docker exec --user 10000 "$ory" touch "/tmp/linux-stage-upgrade-$version-snapshot"
    wait_published_node_marker "linux-stage-upgrade-$version-prepare"
    copy_linux_upgrade_permits "$version"
    run_linux_stage_activation node-routed-prepare-return first "upgrade-$version/return" >/dev/null
    run_linux_stage_activation node-routed-prepare-egress second "upgrade-$version/egress" >/dev/null
    run_linux_stage_activation node-routed-protect-ingress first "upgrade-$version/protect" >/dev/null
    read_activation_chain managed_classification | cmp - "$work/upgrade-$version-before-classifier"
    read_activation_chain managed_forwarding > "$work/upgrade-$version-hold"
    check_linux_upgrade_packets 1
    docker exec --user 10000 "$ory" touch "/tmp/linux-stage-upgrade-$version-prepared"
    wait_published_node_marker "linux-stage-upgrade-$version-activate"
    copy_linux_upgrade_permits "$version"
    target="upgrade-$version/activate"
    if [ "$version" = 2 ]; then
      old_comment=$(jq -er '[.nftables[].rule? | select(. != null)][0].comment' "$work/upgrade-2-before-classifier")
      docker exec "$node" /bin/sh -ec 'printf "%s\n" "$1" > /tmp/linux-stage-stop-old-comment; touch /tmp/linux-stage-stop-activation; rm -f /tmp/linux-stage-activation-stopped' upgrade "$old_comment"
      run_linux_stage_activation node-routed-activate-ingress first "$target" > "$work/upgrade-killed-output" 2> "$work/upgrade-killed-error" &
      native_work=$!
      activation_pid=''
      for attempt in $(seq 1 100); do
        activation_pid=$(docker exec "$node" cat /tmp/linux-stage-activation-stopped 2>/dev/null || :)
        if [ -n "$activation_pid" ]; then break; fi
        if ! kill -0 "$native_work" 2>/dev/null; then break; fi
        sleep .1
      done
      case "$activation_pid" in *[!0-9]*|'') cat "$work/upgrade-killed-error" >&2; return 1 ;; esac
      docker exec "$node" /bin/sh -ec '
        test "$(cat "/proc/$1/comm")" = switchyard
        grep -q "^State:.*T (stopped)" "/proc/$1/status"
        kill -KILL "$1"
        rm /tmp/linux-stage-stop-activation /tmp/linux-stage-stop-old-comment
      ' upgrade "$activation_pid"
      if wait "$native_work"; then echo 'killed successor reported success' >&2; return 1; fi
      native_work=''
      test ! -s "$work/upgrade-killed-output"
      docker exec --user 10000 "$ory" touch /tmp/linux-stage-upgrade-2-killed
      wait_published_node_marker linux-stage-upgrade-2-offline
      recover_linux_upgrade_offline | jq -e '.state=="idle"' >/dev/null
      wait_published_node_marker linux-stage-upgrade-2-expired
      docker exec "$node" "$native_nft" add rule inet route_fixture managed_forwarding counter comment fixture-foreign
      read_activation_chain managed_forwarding > "$work/upgrade-foreign"
      if recover_linux_upgrade_offline > "$work/upgrade-foreign-rejected" 2> "$work/upgrade-foreign-error"; then
        echo 'successor inverse overwrote a foreign rule' >&2; return 1
      fi
      read_activation_chain managed_forwarding | cmp - "$work/upgrade-foreign"
      foreign_handle=$(jq -er '.nftables[-1].rule.handle' "$work/upgrade-foreign")
      docker exec "$node" "$native_nft" delete rule inet route_fixture managed_forwarding handle "$foreign_handle"
      recover_linux_upgrade_offline | jq -e '.state=="restored"' >/dev/null
      recover_linux_upgrade_offline | jq -e '.state=="idle"' >/dev/null
      read_activation_chain managed_classification | jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' > "$work/upgrade-restored-classifier"
      jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' "$work/upgrade-2-before-classifier" | cmp - "$work/upgrade-restored-classifier"
      read_activation_chain managed_forwarding | jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' > "$work/upgrade-restored-hold"
      jq -S '.nftables |= map(if .rule then .rule |= del(.handle) else . end)' "$work/upgrade-2-hold" | cmp - "$work/upgrade-restored-hold"
      check_linux_upgrade_packets 1
      docker exec --user 10000 "$ory" touch /tmp/linux-stage-upgrade-2-restored
      wait_published_node_marker linux-stage-upgrade-2-authority
      run_linux_stage_activation node-routed-prepare-return first upgrade-2/return --refresh >/dev/null
      run_linux_stage_activation node-routed-prepare-egress second upgrade-2/egress --refresh >/dev/null
      run_linux_stage_activation node-routed-protect-ingress first upgrade-2/protect --refresh >/dev/null
      docker exec --user 10000 "$ory" touch /tmp/linux-stage-upgrade-2-refreshed
      wait_published_node_marker linux-stage-upgrade-2-retry
      copy_linux_upgrade_permits 2
      target=upgrade-2/retry
    fi
    run_linux_stage_activation node-routed-activate-ingress second "$target" > "$work/upgrade-$version-receipt"
    run_linux_stage_activation node-routed-activate-ingress first "$target" | cmp - "$work/upgrade-$version-receipt"
    run_linux_stage_activation node-routed-activate-ingress first "$target" --refresh >/dev/null
    expected=0
    if [ "$version" = 2 ]; then expected=1; fi
    check_linux_upgrade_packets "$expected"
    if [ "$version" = 3 ]; then
      reject_linux_stage_activation 'native route stage permit' first upgrade-2/retry
      read_activation_chain untouched | cmp - "$work/activation-independent"
    fi
    docker exec --user 10000 "$ory" touch "/tmp/linux-stage-upgrade-$version-installed"
  done
  echo 'real native Linux 1→2→3 changed IPv4 admission, preserved IPv6 and unrelated dual-stack traffic through intersection guards, refused foreign edits, recovered the killed successor offline at expiry and fenced the prior writer'
}
