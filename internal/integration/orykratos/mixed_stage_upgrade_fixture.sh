#!/bin/sh
# All commands target the existing checked private Linux/PF topology.

recover_mixed_upgrade_linux() {
  docker exec "$node" /tmp/switchyard node-routed-recover-activation --config /tmp/linux-stage-fixture/first.json \
    --sign-key /tmp/linux-stage-fixture/signing.seed
}

exercise_mixed_stage_upgrade() {
  local source target family index=0 session_jobs='' session_job version old_comment activation_pid file
  docker update --pids-limit 64 --memory 128m "$mixed_sender" >/dev/null
  # One managed and one independent established connection per address family.
  for family in four six; do
    for source_kind in managed independent; do
      index=$((index+1))
      if [ "$family" = four ]; then
        source=192.0.2.2; target=203.0.113.80:18081
        if [ "$source_kind" = independent ]; then source=192.0.2.3; fi
      else
        source=2001:db8:1::2; target='[2001:db8:80::1]:18081'
        if [ "$source_kind" = independent ]; then source=2001:db8:1::3; fi
      fi
      docker exec -e GOMAXPROCS=2 "$mixed_sender" /tmp/ethernetlab session-long "$source" "$target" \
        /tmp/mixed-upgrade-session-after "/tmp/mixed-upgrade-session-$index" allow &
      session_jobs="$session_jobs $!"
    done
  done
  for index in 1 2 3 4; do
    for attempt in $(seq 1 60); do
      if docker exec "$mixed_sender" test -f "/tmp/mixed-upgrade-session-$index"; then break; fi
      sleep .1
    done
    docker exec "$mixed_sender" test -f "/tmp/mixed-upgrade-session-$index"
  done
  for version in 2 3; do
    stop_mixed_linux_follower
    read_activation_chain managed_classification > "$work/mixed-upgrade-$version-classifier"
    read_activation_chain managed_forwarding > "$work/mixed-upgrade-$version-guard"
    local pre_base guard_base
    pre_base=$(sha256sum "$work/mixed-upgrade-$version-classifier" | cut -d ' ' -f 1)
    guard_base=$(sha256sum "$work/mixed-upgrade-$version-guard" | cut -d ' ' -f 1)
    jq --arg pre "$pre_base" --arg guard "$guard_base" '.nodes[0].prerouting.baseDigest=$pre | .nodes[0].forwarding.baseDigest=$guard' \
      "$work/mixed-linux-capabilities.json" > "$work/mixed-upgrade-$version-linux-capabilities.json"
    transfer_routed_receipt "mixed-upgrade-$version-linux-capabilities"
    touch "$work/pf-exchange/upgrade-snapshot-$version"
    wait_mixed_marker "mixed-upgrade-$version-published" 300
    if [ "$version" = 2 ]; then
      old_comment=$(jq -er '[.nftables[].rule? | select(.!=null)][0].comment' "$work/mixed-upgrade-2-classifier")
      docker exec "$node" /bin/sh -ec 'printf "%s\n" "$1" > /tmp/linux-stage-stop-old-comment; touch /tmp/linux-stage-stop-activation; rm -f /tmp/linux-stage-activation-stopped' upgrade "$old_comment"
    fi
    touch "$work/pf-exchange/upgrade-start-$version"
    start_mixed_linux_follower
    if [ "$version" = 2 ]; then
      activation_pid=''
      for attempt in $(seq 1 500); do
        activation_pid=$(docker exec "$node" cat /tmp/linux-stage-activation-stopped 2>/dev/null || :)
        if [ -n "$activation_pid" ]; then break; fi
        kill -0 "$control_test" 2>/dev/null || break
        sleep .1
      done
      case "$activation_pid" in *[!0-9]*|'') docker exec "$node" cat /tmp/mixed-linux-follower.err >&2; return 1 ;; esac
      docker exec "$node" /bin/sh -ec '
        test "$1" = "$(cat /tmp/mixed-linux-follower.pid)"
        grep -q "^State:.*T (stopped)" "/proc/$1/status"
        kill -KILL "$1"
        rm /tmp/linux-stage-stop-activation /tmp/linux-stage-stop-old-comment
        set -- /tmp/linux-stage-journal/route-activate-assignment-2-*.json
        test "$#" -eq 1
        cat "$1"
      ' upgrade "$activation_pid" > "$work/mixed-upgrade-2-wal.json"
      jq -ce 'select(.receipt==null) | .intent.permit' "$work/mixed-upgrade-2-wal.json" > "$work/mixed-upgrade-2-unsigned.json"
      transfer_routed_receipt mixed-upgrade-2-unsigned
      wait_mixed_marker mixed-upgrade-2-offline 200
      recover_mixed_upgrade_linux | jq -e '.state=="idle"' >/dev/null
      mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
      mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
      wait_mixed_marker mixed-upgrade-2-expired 450
      recover_mixed_upgrade_linux | jq -e '.state=="restored"' >/dev/null
      recover_mixed_upgrade_linux | jq -e '.state=="idle"' >/dev/null
      mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
      mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
      docker exec --user 10000 "$ory" touch /tmp/mixed-upgrade-2-restored
      wait_mixed_marker mixed-upgrade-2-authority 250
      start_mixed_linux_follower
    fi
    wait_mixed_marker "mixed-upgrade-$version-confirmed" 600
    mixed_assert_packets allow 192.0.2.2 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::2 '[2001:db8:80::1]' 18081
    mixed_assert_packets deny 192.0.2.2 203.0.113.80 18082
    mixed_assert_packets deny 2001:db8:1::2 '[2001:db8:80::1]' 18082
    mixed_assert_packets allow 192.0.2.3 203.0.113.80 18081
    mixed_assert_packets allow 2001:db8:1::3 '[2001:db8:80::1]' 18081
    docker exec --user 10000 "$ory" touch "/tmp/mixed-upgrade-$version-packets"
  done
  docker exec "$mixed_sender" touch /tmp/mixed-upgrade-session-after
  for session_job in $session_jobs; do wait "$session_job"; done
  echo 'same Linux/PF topology retained managed and independent established dual-stack TCP sessions through versions 1→2→3, an unsigned Linux successor SIGKILL and offline expiry compensation'
}
