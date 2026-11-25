#!/bin/sh
# Sourced only from the disposable serial routed fixture.

wait_auto_routed_confirmation() {
  revision=${2:-1}
  for attempt in $(seq 1 120); do
    if docker exec "$node" grep -Eq '^\{"state":"confirmed","operationId":"routed-auto-[0-9a-f]{64}","targetRevision":'"$revision"'\}$' "/tmp/watch-$1.log" 2>/dev/null; then
      return 0
    fi
    if ! kill -0 "$control_test" 2>/dev/null; then break; fi
    sleep .1
  done
  docker exec "$node" cat "/tmp/watch-$1.log" >&2 || :
  return 1
}

exercise_routed_schedule() {
  wait_published_node_marker routed-auto-configured
  for auto_label in first second; do
    case "$auto_label" in first) node=$first_node ;; second) node=$second_node ;; esac
    auto_dir="switchyard-auto-$auto_label"
    docker cp "$ory:/tmp/$auto_dir" "$work/"
    tar -C "$work" --owner=0 --group=0 --numeric-owner -cf - "$auto_dir" | docker cp - "$node:/tmp"
  done
  node=$first_node
  sender=$first_sender
  start_routed_watch auto-first switchyard-auto-first
  wait_routed_watch_line auto-first '{"state":"waiting"}'
  docker exec "$node" test ! -e /tmp/native-routed-journal/routed.json
  routed_ping auto-before-receipt-v4 192.0.2.2 203.0.113.80 1
  routed_ping auto-before-receipt-v6 2001:db8:1::2 2001:db8:80::1 1

  if [ "$mode" = serve-routed-late-receipt ]; then exercise_routed_late_receipt; return; fi

  node=$second_node
  start_routed_watch auto-second switchyard-auto-second
  wait_auto_routed_confirmation auto-second
  node=$first_node
  wait_auto_routed_confirmation auto-first
  routed_ping auto-after-receipt-v4 192.0.2.2 203.0.113.80 0
  routed_ping auto-after-receipt-v6 2001:db8:1::2 2001:db8:80::1 0
  [ "$(routed_counter via_chosen)" -gt 0 ]
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  node=$second_node
  [ "$(routed_counter serial_chosen)" -gt 0 ]
  [ "$(routed_counter serial_fallback)" -eq 0 ]
  node=$first_node
  echo 'actual serial IPv4 and IPv6 stayed blocked before the downstream receipt and crossed both native routers after automatic scheduling and reports'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-auto-forwarded
  if [ "$mode" = serve-routed-drift ]; then exercise_routed_drift; return; fi
  if [ "$mode" = serve-routed-conflict ]; then exercise_routed_conflict; return; fi
  if [ "$mode" = serve-routed-hold ] || [ "$mode" = serve-routed-held-upgrade ] || [ "$mode" = serve-routed-held-restore-upgrade ]; then exercise_routed_hold; return; fi

  node=$second_node
  wait_auto_routed_confirmation auto-second 2
  node=$first_node
  wait_auto_routed_confirmation auto-first 2
  routed_ping auto-upgrade-common-v4 192.0.2.2 203.0.113.80 0
  routed_ping auto-upgrade-retired-v6 2001:db8:1::2 2001:db8:80::1 1
  routed_ping auto-upgrade-new-v6 2001:db8:1::2 2001:db8:80::2 0
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-auto-version-two

  node=$second_node
  wait_auto_routed_confirmation auto-second 3
  stop_routed_watch auto-second
  node=$first_node
  wait_auto_routed_confirmation auto-first 3
  routed_ping auto-rollback-common-v4 192.0.2.2 203.0.113.80 0
  routed_ping auto-rollback-restored-v6 2001:db8:1::2 2001:db8:80::1 0
  routed_ping auto-rollback-retired-v6 2001:db8:1::2 2001:db8:80::2 1
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  stop_routed_watch auto-first
  echo 'the same long-running native nodes served the new IPv6 target in revision two and restored the prior policy in revision three while IPv4 stayed available'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-auto-version-three
}

exercise_routed_late_receipt() {
  node=$second_node
  docker exec "$node" mv /tmp/switchyard-auto-second/watch.json /tmp/switchyard-auto-second/original-watch.json
  docker exec "$node" cat /tmp/switchyard-auto-second/original-watch.json |
    jq '.receipt.address = "127.0.0.1:1"' |
    docker exec -i "$node" /bin/sh -ec '
    cd /tmp/switchyard-auto-second
    umask 077
    cat > watch.json
  '
  start_routed_watch late-disconnected switchyard-auto-second
  for attempt in $(seq 1 120); do
    if docker exec "$node" grep -q '"state":"receipt-unconfirmed"' /tmp/watch-late-disconnected.log; then break; fi
    if ! kill -0 "$control_test" 2>/dev/null; then return 1; fi
    sleep .1
  done
  docker exec "$node" grep -q '"state":"receipt-unconfirmed"' /tmp/watch-late-disconnected.log
  stop_routed_watch late-disconnected KILL
  docker exec "$node" cat /tmp/native-routed-journal/routed-receipt.json > "$work/routed-late-first.json"
  transfer_routed_receipt routed-late-first
  for chain in managed_classification managed_forwarding; do
    docker exec "$node" "$native_nft" -j list chain inet route_fixture "$chain" > "$work/late-native-$chain.json"
    grep -Fq '203.0.113.80' "$work/late-native-$chain.json"
    grep -Fq '2001:db8:80::1' "$work/late-native-$chain.json"
  done
  node=$first_node
  sender=$first_sender
  routed_ping late-serial-closed 2001:db8:1::2 2001:db8:80::1 1
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-late-disconnected

  wait_published_node_marker routed-late-replay
  node=$second_node
  docker exec "$node" mv /tmp/switchyard-auto-second/original-watch.json /tmp/switchyard-auto-second/watch.json
  start_routed_watch late-recovered switchyard-auto-second
  wait_auto_routed_confirmation late-recovered 2
  node=$first_node
  wait_auto_routed_confirmation auto-first 2
  routed_ping late-recovered-v4 192.0.2.2 203.0.113.80 0
  routed_ping late-recovered-v6 2001:db8:1::2 2001:db8:80::2 0
  routed_ping late-retired-v6 2001:db8:1::2 2001:db8:80::1 1
  [ "$(routed_counter managed_leaks)" -eq 0 ]
  echo 'the old downstream rules remained installed during receipt outage; the superseding release crossed both native routers'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-late-forwarded
}
