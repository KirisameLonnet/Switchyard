#!/bin/sh
# Sourced only from the isolated Linux source range fixture.

check_routed_interval_overlap() {
  probe_transport 0 udp4 '203.0.113.83:8445' 96 '192.0.2.47'
  probe_transport 0 udp6 '[2001:db8:80::b]:8445' 96 '2001:db8:1::2f'
  probe_transport 1 udp4 '203.0.113.83:8445' 96 '192.0.2.43'
  probe_transport 1 udp6 '[2001:db8:80::f]:8445' 96 '2001:db8:1::2f'
  probe_transport 1 udp4 '203.0.113.83:8443' 96 '192.0.2.47'
  probe_transport 1 udp6 '[2001:db8:80::b]:8446' 96 '2001:db8:1::2f'
}

exercise_routed_interval_upgrade() {
  copy_routed_node_config
  stage_routed_signing_keys
  run_routed_apply node --sign-key /tmp/routed-signing.seed > "$work/routed-source-first.json"
  probe_transport 0 udp4 '203.0.113.83:8445' 96 '192.0.2.43'
  probe_transport 0 udp6 '[2001:db8:80::f]:8445' 96 '2001:db8:1::2f'
  transfer_routed_receipt routed-source-first
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-source-signed-first
  publish_routed_native_bases source-upgrade
  run_routed_preflight source-upgrade > "$work/source-upgrade-prepare.json"
  jq -e '.revision == 2 and .nodeFence == 2 and .routes.pairCount == 2' "$work/source-upgrade-prepare.json" >/dev/null

  transition=/tmp/native-routed-journal/routed-transition.json
  if ! pause_routed_apply guard source-upgrade source-hold; then
    docker exec "$node" cat "$transition" | jq '{steps, transitionRoutes: .transitionGuard.routes}' >&2 || :
    return 1
  fi
  docker exec "$node" cat "$transition" | jq -e '
    .steps[0].attemptGeneration > 0 and .steps[0].observedDigest == null and
    (.transitionGuard.routes | length == 2 and
      .[0].source == "192.0.2.44" and .[0].sourceLast == "192.0.2.47" and .[0].destination == "203.0.113.83" and
      .[1].source == "2001:db8:1::2c" and .[1].sourceLast == "2001:db8:1::2f" and .[1].destination == "2001:db8:80::b" and
      all(.[]; .destinationLast == null and .transport == {protocol:17,first:8445,last:8445}))' >/dev/null
  check_routed_interval_overlap
  kill_routed_apply guard

  pause_routed_apply classifier source-upgrade source-change
  docker exec "$node" cat "$transition" | jq -e '
    (.steps[0].observedDigest | length) == 64 and .steps[1].attemptGeneration > 0 and .steps[1].observedDigest == null' >/dev/null
  check_routed_interval_overlap
  kill_routed_apply classifier

  pause_routed_apply guard source-upgrade source-change
  docker exec "$node" cat "$transition" | jq -e '
    (.steps[1].observedDigest | length) == 64 and .steps[2].attemptGeneration > 0 and .steps[2].observedDigest == null' >/dev/null
  probe_transport 0 udp4 '203.0.113.83:8446' 96 '192.0.2.47'
  probe_transport 0 udp6 '[2001:db8:80::b]:8446' 96 '2001:db8:1::2f'
  probe_transport 1 udp4 '203.0.113.83:8445' 96 '192.0.2.43'
  probe_transport 1 udp6 '[2001:db8:80::f]:8445' 96 '2001:db8:1::2f'
  kill_routed_apply guard

  run_routed_apply source-upgrade --sign-key /tmp/routed-signing.seed > "$work/routed-source-second.json"
  jq -e '.installation.permit.targetRevision == 2 and .installation.permit.nodeFence == 2' "$work/routed-source-second.json" >/dev/null
  docker exec "$node" cat "$transition" | jq -e 'all(.steps[]; .observedGeneration > 0 and (.observedDigest | length) == 64)' >/dev/null
  [ "$(routed_counter interval_leaks)" -eq 0 ]
  transfer_routed_receipt routed-source-second
  echo 'three real stage interruptions preserved only the common source, destination and UDP port before final activation; new port traffic worked only after the last native guard write'
  docker exec --user 10000 "$ory" touch /tmp/routed-preflight-source-upgrade-done
}
