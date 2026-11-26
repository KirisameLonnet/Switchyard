# Sourced while the actual native path and observations are still live.
client_dir=/tmp/pf-node-client
install -d -m 0700 "$client_dir"
for leaf in node.json intent-node.pem intent-node-key.pem recovery-node.pem recovery-node-key.pem management.json; do
  install -m 0600 "/mnt/probe/pf-node-client/$leaf" "$client_dir/$leaf"
done
if [ -f /mnt/probe/sign-gateway-receipt ]; then
  install -m 0600 /mnt/probe/pf-node-client/routed-signing.seed "$client_dir/routed-signing.seed"
fi
echo 'SWY_PF_AWAIT_REQUEST'
read_pf_request() {
  local target="$1" encoded="$1.b64" part parts=0
  : > "$encoded"
  while IFS= read -r part; do
    if [ "$part" = . ]; then
      test "$parts" -gt 0
      base64 -d < "$encoded" > "$target"
      return
    fi
    case "$part" in *[!a-zA-Z0-9+/=]*|'') return 1 ;; esac
    parts=$((parts + 1))
    test "${#part}" -le 160 && test "$parts" -le 400
    printf '%s' "$part" >> "$encoded"
    echo SWY_PF_REQUEST_PART
  done
  return 1
}
read_pf_request "$work/pf-node-request.json"
if [ -r /mnt/probe/staged-return.sh ]; then
  . /mnt/probe/staged-return.sh
  return
fi
jq --slurpfile request "$work/pf-node-request.json" '.request = $request[0]' "$client_dir/node.json" > "$work/pf-node.json"
jq '.request.leases[0].lease = "wrong-lease"' "$work/pf-node.json" > "$work/pf-node-foreign.json"
config_before=$(sha256 -q /conf/config.xml)
pf_before=$(pfctl -P -a '*' -s rules | sha256 -q)
prepare_pf_node() {
  config_file=$1; management_file=$2; shift 2
  if [ -f /mnt/probe/guarded-ingress ]; then
    set -- --verify-ingress-rules "$@"
  fi
  /mnt/probe/switchyard node-opnsense-prepare --config "$config_file" --management "$management_file" "$@"
}
reject_management_path() {
  if prepare_pf_node "$work/pf-node.json" "$1" > "$work/pf-node-denied.json" 2> "$work/pf-node-denied.err"; then
    echo 'shipped node-opnsense-prepare accepted an unverified management path'
    return 1
  fi
  test ! -s "$work/pf-node-denied.json"
  grep -q 'OPNsense management path could not be verified' "$work/pf-node-denied.err"
}
if prepare_pf_node "$work/pf-node-foreign.json" "$client_dir/management.json" > "$work/pf-node-denied.json" 2> "$work/pf-node-denied.err"; then
  echo 'shipped node-opnsense-prepare accepted a mismatched authorization'
  exit 1
fi
test ! -s "$work/pf-node-denied.json"
grep -q 'OPNsense assignment is stale or not authorized for this node scope' "$work/pf-node-denied.err"
jq '.device = "epair0a"' "$client_dir/management.json" > "$work/pf-managed-device.json"
jq '.peerKeySha256 = ("0" * 64)' "$client_dir/management.json" > "$work/pf-wrong-peer.json"
reject_management_path "$work/pf-managed-device.json"
reject_management_path "$work/pf-wrong-peer.json"
if [ ! -f /mnt/probe/guarded-ingress ]; then
  if prepare_pf_node "$work/pf-node.json" "$client_dir/management.json" --verify-ingress-rules > "$work/pf-acl-denied.json" 2> "$work/pf-acl-denied.err"; then
    echo 'shipped node-opnsense-prepare accepted a broad native ingress policy'
    exit 1
  fi
  test ! -s "$work/pf-acl-denied.json"
  grep -q 'OPNsense managed ingress default deny could not be verified' "$work/pf-acl-denied.err"
fi
if ! prepare_pf_node "$work/pf-node.json" "$client_dir/management.json" > "$work/pf-prepared.json"; then
  if [ -f /mnt/probe/guarded-ingress ]; then
    pfctl -P -s rules | awk '/^anchor / || /192[.]0[.]2[.]42/ || /^pass in/ && !/inet6/'
    pfctl -P -a '*' -s nat
  fi
  exit 1
fi
test "$(sha256 -q /conf/config.xml)" = "$config_before"
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
jq -e --arg pf "$pf_before" '.gatewayPreparation.activeRulesSha256 == $pf and (.managementPathSha256 | test("^[0-9a-f]{64}$"))' "$work/pf-prepared.json" >/dev/null
if [ -r /mnt/probe/scoped-packet-ipv6.sh ]; then
  packet_udp6_connect 2001:db8:100::42 45112 swy-exit-a
  packet_udp6_connect 2001:db8:100::43 45113 blocked
else
  packet_connect 192.0.2.42 45011 swy-exit-a
  packet_connect 192.0.2.43 45012 blocked
fi
if [ -f /mnt/probe/guarded-ingress ]; then
  jq -e '.ingressRulesVerified' "$work/pf-prepared.json" >/dev/null
  acl_probe 192.0.2.42 45024 blocked
  acl_probe 192.0.2.44 45025 swy-exit-a
  echo 'shipped node-opnsense-prepare verified ordered host deny: authorized traffic succeeded, the same source could not reach another live service, and unrelated traffic passed'
fi
echo 'shipped node-opnsense-prepare rejected the foreign lease, checked the active Work and preserved real forwarding and the native deny'
jq -ncM --slurpfile result "$work/pf-prepared.json" '{switchyardFixture:"pf-live-node-prepared",result:$result[0]}'
IFS= read -r management_action
test "$management_action" = 'SWY_PF_MANAGEMENT_DOWN'
reject_management_path "$client_dir/management.json"
/mnt/probe/switchyard node-opnsense-plan --config "$work/pf-node.json" > "$work/pf-available-authority.json"
jq -e --slurpfile result "$work/pf-prepared.json" '.permit.planHash == $result[0].planHash' "$work/pf-available-authority.json" >/dev/null
echo 'SWY_PF_MANAGEMENT_DENIED'
IFS= read -r management_action
test "$management_action" = 'SWY_PF_MANAGEMENT_UP'
prepare_pf_node "$work/pf-node.json" "$client_dir/management.json" > "$work/pf-management-recovered.json"
cmp "$work/pf-prepared.json" "$work/pf-management-recovered.json"
test "$(sha256 -q /conf/config.xml)" = "$config_before"
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
jq -ncM --slurpfile result "$work/pf-management-recovered.json" '{switchyardFixture:"pf-management-recovered",result:$result[0]}'
if [ -f /mnt/probe/apply-gateway ]; then
  apply_pf_node() {
    /mnt/probe/switchyard node-opnsense-apply --config "$1" --management "$client_dir/management.json"
  }
  sign_pf_node() {
    /mnt/probe/switchyard node-opnsense-apply --config "$work/pf-node.json" \
      --management "$client_dir/management.json" --sign-key "$1"
  }
  if apply_pf_node "$work/pf-node-foreign.json" > "$work/pf-apply-denied.json" 2> "$work/pf-apply-denied.err"; then exit 1; fi
  test ! -s "$work/pf-apply-denied.json"
  grep -q 'OPNsense assignment is stale or not authorized for this node scope' "$work/pf-apply-denied.err"
  if apply_pf_node "$work/pf-node.json" > "$work/pf-apply-denied.json" 2> "$work/pf-apply-denied.err"; then exit 1; fi
  test ! -s "$work/pf-apply-denied.json"
  grep -q 'OPNsense local gateway recovery service is unavailable' "$work/pf-apply-denied.err"
  service switchyard_gateway start
  for attempt in $(seq 1 50); do
    if [ -f /conf/switchyard/.gateway-watch ] &&
       ! /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null; then break; fi
    sleep .1
  done
  if [ ! -f /mnt/probe/initial-permit-expiry ]; then
    # This short-lived TCP state is tested by the immediate-install profiles.
    # The expiry profile deliberately waits beyond the original permit first.
    if apply_pf_node "$work/pf-node.json" > "$work/pf-apply-denied.json" 2> "$work/pf-apply-denied.err"; then
      echo 'formal gateway install accepted a still-active state from the broader earlier ACL'
      exit 1
    fi
    test ! -s "$work/pf-apply-denied.json"
    if ! grep -q 'OPNsense existing states do not match the published traffic classes' "$work/pf-apply-denied.err"; then
      cat "$work/pf-apply-denied.err" >&2
      exit 1
    fi
  fi
  test ! -e /conf/switchyard/opnsense-gateway.json
  test "$(sha256 -q /conf/config.xml)" = "$config_before"
  test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
  # The fixture clears only its own old flows, then creates a current-policy state.
  pfctl -k 192.0.2.42 -k 203.0.113.70
  packet_connect 192.0.2.42 45026 swy-exit-a
  if [ -r /mnt/probe/follow.sh ]; then
    . /mnt/probe/follow.sh
    exercise_opnsense_follow
    return
  fi
  if [ -f /mnt/probe/reload-noop ]; then
    mkfifo -m 0600 "$work/boot-ready" "$work/boot-release"
    /usr/local/bin/php -r '
      $boot = fopen("/var/run/booting", "a+e");
      if (!$boot || !flock($boot, LOCK_EX | LOCK_NB)) { exit(1); }
      file_put_contents($argv[1], "locked\n");
      if (file_get_contents($argv[2]) !== "release\n") { exit(1); }
    ' "$work/boot-ready" "$work/boot-release" &
    boot_pid=$!
    read -r boot_status < "$work/boot-ready"
    test "$boot_status" = locked
    reload_status=0
    apply_pf_node "$work/pf-node.json" > "$work/pf-reload-fault.json" 2> "$work/pf-reload-fault.err" || reload_status=$?
    printf '%s\n' release > "$work/boot-release"
    wait "$boot_pid"
    test "$reload_status" -ne 0
    test ! -s "$work/pf-reload-fault.json"
    if ! jq -e '.phase == "restored" and (.result | not)' /conf/switchyard/opnsense-gateway.json >/dev/null; then
      cat "$work/pf-reload-fault.err" >&2
      jq '{phase}' /conf/switchyard/opnsense-gateway.json
      exit 1
    fi
    scoped_filter read "$packet_rule" packet-lease | jq -e '.rule.gateway == "SWY_PACKET_A"' >/dev/null
    test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
    packet_connect 192.0.2.42 45037 swy-exit-a
    packet_connect 192.0.2.43 45038 blocked
    acl_probe 192.0.2.42 45039 blocked
    acl_probe 192.0.2.44 45040 swy-exit-a
    echo 'native OPNsense skipped reload under its boot predicate; official agent restored the exact leased model and active traffic stayed on the original gateway'
    jq -ncM --arg active "$pf_before" --slurpfile journal /conf/switchyard/opnsense-gateway.json \
      '{switchyardFixture:"pf-gateway-restored",result:{phase:$journal[0].phase,planHash:$journal[0].permit.planHash,nodeFence:$journal[0].permit.nodeFence,activeRulesSha256:$active}}'
    return 0
  fi
  if [ -f /mnt/probe/crash-reload ]; then
    install -d -m 0700 /tmp/switchyard-reload-fault
    mkfifo -m 0600 /tmp/switchyard-reload-fault/release
    reload_script=/usr/local/etc/rc.filter_configure
    mv "$reload_script" "$reload_script.switchyard-fixture"
    cat > "$reload_script" <<'SH'
#!/bin/sh
set -eu
printf '%s\n' ready > /tmp/switchyard-reload-fault/ready
IFS= read -r action < /tmp/switchyard-reload-fault/release
test "$action" = reload
exec /usr/local/etc/rc.filter_configure.switchyard-fixture "$@"
SH
    chmod 0700 "$reload_script"
    /mnt/probe/switchyard node-opnsense-apply --config "$work/pf-node.json" --management "$client_dir/management.json" \
      > "$work/pf-killed.json" 2> "$work/pf-killed.err" &
    apply_pid=$!
    for attempt in $(seq 1 150); do
      if grep -qx ready /tmp/switchyard-reload-fault/ready 2>/dev/null; then break; fi
      kill -0 "$apply_pid" 2>/dev/null || { cat "$work/pf-killed.err" >&2; exit 1; }
      sleep .08
    done
    grep -qx ready /tmp/switchyard-reload-fault/ready
    jq -e '.phase == "activating"' /conf/switchyard/opnsense-gateway.json >/dev/null
    scoped_filter read "$packet_rule" packet-lease | jq -e '.rule.gateway == "SWY_PACKET_B"' >/dev/null
    test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
    packet_connect 192.0.2.42 45031 swy-exit-a
    kill -KILL "$apply_pid"
    if wait "$apply_pid"; then exit 1; fi
    test ! -s "$work/pf-killed.json"
    if apply_pf_node "$work/pf-node.json" > "$work/pf-install-busy.json" 2> "$work/pf-install-busy.err"; then exit 1; fi
    test ! -s "$work/pf-install-busy.json"
    grep -q 'node block journal is locked by another operation' "$work/pf-install-busy.err"
    if [ -f /mnt/probe/timeout-reload ]; then
      service switchyard_gateway stop
      local_rule=$(add_scoped_rule_request "$(jq -nc '{
        rule:{description:"Concurrent native rule during gateway confirmation",action:"block",enabled:"1",quick:"1",
          interface:"opt3",direction:"in",ipprotocol:"inet",protocol:"TCP",source_net:"192.0.2.44",
          destination_net:"203.0.113.70",destination_port:"43204",sequence:"35"}
      }')")
      api get_rule/"$local_rule" > "$work/opnsense-local-before.json"
      jq -e '.rule.description == "Concurrent native rule during gateway confirmation"' "$work/opnsense-local-before.json" >/dev/null
      if [ -f /mnt/probe/conflict-reload ]; then
        api set_rule/"$packet_rule" --json '{"rule":{"sequence":"399"}}' > "$work/opnsense-conflicting-save.json"
        jq -e '.result == "saved"' "$work/opnsense-conflicting-save.json" >/dev/null
        scoped_filter read "$packet_rule" packet-lease > "$work/opnsense-conflicting-model.json"
        jq -e '.rule.gateway == "SWY_PACKET_B"' "$work/opnsense-conflicting-model.json" >/dev/null
        jq -e --arg native "$(jq -r '.rule.digest' "$work/opnsense-conflicting-model.json")" \
          '.recovery.rules[0].rule.modelDigest != $native' /conf/switchyard/opnsense-gateway.json >/dev/null
      fi
      ifconfig vtnet0 down
      if /mnt/probe/switchyard node-opnsense-plan --config "$work/pf-node.json" > "$work/pf-offline.json" 2> "$work/pf-offline.err"; then
        echo 'controller remained reachable after isolated management link was disconnected'
        exit 1
      fi
      test ! -s "$work/pf-offline.json"
    fi
    printf '%s\n' reload > /tmp/switchyard-reload-fault/release
    for attempt in $(seq 1 150); do
      if pfctl -P -s rules | grep -F "$packet_rule" | grep -Fq '198.51.101.15'; then break; fi
      sleep .08
    done
    pfctl -P -s rules | grep -F "$packet_rule" | grep -Fq '198.51.101.15'
    mv -f "$reload_script.switchyard-fixture" "$reload_script"
    if [ -f /mnt/probe/timeout-reload ]; then
      packet_connect 192.0.2.42 45042 swy-exit-b
      pfctl -P -s rules | grep -Fq "$local_rule"
      expected_phase=restored
      if [ -f /mnt/probe/conflict-reload ]; then expected_phase=conflict; fi
      rules_before_recovery=$(pfctl -P -a '*' -s rules | sha256 -q)
      service switchyard_gateway start
      for attempt in $(seq 1 50); do
        phase=$(jq -er '.phase' /conf/switchyard/opnsense-gateway.json)
        if [ "$phase" = "$expected_phase" ]; then break; fi
        sleep 1
      done
      if [ "$phase" != "$expected_phase" ]; then
        printf 'native recovery phase was %s, expected %s\n' "$phase" "$expected_phase" >&2
        exit 1
      fi
      jq -e '(.result | not) and (.recovery.rules | length == 1)' /conf/switchyard/opnsense-gateway.json >/dev/null
      api get_rule/"$local_rule" > "$work/opnsense-local-after.json"
      cmp "$work/opnsense-local-before.json" "$work/opnsense-local-after.json"
      pfctl -P -s rules | grep -Fq "$local_rule"
      if [ "$phase" = conflict ]; then
        scoped_filter read "$packet_rule" packet-lease | cmp - "$work/opnsense-conflicting-model.json"
        test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$rules_before_recovery"
        packet_connect 192.0.2.42 45043 swy-exit-b
        echo 'native recovery marked inconsistent scope as conflict and preserved the local edit, active PF and existing native forwarding'
      else
        scoped_filter read "$packet_rule" packet-lease | jq -e '.rule.gateway == "SWY_PACKET_A"' >/dev/null
        pfctl -P -s rules | grep -F "$packet_rule" | grep -Fq '198.51.100.14'
        packet_connect 192.0.2.42 45043 swy-exit-a
        echo 'native recovery service restarted with unavailable authorities, restored only the timed-out gateway and preserved a concurrent native API rule and its traffic effect'
      fi
      packet_connect 192.0.2.43 45044 blocked
      acl_probe 192.0.2.42 45045 blocked
      acl_probe 192.0.2.44 45046 blocked
      packet_connect 192.0.2.44 45047 swy-exit-a
      jq -ncM --arg active "$(pfctl -P -a '*' -s rules | sha256 -q)" --arg local "$local_rule" \
        --slurpfile journal /conf/switchyard/opnsense-gateway.json '{switchyardFixture:"pf-gateway-timeout",result:{
          phase:$journal[0].phase,planHash:$journal[0].permit.planHash,nodeFence:$journal[0].permit.nodeFence,
          activeRulesSha256:$active,preservedRuleUUID:$local}}'
      return 0
    fi
    for attempt in $(seq 1 30); do
      if apply_pf_node "$work/pf-node.json" > "$work/pf-first-apply.json" 2> "$work/pf-install-busy.err"; then break; fi
      grep -q 'node block journal is locked by another operation' "$work/pf-install-busy.err" || {
        cat "$work/pf-install-busy.err" >&2; exit 1; }
      sleep .1
    done
    test -s "$work/pf-first-apply.json"
    echo 'formal OPNsense apply was killed between the saved model and PF reload; inherited lock serialized the next process, and the official retry read back the real active result'
  elif [ -f /mnt/probe/sign-gateway-receipt ]; then
    openssl rand -out "$client_dir/foreign-signing.seed" 32
    chmod 0600 "$client_dir/foreign-signing.seed"
    if sign_pf_node "$client_dir/foreign-signing.seed" > "$work/pf-wrong-signature.json" 2> "$work/pf-wrong-signature.err"; then exit 1; fi
    test ! -s "$work/pf-wrong-signature.json"
    grep -q 'routed installation receipt is invalid or stale' "$work/pf-wrong-signature.err"
    test ! -e /conf/switchyard/opnsense-gateway.json
    test "$config_before" = "$(sha256 -q /conf/config.xml)"
    test "$pf_before" = "$(pfctl -P -a '*' -s rules | sha256 -q)"
    if [ -r /mnt/probe/confirm-readback.sh ]; then
      sign_pf_node "$client_dir/routed-signing.seed" > "$work/pf-signed.json"
      jq -cM '.installation as $proof | {
        planHash:$proof.permit.planHash,targetRevision:$proof.permit.targetRevision,
        operationId:$proof.permit.operationId,nodeFence:$proof.permit.nodeFence,
        activeRulesSha256:$proof.activeRulesSha256,managementPathSha256:$proof.managementPathSha256
      }' "$work/pf-signed.json" > "$work/pf-first-apply.json"
    else
      sign_pf_node "$client_dir/routed-signing.seed" > /dev/null
      apply_pf_node "$work/pf-node.json" > "$work/pf-first-apply.json"
    fi
  elif ! apply_pf_node "$work/pf-node.json" > "$work/pf-first-apply.json"; then
    pfctl -P -vv -s states | awk '/192[.]0[.]2[.]42/ { show=5 } show>0 { print; show-- }'
    if [ -f /conf/switchyard/opnsense-gateway.json ]; then jq '{phase}' /conf/switchyard/opnsense-gateway.json; fi
    stat -f 'native config owner=%u mode=%p links=%l' /conf/config.xml
    scoped_filter read "$packet_rule" packet-lease >/dev/null
    exit 1
  fi
  packet_connect 192.0.2.42 45027 swy-exit-b
  packet_connect 192.0.2.43 45028 blocked
  acl_probe 192.0.2.42 45029 blocked
  acl_probe 192.0.2.44 45030 swy-exit-a
  config_after=$(sha256 -q /conf/config.xml)
  pf_after=$(pfctl -P -a '*' -s rules | sha256 -q)
  test "$config_after" != "$config_before"
  test "$pf_after" != "$pf_before"
  if [ -r /mnt/probe/confirm-readback.sh ]; then
    echo 'shipped node-opnsense-apply installed and signed a real new egress for the current-observation fixture'
  else
    apply_pf_node "$work/pf-node.json" > "$work/pf-replayed-apply.json"
    cmp "$work/pf-first-apply.json" "$work/pf-replayed-apply.json"
    echo 'shipped node-opnsense-apply refused a pre-existing unapproved PF state, then installed a real new egress and replayed the local record without rewriting PF'
  fi
  test "$config_after" = "$(sha256 -q /conf/config.xml)"
  test "$pf_after" = "$(pfctl -P -a '*' -s rules | sha256 -q)"
  jq -e --arg pf "$pf_after" '.phase == "verified" and .result.activeRulesSha256 == $pf' /conf/switchyard/opnsense-gateway.json >/dev/null
  jq -ncM --slurpfile result "$work/pf-first-apply.json" '{switchyardFixture:"pf-gateway-applied",result:$result[0]}'
  if [ -f /mnt/probe/sign-gateway-receipt ]; then
    if [ ! -f /mnt/probe/confirm-readback.sh ]; then
      sign_pf_node "$client_dir/routed-signing.seed" > "$work/pf-signed.json"
      sign_pf_node "$client_dir/routed-signing.seed" | cmp - "$work/pf-signed.json"
    fi
    test "$config_after" = "$(sha256 -q /conf/config.xml)"
    test "$pf_after" = "$(pfctl -P -a '*' -s rules | sha256 -q)"
    jq -e --arg pf "$pf_after" '.installation.activeRulesSha256 == $pf and (.signature | length == 86)' "$work/pf-signed.json" >/dev/null
    if [ -f /mnt/probe/confirm-readback.sh ]; then
      . /mnt/probe/confirm-readback.sh
      reject_observe 'OPNsense assignment is stale or not authorized' "$work/pf-node.json"
    fi
    printf 'SWY_PF_SIGNED_RECEIPT=%s\n' "$(cat "$work/pf-signed.json")"
    if [ -f /mnt/probe/confirm-readback.sh ]; then exercise_confirmed_observation; fi
  fi
fi
