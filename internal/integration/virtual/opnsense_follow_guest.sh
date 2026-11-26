# Exercise the shipped follower in the signed guest.
wait_follower_state() {
  local log="$1" state="$2" tries="$3"
  for attempt in $(seq 1 "$tries"); do
    if grep -Fq "\"state\":\"$state\"" "$log"; then return 0; fi
    kill -0 "$follower_pid" 2>/dev/null || break
    sleep .2
  done
  cat "$log" >&2
  return 1
}

exercise_opnsense_follow() {
  journal=/conf/switchyard/opnsense-gateway.json
  pending=/conf/switchyard/opnsense-receipt.json
  test ! -e "$journal" && test ! -e "$pending"
  for file in /mnt/probe/pf-node-client/work-assigned*; do
    install -m 0600 "$file" "$client_dir/"
  done
  jq -nc --slurpfile cfg "$work/pf-node.json" --slurpfile mgmt "$client_dir/management.json" \
    --slurpfile receiver "$client_dir/work-assigned.json" --arg key "$client_dir/routed-signing.seed" '
      $cfg[0] as $node | {
        authority:$node.authority, management:$mgmt[0], receipt:$receiver[0], signingKey:$key,
        scope:($node.request|{tenantId,nodeId,namespaceId}), leases:$node.request.leases
      }
    ' > "$work/pf-follow.json"
  jq '.receipt.address = "10.0.2.2:65532"' "$work/pf-follow.json" > "$work/pf-follow-offline.json"
  /mnt/probe/switchyard node-opnsense-follow --config "$work/pf-follow-offline.json" > "$work/pf-follow-offline.log" 2>&1 &
  follower_pid=$!
  for attempt in $(seq 1 180); do
    if [ -s "$pending" ] && grep -Fq 'code = Unavailable' "$work/pf-follow-offline.log"; then break; fi
    kill -0 "$follower_pid" 2>/dev/null || break
    sleep .2
  done
  if [ ! -s "$pending" ] || ! grep -Fq 'code = Unavailable' "$work/pf-follow-offline.log"; then
    cat "$work/pf-follow-offline.log" >&2
    return 1
  fi
  jq -e --slurpfile request "$work/pf-node-request.json" '.phase == "verified" and .permit.nodeFence == $request[0].nodeFence' "$journal" >/dev/null
  cp "$pending" "$work/pf-killed-proof.json"
  jq -e --slurpfile checked "$journal" '.installation.permit == $checked[0].permit and (.signature | length == 86)' "$pending" >/dev/null
  kill -KILL "$follower_pid"
  if wait "$follower_pid"; then return 1; fi
  packet_connect 192.0.2.42 45027 swy-exit-b
  packet_connect 192.0.2.43 45028 blocked
  acl_probe 192.0.2.42 45029 blocked
  acl_probe 192.0.2.44 45030 swy-exit-a
  before_config=$(sha256 -q /conf/config.xml)
  before_pf=$(pfctl -P -a '*' -s rules | sha256 -q)
  before_journal=$(sha256 -q "$journal")
  jq -ncM --slurpfile journal "$journal" '{switchyardFixture:"pf-gateway-applied",result:$journal[0].result}'
  printf 'SWY_PF_SIGNED_RECEIPT=%s\n' "$(cat "$pending")"

  IFS= read -r action
  test "$action" = SWY_PF_FOLLOW_RESUME
  /mnt/probe/switchyard node-opnsense-follow --config "$work/pf-follow.json" > "$work/pf-follow.log" 2>&1 &
  follower_pid=$!
  wait_follower_state "$work/pf-follow.log" reported 90
  wait_follower_state "$work/pf-follow.log" ready 100
  echo SWY_PF_FOLLOW_READY
  IFS= read -r action
  if [ -f /mnt/probe/native-follow-conflict ]; then
    test "$action" = SWY_PF_FOLLOW_EDIT
    native_edit_follow_gateway SWY_PACKET_A 45061 swy-exit-a
    wait_follower_state "$work/pf-follow.log" conflicted 100
    echo SWY_PF_FOLLOW_CONFLICTED
    IFS= read -r action
    test "$action" = SWY_PF_FOLLOW_RESTORE
    native_edit_follow_gateway SWY_PACKET_B 45062 swy-exit-b
    for attempt in $(seq 1 100); do
      if grep '"state":"\(ready\|conflicted\)"' "$work/pf-follow.log" | tail -1 | grep -Fq '"state":"ready"'; then break; fi
      kill -0 "$follower_pid" 2>/dev/null || return 1
      sleep .2
    done
    grep '"state":"\(ready\|conflicted\)"' "$work/pf-follow.log" | tail -1 | grep -Fq '"state":"ready"'
    before_config=$(sha256 -q /conf/config.xml)
    echo SWY_PF_FOLLOW_RESTORED
    IFS= read -r action
  fi
  test "$action" = SWY_PF_FOLLOW_FINISH
  kill -TERM "$follower_pid"
  wait "$follower_pid"
  cmp "$pending" "$work/pf-killed-proof.json"
  test "$before_config" = "$(sha256 -q /conf/config.xml)"
  test "$before_pf" = "$(pfctl -P -a '*' -s rules | sha256 -q)"
  test "$before_journal" = "$(sha256 -q "$journal")"
  echo SWY_PF_FOLLOW_FINISHED
}

native_edit_follow_gateway() {
  local gateway="$1" port="$2" expected="$3"
  api set_rule/"$packet_rule" --json "$(jq -nc --arg gateway "$gateway" '{rule:{gateway:$gateway}}')" |
    jq -e '.result == "saved"' >/dev/null
  scoped_model_apply
  scoped_filter read "$packet_rule" packet-lease | jq -e --arg gateway "$gateway" '.rule.gateway == $gateway' >/dev/null
  pfctl -k 192.0.2.42 -k 203.0.113.70
  packet_connect 192.0.2.42 "$port" "$expected"
  acl_probe 192.0.2.42 "$((port + 20))" blocked
}
