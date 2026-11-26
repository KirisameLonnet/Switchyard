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
  wait_follower_state "$work/pf-follow-offline.log" unavailable 200
  grep -Fq 'code = Unavailable' "$work/pf-follow-offline.log"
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
  test "$action" = SWY_PF_FOLLOW_FINISH
  kill -TERM "$follower_pid"
  wait "$follower_pid"
  cmp "$pending" "$work/pf-killed-proof.json"
  test "$before_config" = "$(sha256 -q /conf/config.xml)"
  test "$before_pf" = "$(pfctl -P -a '*' -s rules | sha256 -q)"
  test "$before_journal" = "$(sha256 -q "$journal")"
  echo SWY_PF_FOLLOW_FINISHED
}
