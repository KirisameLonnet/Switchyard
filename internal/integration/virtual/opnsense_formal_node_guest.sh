# Sourced while the actual native path and observations are still live.
client_dir=/tmp/pf-node-client
install -d -m 0700 "$client_dir"
for leaf in node.json intent-node.pem intent-node-key.pem recovery-node.pem recovery-node-key.pem management.json; do
  install -m 0600 "/mnt/probe/pf-node-client/$leaf" "$client_dir/$leaf"
done
echo 'SWY_PF_AWAIT_REQUEST'
IFS= read -r request64
case "$request64" in *[!a-zA-Z0-9+/=]*|'') exit 1 ;; esac
printf '%s' "$request64" | base64 -d > "$work/pf-node-request.json"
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
