# Sourced while the actual native path and observations are still live.
client_dir=/tmp/pf-node-client
install -d -m 0700 "$client_dir"
for leaf in node.json intent-node.pem intent-node-key.pem recovery-node.pem recovery-node-key.pem; do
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
if /mnt/probe/switchyard node-opnsense-prepare --config "$work/pf-node-foreign.json" > "$work/pf-node-denied.json" 2> "$work/pf-node-denied.err"; then
  echo 'shipped node-opnsense-prepare accepted a mismatched authorization'
  exit 1
fi
test ! -s "$work/pf-node-denied.json"
grep -q 'OPNsense assignment is stale or not authorized for this node scope' "$work/pf-node-denied.err"
/mnt/probe/switchyard node-opnsense-prepare --config "$work/pf-node.json" > "$work/pf-prepared.json"
test "$(sha256 -q /conf/config.xml)" = "$config_before"
test "$(pfctl -P -a '*' -s rules | sha256 -q)" = "$pf_before"
jq -e --arg pf "$pf_before" '.gatewayPreparation.activeRulesSha256 == $pf' "$work/pf-prepared.json" >/dev/null
if [ -r /mnt/probe/scoped-packet-ipv6.sh ]; then
  packet_udp6_connect 2001:db8:100::42 45112 swy-exit-a
  packet_udp6_connect 2001:db8:100::43 45113 blocked
else
  packet_connect 192.0.2.42 45011 swy-exit-a
  packet_connect 192.0.2.43 45012 blocked
fi
echo 'shipped node-opnsense-prepare rejected the foreign lease, checked the active Work and preserved real forwarding and the native deny'
jq -ncM --slurpfile result "$work/pf-prepared.json" '{switchyardFixture:"pf-live-node-prepared",result:$result[0]}'
