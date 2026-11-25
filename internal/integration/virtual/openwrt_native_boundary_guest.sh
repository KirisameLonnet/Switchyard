#!/bin/sh
set -eu

ubus -t 20 wait_for system network service uci session
for attempt in 1 2 3 4 5 6 7 8 9 10; do
  if nft list table inet fw4 >/dev/null 2>&1; then break; fi
  sleep 1
done
nft list table inet fw4 >/dev/null
board=$(ubus call system board)
test "$(printf '%s\n' "$board" | jsonfilter -e '@.release.distribution')" = OpenWrt
test "$(printf '%s\n' "$board" | jsonfilter -e '@.release.target')" = x86/64
printf '%s\n' "$board" | jsonfilter -e '@.release.description' -e '@.kernel'
apk --no-network info -v 2>/dev/null | grep -E '^(firewall4|netifd|procd|rpcd|ubus|uci)-[0-9]'
ubus -v list network | grep -F '"reload"'
ubus -v list service | grep -F '"set"'
fw4 check

if [ ! -f /tmp/swy/inspect-only ]; then
  config_before=$(sha256sum /etc/config/firewall)
  rules_before=$(nft --stateless list table inet fw4 | sha256sum)
  for command in node-prepare node-apply node-stage-takeover node-routed-prepare node-routed-apply node-routed-watch node-routed-resume; do
    if /tmp/swy/switchyard "$command" --config /tmp/missing > /tmp/swy-result 2> /tmp/swy-error; then
      echo "Linux $command ran on OpenWrt"
      exit 1
    fi
    test ! -s /tmp/swy-result
    grep -qx 'unsupported-capability: OpenWrt requires native UCI, netifd and fw4 installation' /tmp/swy-error
  done
  test "$config_before" = "$(sha256sum /etc/config/firewall)"
  test "$rules_before" = "$(nft --stateless list table inet fw4 | sha256sum)"
  echo 'All seven shipped Linux preparation or mutation commands rejected OpenWrt with native configuration and active fw4 unchanged'

  if uci -q get firewall.swy_rpc_boundary || uci -q get firewall.swy_local_boundary; then exit 1; fi
  session=$(ubus call session create '{"timeout":60}' | jsonfilter -e '@.ubus_rpc_session')
  test ${#session} -eq 32
  ubus call session grant "{\"ubus_rpc_session\":\"$session\",\"scope\":\"uci\",\"objects\":[[\"firewall\",\"read\"],[\"firewall\",\"write\"]]}"
  ubus call uci add "{\"config\":\"firewall\",\"type\":\"rule\",\"name\":\"swy_rpc_boundary\",\"values\":{\"name\":\"Isolated RPC rule\",\"src\":\"lan\",\"target\":\"DROP\",\"enabled\":\"0\"},\"ubus_rpc_session\":\"$session\"}"
  ubus call uci apply "{\"rollback\":true,\"timeout\":6,\"ubus_rpc_session\":\"$session\"}"
  test "$(uci -q get firewall.swy_rpc_boundary.enabled)" = 0
  uci set firewall.swy_local_boundary=rule
  uci set firewall.swy_local_boundary.name='Independent local edit during RPC timeout'
  uci set firewall.swy_local_boundary.src=lan
  uci set firewall.swy_local_boundary.target=ACCEPT
  uci set firewall.swy_local_boundary.enabled=0
  uci commit firewall
  test "$(uci -q get firewall.swy_local_boundary.target)" = ACCEPT
  test "$(uci -q get firewall.swy_rpc_boundary.target)" = DROP
  echo 'Both native sections observed after independent commits and before rpcd timeout'
  for attempt in 1 2 3 4 5 6 7 8 9 10; do
    if ! uci -q get firewall.swy_rpc_boundary >/dev/null; then break; fi
    sleep 1
  done
  if uci -q get firewall.swy_rpc_boundary || uci -q get firewall.swy_local_boundary; then exit 1; fi
  test "$config_before" = "$(sha256sum /etc/config/firewall)"
  fw4 check
  ubus call session destroy "{\"ubus_rpc_session\":\"$session\"}"
  echo 'Native rpcd timeout removed both scoped and independent sections and restored the original firewall file'
  exit 0
fi

inspect_native() {
  /tmp/swy/switchyard node-openwrt-inspect
}
inspect_native > /tmp/swy-initial.json
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.schemaVersion')" = switchyard.openwrt-native-observation.v1
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.version')" = 25.12.6
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.networkConfigSha256')" = "$(sha256sum /etc/config/network | cut -d ' ' -f1)"
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.firewallConfigSha256')" = "$(sha256sum /etc/config/firewall | cut -d ' ' -f1)"
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.interfaces[@.interface="lan"].device')" = br-lan
test "$(jsonfilter -i /tmp/swy-initial.json -e '@.fw4ActiveSha256')" = "$(nft --stateless list table inet fw4 | sha256sum | cut -d ' ' -f1)"

if uci -q get firewall.swy_observation; then exit 1; fi
uci set firewall.swy_observation=rule
uci set firewall.swy_observation.name='Independent OpenWrt native observation rule'
uci set firewall.swy_observation.src='*'
uci set firewall.swy_observation.proto=tcp
uci set firewall.swy_observation.dest_port=64043
uci set firewall.swy_observation.target=DROP
if inspect_native > /tmp/swy-result 2> /tmp/swy-error; then exit 1; fi
test ! -s /tmp/swy-result
grep -qx 'OpenWrt has staged native network or firewall edits' /tmp/swy-error
uci commit firewall
fw4 check
inspect_native > /tmp/swy-before-reload.json
declared=$(jsonfilter -i /tmp/swy-before-reload.json -e '@.firewallConfigSha256')
generated=$(jsonfilter -i /tmp/swy-before-reload.json -e '@.fw4GeneratedSha256')
old_active=$(jsonfilter -i /tmp/swy-before-reload.json -e '@.fw4ActiveSha256')
test "$declared" != "$(jsonfilter -i /tmp/swy-initial.json -e '@.firewallConfigSha256')"
test "$generated" != "$(jsonfilter -i /tmp/swy-initial.json -e '@.fw4GeneratedSha256')"
test "$old_active" = "$(jsonfilter -i /tmp/swy-initial.json -e '@.fw4ActiveSha256')"
fw4 reload
inspect_native > /tmp/swy-after-reload.json
test "$declared" = "$(jsonfilter -i /tmp/swy-after-reload.json -e '@.firewallConfigSha256')"
test "$generated" = "$(jsonfilter -i /tmp/swy-after-reload.json -e '@.fw4GeneratedSha256')"
test "$old_active" != "$(jsonfilter -i /tmp/swy-after-reload.json -e '@.fw4ActiveSha256')"
nft --stateless list table inet fw4 | grep -F 'tcp dport 64043' | grep -Fq 'Independent OpenWrt native observation rule'
echo 'The shipped OpenWrt node observer distinguished staged UCI edits, committed definitions, generated fw4 and active nftables before and after native reload'
