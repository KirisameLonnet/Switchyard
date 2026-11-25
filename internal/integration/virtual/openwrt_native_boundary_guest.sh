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
