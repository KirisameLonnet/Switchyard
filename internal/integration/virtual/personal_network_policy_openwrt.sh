#!/bin/sh
# Explicit simulated-operator provisioning of independent netifd route leases.
# Policy rules themselves are produced and installed only by Switchyard.
set -eu
umask 077
test -z "$(uci changes network)"
test -z "$(uci changes firewall)"
work=/etc/switchyard/personal/policy
mkdir -p "$work"
chmod 700 "$work"
sha256sum /etc/bird.conf > "$work/bird-before.sha256"
cat > "$work/leases.txt" <<'LEASES'
direct wan 192.0.2.1 10001 0x01000000 80
proxy_a tun0 172.19.0.2 10002 0x02000000 82
proxy_b tun1 172.19.0.6 10003 0x03000000 84
home tun2 172.19.0.10 10004 0x04000000 86
LEASES
# Refuse a name collision before staging any declaration.
while read -r id network gateway table mark priority; do
  for suffix in lookup terminal route; do
    section=swy_policy_${id}_${suffix}
    existing=$(uci -q get "network.$section" || true)
    if test -n "$existing"; then
      case "$suffix" in
        lookup) test "$existing" = rule; test "$(uci get "network.$section.lookup")" = "$table"; test "$(uci get "network.$section.priority")" = "$priority"; test "$(uci get "network.$section.mark")" = "$mark/0xff000000" ;;
        terminal) test "$existing" = rule; test "$(uci get "network.$section.action")" = unreachable; test "$(uci get "network.$section.priority")" = "$((priority + 1))"; test "$(uci get "network.$section.mark")" = "$mark/0xff000000" ;;
        route) test "$existing" = route; test "$(uci get "network.$section.interface")" = "$network"; test "$(uci get "network.$section.gateway")" = "$gateway"; test "$(uci get "network.$section.table")" = "$table"; test "$(uci get "network.$section.target")" = 0.0.0.0/0 ;;
      esac
    fi
  done
done < "$work/leases.txt"
while read -r id network gateway table mark priority; do
  lookup=swy_policy_${id}_lookup
  terminal=swy_policy_${id}_terminal
  route=swy_policy_${id}_route
  uci set "network.$lookup=rule"
  uci set "network.$lookup.priority=$priority"
  uci set "network.$lookup.mark=$mark/0xff000000"
  uci set "network.$lookup.lookup=$table"
  uci set "network.$terminal=rule"
  uci set "network.$terminal.priority=$((priority + 1))"
  uci set "network.$terminal.mark=$mark/0xff000000"
  uci set "network.$terminal.action=unreachable"
  uci set "network.$route=route"
  uci set "network.$route.interface=$network"
  uci set "network.$route.gateway=$gateway"
  uci set "network.$route.target=0.0.0.0/0"
  uci set "network.$route.table=$table"
done < "$work/leases.txt"
uci commit network
/etc/init.d/network reload
defs=/etc/switchyard/fw4.d/swy_personal_lan_defs.nft
if ! grep -q '^chain swy_personal_lan_cls ' "$defs"; then
  printf '\nchain swy_personal_lan_cls { }\n' >> "$defs"
fi
pre=/etc/switchyard/fw4.d/swy_personal_lan_pre.nft
expected='jump swy_personal_lan_cls comment "switchyard:personal_lan:prerouting"'
if test -f "$pre"; then test "$(cat "$pre")" = "$expected"; else printf '%s\n' "$expected" > "$pre"; fi
section=swy_personal_lan_pre
if uci -q get "firewall.$section" > /dev/null; then
  test "$(uci get "firewall.$section.path")" = "$pre"
  test "$(uci get "firewall.$section.position")" = chain-pre
  test "$(uci get "firewall.$section.chain")" = mangle_prerouting
fi
uci set "firewall.$section=include"
uci set "firewall.$section.type=nftables"
uci set "firewall.$section.path=$pre"
uci set "firewall.$section.position=chain-pre"
uci set "firewall.$section.chain=mangle_prerouting"
uci commit firewall
fw4 check
/etc/init.d/firewall reload
sha256sum /etc/bird.conf > "$work/bird-after.sha256"
cmp "$work/bird-before.sha256" "$work/bird-after.sha256"
printf '{"leaseId":"personal_lan","networkInterface":"lan"}\n' > "$work/lease.json"
/tmp/switchyard node-openwrt-inspect --policy-anchor "$work/lease.json"
