#!/bin/sh
# Explicit laboratory operator step: install the neutral attachment proposed
# and rechecked by Switchyard. This does not install a client policy.
set -eu
umask 077
swy=/tmp/switchyard
work=/etc/switchyard/personal/registration-lan
mkdir -p "$work"
chmod 700 "$work"
cat > "$work/request.json" <<'JSON'
{"scope":{"tenantId":"tenant-a","nodeId":"dorm-router","namespaceId":"root"},"lease":{"leaseId":"personal_lan","networkInterface":"lan"}}
JSON
draft="$work/prepared.json"
if test -f "$work/registered.json"; then
  "$swy" node-openwrt-lease-prepare --registered "$draft"
  exit
fi
sha256sum /etc/config/network /etc/bird.conf > "$work/native-before.sha256"
"$swy" node-openwrt-lease-prepare --request "$work/request.json" > "$draft"
"$swy" node-openwrt-lease-prepare --check-prepared "$draft" > "$work/rechecked.json"
cmp "$draft" "$work/rechecked.json"
mkdir -p /etc/switchyard/fw4.d
material() { jsonfilter -i "$draft" -e "@.includes[$1].$2"; }
for index in 0 1; do
  section=$(material "$index" section)
  target=$(material "$index" path)
  case "$section:$target" in
    swy_personal_lan_defs:/etc/switchyard/fw4.d/swy_personal_lan_defs.nft|swy_personal_lan_forward:/etc/switchyard/fw4.d/swy_personal_lan_forward.nft) : ;;
    *) echo 'Unexpected laboratory registration target' >&2; exit 1 ;;
  esac
  test ! -e "$target"
  printf '%s\n' "$(material "$index" content)" > "$target"
  uci set "firewall.$section=include"
  uci set "firewall.$section.type=nftables"
  uci set "firewall.$section.path=$target"
  uci set "firewall.$section.position=$(material "$index" position)"
  if test "$index" = 1; then uci set "firewall.$section.chain=$(material "$index" chain)"; fi
done
uci commit firewall
fw4 check
/etc/init.d/firewall reload
"$swy" node-openwrt-lease-prepare --registered "$draft" > "$work/registered.json"
sha256sum /etc/config/network /etc/bird.conf > "$work/native-after.sha256"
cmp "$work/native-before.sha256" "$work/native-after.sha256"
cat "$work/registered.json"
