#!/bin/sh
# Executed only in the signed isolated snapshot without external NICs.
set -eu
umask 077
ubus -t 15 wait_for system service network uci
test "$(ubus call system board | jsonfilter -e '@.release.version')" = 25.12.6
ls /sys/class/net | awk '$0 != "lo" && $0 != "br-lan" {exit 1}'
swy=/tmp/swy/switchyard
work=/tmp/swy-registration
mkdir -m 0700 "$work"
request="$work/request.json"
draft="$work/draft.json"
alternate="$work/alternate.json"

uci set network.swy_attach_device=device
uci set network.swy_attach_device.name=swy-lan
uci set network.swy_attach_device.type=bridge
uci set network.swy_attach_device.bridge_empty=1
uci set network.swy_attach=interface
uci set network.swy_attach.proto=static
uci set network.swy_attach.device=swy-lan
uci set network.swy_attach.ipaddr=192.0.2.17
uci set network.swy_attach.netmask=255.255.255.0
uci commit network
ubus call network reload
for attempt in 1 2 3 4 5; do
  if [ "$(ubus call network.interface.swy_attach status | jsonfilter -e '@.up')" = true ]; then break; fi
  sleep 1
done
test "$(ubus call network.interface.swy_attach status | jsonfilter -e '@.l3_device')" = swy-lan

rule=$(uci add firewall rule)
uci set "firewall.$rule.name=Independent operator rule"
uci set "firewall.$rule.src=lan"
uci set "firewall.$rule.dest=wan"
uci set "firewall.$rule.proto=tcp"
uci set "firewall.$rule.dest_port=9991"
uci set "firewall.$rule.target=REJECT"
uci commit firewall
/etc/init.d/firewall reload
nft --stateless list table inet fw4 | grep -F 'Independent operator rule'

make_request() {
  printf '{"scope":{"tenantId":"isolated","nodeId":"signed-router","namespaceId":"fw4-root"},"lease":{"leaseId":"%s","networkInterface":"swy_attach"}}\n' "$1"
}
make_request attach > "$request"
prepare() { "$swy" node-openwrt-lease-prepare --request "$1"; }
recheck() { "$swy" node-openwrt-lease-prepare --check-prepared "$1"; }
registered() { "$swy" node-openwrt-lease-prepare --registered "$1"; }
reject() {
  message=$1
  shift
  if "$@" > "$work/refused" 2> "$work/error"; then
    echo 'unexpected native preparation success' >&2
    return 1
  fi
  test ! -s "$work/refused"
  grep -Fq "$message" "$work/error" || { cat "$work/error" >&2; return 1; }
}
native_digests() {
  sha256sum /etc/config/network /etc/config/firewall
  fw4 print | sha256sum
  nft --stateless list table inet fw4 | sha256sum
}

native_digests > "$work/before"
prepare "$request" > "$draft"
native_digests > "$work/prepared"
cmp "$work/before" "$work/prepared"
test ! -e /etc/switchyard/fw4.d/swy_attach_defs.nft
test "$(jsonfilter -i "$draft" -e '@.before.l3Device')" = swy-lan
test "$(jsonfilter -i "$draft" -e '@.fw4CandidateSha256' | wc -c)" -eq 65
prepare "$request" > "$alternate"
test "$(jsonfilter -i "$alternate" -e '@.nonce')" != "$(jsonfilter -i "$draft" -e '@.nonce')"
reject 'OpenWrt fw4 lease declaration' registered "$draft"
echo 'Product lease preparation checked the complete nft candidate and left UCI, fw4, active chains and reserved paths unchanged.'

# An unrelated operator has a native RPC draft for the same package.
# Its session and delta stay live and unchanged during product preparation.
foreign_sid=$(ubus call session create '{"timeout":60}' | jsonfilter -e '@.ubus_rpc_session')
test -n "$foreign_sid"
foreign_key=$(printf '{"ubus_rpc_session":"%s"}' "$foreign_sid")
forget_foreign() { ubus call session destroy "$foreign_key" >/dev/null; }
trap forget_foreign EXIT
ubus call session grant "$(printf '{"ubus_rpc_session":"%s","scope":"uci","objects":[["firewall","read"],["firewall","write"]]}' "$foreign_sid")" >/dev/null
foreign_uci=$(printf '{"ubus_rpc_session":"%s","config":"firewall"}' "$foreign_sid")
ubus call uci set "$(printf '{"ubus_rpc_session":"%s","config":"firewall","section":"%s","values":{"dest_port":"9995"}}' "$foreign_sid" "$rule")" >/dev/null
ubus call uci changes "$foreign_uci" > "$work/foreign-before"
grep -Fq 9995 "$work/foreign-before"
draft_directories() {
  for path in /var/run/rpcd/uci-*; do
    if [ -d "$path" ]; then printf '%s\n' "$path"; fi
  done
}
draft_directories > "$work/sessions-before"
test "$(wc -l < "$work/sessions-before")" -eq 1
if recheck "$draft" > /dev/full 2> "$work/lost-response"; then
  echo 'unexpected success writing the response to a full device' >&2
  exit 1
fi
grep -Fq 'no space left on device' "$work/lost-response"
recheck "$draft" > "$work/with-foreign"
cmp "$draft" "$work/with-foreign"
draft_directories > "$work/sessions-after"
cmp "$work/sessions-before" "$work/sessions-after"
ubus call uci changes "$foreign_uci" > "$work/foreign-after"
cmp "$work/foreign-before" "$work/foreign-after"
native_digests > "$work/after-foreign"
cmp "$work/before" "$work/after-foreign"
test -z "$(uci changes firewall)"
forget_foreign
trap - EXIT
echo 'Native private UCI check survived a lost response and private retry; the other rpcd draft was neither merged nor reverted.'

uci set "firewall.$rule.dest_port=9992"
mkdir "$work/private-uci"
test "$(uci -t "$work/private-uci" get "firewall.$rule.dest_port")" = 9992
reject 'OpenWrt has staged native network or firewall edits' prepare "$request"
uci revert "firewall.$rule"
uci set firewall.swy_attach_defs=rule
uci set firewall.swy_attach_defs.name='Conflicting named declaration'
uci commit firewall
reject 'would reuse an existing native name' prepare "$request"
test "$(uci get firewall.swy_attach_defs)" = rule
uci delete firewall.swy_attach_defs
uci commit firewall

# A late claimant may use the same stable ID but cannot obtain the
# original native ownership proof.
mkdir -p /etc/switchyard/fw4.d
printf 'operator data\n' > /etc/switchyard/fw4.d/swy_attach_defs.nft
reject 'would reuse an existing native name' prepare "$request"
reject 'would reuse an existing native name' recheck "$draft"
test "$(cat /etc/switchyard/fw4.d/swy_attach_defs.nft)" = 'operator data'
rm /etc/switchyard/fw4.d/swy_attach_defs.nft
native_digests > "$work/restored"
cmp "$work/before" "$work/restored"
uci set "firewall.$rule.dest_port=9992"
uci commit firewall
reject 'native baseline no longer matches' recheck "$draft"
test "$(uci get "firewall.$rule.dest_port")" = 9992
uci set "firewall.$rule.dest_port=9991"
uci commit firewall
recheck "$draft" > "$work/rechecked.json"
cmp "$draft" "$work/rechecked.json"

material() { jsonfilter -i "$draft" -e "@.includes[$1].$2"; }
for index in 0 1; do
  section=$(material "$index" section)
  path=$(material "$index" path)
  position=$(material "$index" position)
  printf '%s\n' "$(material "$index" content)" > "$path"
  uci set "firewall.$section=include"
  uci set "firewall.$section.type=nftables"
  uci set "firewall.$section.path=$path"
  uci set "firewall.$section.position=$position"
  if [ "$index" = 1 ]; then
    uci set "firewall.$section.chain=$(material "$index" chain)"
  fi
done
uci commit firewall
reject 'OpenWrt fw4 lease declaration' registered "$draft"
fw4 check
/etc/init.d/firewall reload
test "$(nft --stateless -j list chain inet fw4 forward | jsonfilter -e '@.nftables[2].rule.expr[0].jump.target')" = swy_attach
registered "$draft" > "$work/capabilities"
test "$(jsonfilter -i "$work/capabilities" -e '@.schemaVersion')" = switchyard.openwrt-fw4-capabilities.v1
test "$(jsonfilter -i "$work/capabilities" -e '@.nodes[0].expected.l3Device')" = swy-lan
reject 'cannot be bound to the observed native state' registered "$alternate"
grep -Fq 'Independent operator rule' /etc/config/firewall
nft --stateless list table inet fw4 | grep -F 'Independent operator rule'
echo 'Native UCI commit and firewall reload activated the neutral first jump. Confirmation rejected the competing nonce and preserved the preexisting native rule.'

uci set "firewall.$rule.dest_port=9993"
uci commit firewall
/etc/init.d/firewall reload
nft --stateless list table inet fw4 | grep -F 'tcp dport 9993'
reject 'cannot be bound to the observed native state' registered "$draft"
test "$(uci get "firewall.$rule.dest_port")" = 9993
uci set "firewall.$rule.dest_port=9991"
uci commit firewall
/etc/init.d/firewall reload
registered "$draft" > "$work/capabilities-rechecked"
for field in l3Device networkSha256 firewallSha256 definitionsSha256 forwardJumpSha256; do
  test "$(jsonfilter -i "$work/capabilities" -e "@.nodes[0].expected.$field")" =        "$(jsonfilter -i "$work/capabilities-rechecked" -e "@.nodes[0].expected.$field")"
done
cp "$work/capabilities-rechecked" "$work/capabilities"
echo 'Capability issuance rejected an independent committed rule change without rolling it back. Exact native restoration recovered the original observation.'

printf '%s\n' '{"schemaVersion":"switchyard.intent.v1","tenantId":"isolated","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}' > "$work/intent"
printf '%s\n' '{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"isolated","sources":[]}' > "$work/sources"
printf '%s\n' '{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"isolated","subjectId":"managed-source","nodeId":"signed-router","namespaceId":"fw4-root","interface":"swy-lan","sources":["192.0.2.40/32","2001:db8::40/128"]}]}' > "$work/inventory"
"$swy" compile --tenant isolated --compiler-version switchyard.openwrt-block.release.v1 \
  --intent "$work/intent" --intent-version native-registration --inventory "$work/inventory" --inventory-version native-registration \
  --capabilities "$work/capabilities" --capabilities-version native-registration --rule-sources "$work/sources" --rule-sources-version native-registration > "$work/release"
test "$(jsonfilter -i "$work/release" -e '@.planHash' | wc -c)" -eq 65
jsonfilter -i "$work/release" -e '@.nativePlans[0].program' > "$work/plan"
"$swy" node-openwrt-prepare --plan "$work/plan" > "$work/preflight"
test "$(jsonfilter -i "$work/preflight" -e '@.candidateFw4Sha256' | wc -c)" -eq 65
echo 'The shipped compiler consumed unmodified registered capabilities, and native preflight checked the resulting dual-stack source block without installing it.'

# Exercise a collision in live fw4 from a different native UCI section
# and file. No probe installs an nft rule directly.
mkdir -p /etc/switchyard/fw4.d
printf 'chain swy_collision { }\n' > /etc/switchyard/fw4.d/operator.nft
uci set firewall.operator_include=include
uci set firewall.operator_include.type=nftables
uci set firewall.operator_include.path=/etc/switchyard/fw4.d/operator.nft
uci set firewall.operator_include.position=table-pre
uci commit firewall
/etc/init.d/firewall reload
nft --stateless list chain inet fw4 swy_collision >/dev/null
make_request collision > "$work/collision.json"
reject 'would reuse an existing native name' prepare "$work/collision.json"
nft --stateless list chain inet fw4 swy_collision >/dev/null
echo 'An independently declared live chain with the same name was declined and left in place.'
