#!/bin/sh
# Runs only on the disposable signed image, with no network devices.
set -eu
umask 077
ubus -t 15 wait_for system service network uci
test "$(ubus call system board | jsonfilter -e '@.release.version')" = 25.12.6
test -e /sys/class/net/lo
ls /sys/class/net | awk '$0 != "lo" && $0 != "br-lan" {exit 1}'
for attempt in 1 2 3 4 5; do
  if nft list chain inet fw4 forward >/dev/null 2>&1; then break; fi
  sleep 1
done
nft list chain inet fw4 forward >/dev/null
test "$(uci -q get firewall.swy_probe_defs || :)" = ''
test "$(uci -q get firewall.swy_probe_forward || :)" = ''
mkdir -p /etc/switchyard/fw4.d

register_include() {
  uci set "firewall.$1=include"
  uci set "firewall.$1.type=nftables"
  uci set "firewall.$1.path=/etc/switchyard/fw4.d/$1.nft"
  uci set "firewall.$1.position=$2"
  if [ "$2" = chain-pre ]; then uci set "firewall.$1.chain=forward"; fi
}

write_definitions() {
  printf 'chain swy_probe { counter comment "switchyard:probe:%s"; }\n' "$1" > /etc/switchyard/fw4.d/next
  mv -f /etc/switchyard/fw4.d/next /etc/switchyard/fw4.d/swy_probe_defs.nft
}

first_jump() {
  nft --stateless -j list chain inet fw4 forward |
    jsonfilter -e '@.nftables[2].rule.expr[0].jump.target'
}

inspect_lease() {
  /tmp/swy/switchyard node-openwrt-inspect --fw4-lease /tmp/swy-fw4-lease.json
}

reject_lease() {
  if inspect_lease > /tmp/swy-lease-out 2> /tmp/swy-lease-error ||
    [ -s /tmp/swy-lease-out ] || ! grep -Fq "$1" /tmp/swy-lease-error; then
    cat /tmp/swy-lease-error >&2
    return 1
  fi
}

write_block_plan() {
  plan_sources=$1
  defaults=$2
  printf '{"schemaVersion":"switchyard.openwrt-fw4-forward-block.v1","lease":{"leaseId":"probe","networkInterface":"swy_probe"},"expected":{"l3Device":"swy-lan","networkSha256":"%s","firewallSha256":"%s","definitionsSha256":"%s","forwardJumpSha256":"%s","activeChainSha256":"%s"},"sourcePrefixes":%s}\n' \
    "$(jsonfilter -i "$defaults" -e '@.native.networkConfigSha256')" \
    "$(jsonfilter -i "$defaults" -e '@.native.firewallConfigSha256')" \
    "$(jsonfilter -i "$defaults" -e '@.definitionsSha256')" \
    "$(jsonfilter -i "$defaults" -e '@.forwardJumpSha256')" \
    "$(jsonfilter -i "$defaults" -e '@.activeChainSha256')" "$plan_sources" > /tmp/swy-block-plan.json
}

prepare_block() {
  /tmp/swy/switchyard node-openwrt-prepare --plan /tmp/swy-block-plan.json
}

compile_block() {
  frozen=/tmp/swy-openwrt-compile
  mkdir "$frozen"
  printf '%s\n' '{"schemaVersion":"switchyard.intent.v1","tenantId":"isolated","defaultAction":{"kind":"block"},"rules":[],"addressGroups":[]}' > "$frozen/intent"
  printf '%s\n' '{"schemaVersion":"switchyard.compile-rule-sources.v1","tenantId":"isolated","sources":[]}' > "$frozen/sources"
  printf '%s\n' '{"schemaVersion":"switchyard.compile-inventory.v1","complete":true,"ingress":[{"tenantId":"isolated","subjectId":"managed-source","nodeId":"signed-router","namespaceId":"fw4-root","interface":"swy-lan","sources":["192.0.2.40/32","2001:db8::40/128"]}]}' > "$frozen/inventory"
  printf '{"schemaVersion":"switchyard.openwrt-fw4-capabilities.v1","nodes":[{"nodeId":"signed-router","namespaceId":"fw4-root","ownerTenant":"isolated","systemVersion":"25.12.6","target":"x86/64","lease":%s,"expected":%s}]}\n' \
    "$(jsonfilter -i /tmp/swy-block-plan.json -e '@.lease')" \
    "$(jsonfilter -i /tmp/swy-block-plan.json -e '@.expected')" > "$frozen/capabilities"
  /tmp/swy/switchyard compile --tenant isolated --compiler-version switchyard.openwrt-block.release.v1 \
    --intent "$frozen/intent" --intent-version fixture-1 --inventory "$frozen/inventory" --inventory-version fixture-1 \
    --capabilities "$frozen/capabilities" --capabilities-version fixture-1 --rule-sources "$frozen/sources" --rule-sources-version fixture-1 > "$frozen/release"
  /tmp/swy/switchyard explain-plan --tenant isolated --plan "$frozen/release" \
    --plan-hash "$(jsonfilter -i "$frozen/release" -e '@.planHash')" --node signed-router --namespace fw4-root \
    --interface swy-lan --subject managed-source --src 2001:db8::40 --dst 2001:db8::50 --protocol 6 --port 443 > "$frozen/explanation"
  test "$(jsonfilter -i "$frozen/explanation" -e '@.disposition')" = block
  test "$(jsonfilter -i "$frozen/explanation" -e '@.nativeRules[0].chain')" = swy_probe
  jsonfilter -i "$frozen/release" -e '@.nativePlans[0].program' > /tmp/swy-block-plan.json
}

reject_block() {
  if prepare_block > /tmp/swy-block-out 2> /tmp/swy-block-error ||
    [ -s /tmp/swy-block-out ] || ! grep -Fq 'OpenWrt forward block does not match the leased native state' /tmp/swy-block-error; then
    cat /tmp/swy-block-error >&2
    return 1
  fi
}

if [ -x /tmp/swy/switchyard ]; then
  # A native empty bridge lets netifd establish a stable L3 interface with
  # no attached NIC or access to anything outside this guest.
  uci set network.swy_probe_device=device
  uci set network.swy_probe_device.name=swy-lan
  uci set network.swy_probe_device.type=bridge
  uci set network.swy_probe_device.bridge_empty=1
  uci set network.swy_probe=interface
  uci set network.swy_probe.proto=static
  uci set network.swy_probe.device=swy-lan
  uci set network.swy_probe.ipaddr=192.0.2.17
  uci set network.swy_probe.netmask=255.255.255.0
  uci commit network
  ubus call network reload
  for attempt in 1 2 3 4 5; do
    if [ "$(ubus call network.interface.swy_probe status | jsonfilter -e '@.up')" = true ]; then break; fi
    sleep 1
  done
  printf '{"leaseId":"probe","networkInterface":"swy_probe"}\n' > /tmp/swy-fw4-lease.json
fi

printf 'jump swy_probe comment "switchyard:probe:forward"\n' > /etc/switchyard/fw4.d/swy_probe_forward.nft
write_definitions original
register_include swy_probe_defs table-pre
register_include swy_probe_forward chain-pre
uci commit firewall
fw4 check
fw4 reload
test "$(first_jump)" = swy_probe
nft --stateless list chain inet fw4 swy_probe | grep -Fq '"switchyard:probe:original"'
ubus call uci get '{"config":"firewall","type":"include"}' |
  jsonfilter -e '@.values.swy_probe_defs' -e '@.values.swy_probe_forward'
fw4 print | awk '/^[[:space:]]*include ".*swy_probe_/ { print }'

if [ -x /tmp/swy/switchyard ]; then
  inspect_lease > /tmp/swy-lease-before.json
  test "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.schemaVersion')" = switchyard.openwrt-fw4-forward-lease.v1
  test "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.network.l3_device')" = swy-lan
  test "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.chain')" = swy_probe
  test "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.definitionsSha256')" = "$(sha256sum /etc/switchyard/fw4.d/swy_probe_defs.nft | cut -d ' ' -f1)"
  live_rules=$(nft --stateless list table inet fw4 | sha256sum)
  native_config=$(sha256sum /etc/config/network /etc/config/firewall /etc/switchyard/fw4.d/swy_probe_defs.nft)
  write_block_plan '["192.0.2.40/32","2001:db8::40/128"]' /tmp/swy-lease-before.json
  prepare_block > /tmp/swy-block-first.json
  compile_block
  prepare_block > /tmp/swy-block-second.json
  cmp /tmp/swy-block-first.json /tmp/swy-block-second.json
  echo 'The shipped compiler bound this native lease under PlanHash and its extracted program passed the same real fw4 check.'
  test "$(jsonfilter -i /tmp/swy-block-first.json -e '@.candidateDefinitionsSha256')" != \
    "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.definitionsSha256')"
  test "$(jsonfilter -i /tmp/swy-block-first.json -e '@.candidateFw4Sha256')" != \
    "$(jsonfilter -i /tmp/swy-lease-before.json -e '@.native.fw4GeneratedSha256')"
  write_block_plan '["192.0.2.0/24","192.0.2.40/32"]' /tmp/swy-lease-before.json
  reject_block
  test "$live_rules" = "$(nft --stateless list table inet fw4 | sha256sum)"
  test "$native_config" = "$(sha256sum /etc/config/network /etc/config/firewall /etc/switchyard/fw4.d/swy_probe_defs.nft)"
  uci set 'firewall.@defaults[0].flow_offloading=1'
  uci commit firewall
  reject_lease 'OpenWrt forwarding offload can bypass the managed fw4 chain'
  uci delete 'firewall.@defaults[0].flow_offloading'
  uci commit firewall
  test "$native_config" = "$(sha256sum /etc/config/network /etc/config/firewall /etc/switchyard/fw4.d/swy_probe_defs.nft)"
  echo 'Shipped lease observation refused declared flow offload before native reload.'
  printf 'flowtable swy_offload { hook ingress priority 0; devices = { "swy-lan" }; }\n' > /etc/switchyard/fw4.d/swy_offload.nft
  register_include swy_offload table-pre
  uci commit firewall
  fw4 reload
  nft --stateless list flowtable inet fw4 swy_offload >/dev/null
  reject_lease 'OpenWrt forwarding offload can bypass the managed fw4 chain'
  uci delete firewall.swy_offload
  uci commit firewall
  rm /etc/switchyard/fw4.d/swy_offload.nft
  fw4 reload
  nft --stateless list flowtable inet fw4 swy_offload >/dev/null
  reject_lease 'OpenWrt forwarding offload can bypass the managed fw4 chain'
  # Only the disposable fixture resets the vendor table to remove its orphan.
  fw4 restart
  if nft --stateless list flowtable inet fw4 swy_offload >/dev/null 2>&1; then exit 1; fi
  echo 'Shipped lease observation refused a real active flowtable, including after its UCI declaration was removed and fw4 reloaded.'
  echo 'Shipped preparation checked the deterministic scoped IPv4 and IPv6 fw4 candidate in the real kernel without changing UCI, the include or the active rules.'
  uci set firewall.swy_probe_forward.enabled=0
  reject_lease 'OpenWrt has staged native network or firewall edits'
  uci revert firewall.swy_probe_forward
  mv /etc/switchyard/fw4.d/swy_probe_defs.nft /etc/switchyard/fw4.d/same-native
  ln -s same-native /etc/switchyard/fw4.d/swy_probe_defs.nft
  reject_lease 'OpenWrt fw4 lease declaration, ownership or active forward order could not be verified'
  mv -f /etc/switchyard/fw4.d/same-native /etc/switchyard/fw4.d/swy_probe_defs.nft
  uci set firewall.swy_duplicate=include
  uci set firewall.swy_duplicate.type=nftables
  uci set firewall.swy_duplicate.path=/etc/switchyard/fw4.d/swy_probe_defs.nft
  uci set firewall.swy_duplicate.position=table-pre
  uci commit firewall
  reject_lease 'OpenWrt fw4 lease declaration, ownership or active forward order could not be verified'
  uci delete firewall.swy_duplicate
  uci commit firewall
  echo 'Shipped lease observation refused staged edits, a symlink with identical bytes and a duplicate native registration.'
fi

write_definitions candidate
fw4 check
nft --stateless list chain inet fw4 swy_probe | grep -Fq '"switchyard:probe:original"'
fw4 reload
nft --stateless list chain inet fw4 swy_probe | grep -Fq '"switchyard:probe:candidate"'
test "$(first_jump)" = swy_probe
if [ -x /tmp/swy/switchyard ]; then
  inspect_lease > /tmp/swy-lease-candidate.json
  for field in definitionsSha256 activeChainSha256; do
    test "$(jsonfilter -i /tmp/swy-lease-before.json -e "@.$field")" != "$(jsonfilter -i /tmp/swy-lease-candidate.json -e "@.$field")"
  done
  write_block_plan '["192.0.2.40/32","2001:db8::40/128"]' /tmp/swy-lease-before.json
  reject_block
  echo 'Shipped preparation rejected an otherwise valid plan with stale declaration and active chain digests.'
fi

# Independently add an operator include before the managed jump.
printf 'jump swy_operator\n' > /etc/switchyard/fw4.d/swy_operator_forward.nft
printf 'chain swy_operator { counter comment "independent native include"; }\n' > /etc/switchyard/fw4.d/swy_operator_defs.nft
register_include swy_operator_defs table-pre
register_include swy_operator_forward chain-pre
uci reorder firewall.swy_operator_forward=0
uci commit firewall
fw4 reload
test "$(first_jump)" = swy_operator
if [ -x /tmp/swy/switchyard ]; then
  reject_lease 'OpenWrt fw4 lease declaration, ownership or active forward order could not be verified'
  echo 'Shipped lease observation rejected a real independent include ahead of the managed jump.'
fi
local_config=$(sha256sum /etc/config/firewall)
write_definitions original
fw4 reload
test "$(first_jump)" = swy_operator
test "$local_config" = "$(sha256sum /etc/config/firewall)"
nft --stateless list chain inet fw4 swy_probe | grep -Fq '"switchyard:probe:original"'
nft --stateless list chain inet fw4 swy_operator | grep -Fq '"independent native include"'
echo 'fw4 placed registered includes in native order and restored the dedicated fragment while preserving the independent UCI declaration and live chain.'
