#!/bin/sh
# Resumes only the disposable routed fixture after a real firmware reboot.
set -eu
umask 077
ubus -t 20 wait_for system service network uci
. /tmp/swy/packets.sh

checkpoint=/etc/switchyard/routed-reboot-fixture
block_journal=/etc/switchyard/fw4-journal/block.json
routed_journal=/etc/switchyard/fw4-journal/routed.json
definitions=/etc/switchyard/fw4.d/swy_probe_defs.nft
old_boot=$(cat "$checkpoint/boot-id")
new_boot=$(cat /proc/sys/kernel/random/boot_id)
test "$old_boot" != "$new_boot"
test "$(jsonfilter -i "$routed_journal" -e '@.bootId')" = "$old_boot"

for attempt in $(seq 1 30); do
  state=$(jsonfilter -i "$routed_journal" -e '@.phase')
  if [ "$state" = restored ] || [ "$state" = conflict ]; then break; fi
  sleep 1
done
if [ "$state" != restored ]; then
  logread | grep -F 'OpenWrt' | tail -n 15
  exit 1
fi
/etc/init.d/switchyard_fw4 running
cmp "$checkpoint/block.json" "$block_journal"
cmp "$checkpoint/definitions.nft" "$definitions"
test "$(cat "$checkpoint/uci-hashes")" = "$(sha256sum /etc/config/network /etc/config/firewall)"
nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:0'
nft --stateless list chain inet fw4 swy_probe | grep -Fq 'switchyard:probe:block:1'
nft --stateless list chain inet fw4 swy_local | grep -Fq 'independent existing chain'
test "$(nft --stateless -j list chain inet fw4 swy_probe_cls | jsonfilter -e '@.nftables[1].chain.name')" = swy_probe_cls
test -z "$(nft --stateless -j list chain inet fw4 swy_probe_cls | jsonfilter -e '@.nftables[2].rule.chain')"
for attempt in $(seq 1 12); do
  if [ "$(ubus call network.interface.swy_out status | jsonfilter -e '@.up')" = true ]; then break; fi
  sleep 1
done
test "$(ubus call network.interface.swy_out status | jsonfilter -e '@.up')" = true
wait_packet_witness routed-boot-restored
printf 'SWY_OPENWRT_ROUTED_RESTORED={"phase":"restored","oldBoot":"%s","newBoot":"%s"}\n' "$old_boot" "$new_boot"
printf 'SWY_OPENWRT_RESULT={"phase":"verified","independentLocalChange":true,"packetWitness":true,"uciWitness":true,"receipt":%s}\n' \
  "$(cat "$checkpoint/block-result.json")"
