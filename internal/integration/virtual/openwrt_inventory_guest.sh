#!/bin/sh
set -eu
ubus -t 20 wait_for system network uci
inspect() { /tmp/swy/switchyard node-openwrt-inspect --inventory; }
network_before=$(sha256sum /etc/config/network)
firewall_before=$(sha256sum /etc/config/firewall)
inspect > /tmp/inventory-initial.json
test "$(jsonfilter -i /tmp/inventory-initial.json -e '@.schemaVersion')" = switchyard.openwrt-inventory-census.v1
test "$(jsonfilter -i /tmp/inventory-initial.json -e '@.census.bootId')" = "$(cat /proc/sys/kernel/random/boot_id)"
jsonfilter -i /tmp/inventory-initial.json -e '@.census.interfaces[*].interface.nativeName' | grep -qx lan
jsonfilter -i /tmp/inventory-initial.json -e '@.census.interfaces[*].interface.nativeConfigId' | grep -qx network/lan
if jsonfilter -i /tmp/inventory-initial.json -e '@.census.interfaces[*].interface.identity' | grep -vx uncertain; then exit 1; fi
test "$network_before" = "$(sha256sum /etc/config/network)"
test "$firewall_before" = "$(sha256sum /etc/config/firewall)"
echo 'Real OpenWrt UCI/netifd/kernel census preserved logical names/configuration keys and explicitly uncertain identity without modifying native declarations'
uci set network.lan.description='Native inventory description'
if inspect > /tmp/rejected.json 2> /tmp/rejected.err; then exit 1; fi
test ! -s /tmp/rejected.json
grep -qx 'OpenWrt has staged native network or firewall edits' /tmp/rejected.err
uci commit network
committed=$(sha256sum /etc/config/network)
inspect > /tmp/inventory-described.json
jsonfilter -i /tmp/inventory-described.json -e '@.census.interfaces[*].interface.nativeDescription' | grep -qx 'Native inventory description'
test "$committed" = "$(sha256sum /etc/config/network)"
uci set network.swy_inventory_probe=interface
uci set network.swy_inventory_probe.proto=none
uci set network.swy_inventory_probe.device=swy_missing
uci commit network
inspect > /tmp/inventory-missing.json
jsonfilter -i /tmp/inventory-missing.json -e '@.census.interfaces[*].interface.nativeConfigId' | grep -qx network/swy_inventory_probe
uci delete network.swy_inventory_probe
uci commit network
inspect > /tmp/inventory-deleted.json
if jsonfilter -i /tmp/inventory-deleted.json -e '@.census.interfaces[*].interface.nativeName' | grep -qx swy_inventory_probe; then exit 1; fi
test "$firewall_before" = "$(sha256sum /etc/config/firewall)"
echo 'Staged network declarations were refused; committed native descriptions and a configuration without runtime were visible; deletion removed it from the complete census'
