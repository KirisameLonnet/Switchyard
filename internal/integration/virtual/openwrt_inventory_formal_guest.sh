#!/bin/sh
# Actual OpenWrt kernel, UCI and signed node sender in the isolated VM.
set -eu
umask 077
ubus -t 20 wait_for system network uci
test "$(ubus call system board | jsonfilter -e '@.release.version')" = 25.12.6
if [ ! -f /etc/switchyard/inventory-reboot ]; then
  uci -q delete 'network.@device[0].ports' || :
  uci set 'network.@device[0].bridge_empty=1'
  uci set network.swy_mgmt=interface
  uci set network.swy_mgmt.proto=static
  uci set network.swy_mgmt.device=eth0
  uci set network.swy_mgmt.ipaddr=10.0.2.15
  uci set network.swy_mgmt.netmask=255.255.255.0
  uci commit network
  mkdir -p /etc/switchyard/inventory-journal
  chmod 0700 /etc/switchyard/inventory-journal
  cp -R /tmp/swy/inventory-node-fixture /etc/switchyard/inventory-node-fixture
  cp /tmp/swy/switchyard /usr/sbin/switchyard
  cp /tmp/swy/verify.sh /etc/switchyard/inventory-verify.sh
  chmod 0755 /usr/sbin/switchyard
  chmod 0700 /etc/switchyard/inventory-node-fixture
  chmod 0600 /etc/switchyard/inventory-node-fixture/*
fi
fixture=/etc/switchyard/inventory-node-fixture
# The payload paths are immutable references inside private JSON; provide the
# same local directory after reboot without exposing keys on the console.
ln -s "$fixture" /tmp/inventory-node-fixture
bind_namespace() {
  switchyard node-openwrt-inspect --inventory > /tmp/inventory-native-scope.json
  device=$(jsonfilter -i /tmp/inventory-native-scope.json -e '@.collector.namespaceDevice')
  inode=$(jsonfilter -i /tmp/inventory-native-scope.json -e '@.collector.namespaceInode')
  test -n "$device" && test -n "$inode"
  for point in a b; do
  if [ -f "$fixture/$point-template.json" ]; then
    template="$fixture/$point-template.json"
  else
    mv "$fixture/$point.json" "$fixture/$point-template.json"
    template="$fixture/$point-template.json"
  fi
  sed -e "s/\"namespaceDevice\":1/\"namespaceDevice\":$device/" \
      -e "s/\"namespaceInode\":1/\"namespaceInode\":$inode/" "$template" > "$fixture/$point.json"
  done
}
configure_probe() {
  uci set network.swy_inventory_device=device
  uci set network.swy_inventory_device.name="$1"
  uci set network.swy_inventory_device.type=bridge
  uci set network.swy_inventory_device.bridge_empty=1
  uci set network.swy_inventory_device.mtu="$2"
  uci set network.swy_inventory=interface
  uci set network.swy_inventory.proto=static
  uci set network.swy_inventory.device="$1"
  uci set network.swy_inventory.ipaddr=192.0.2.1
  uci set network.swy_inventory.netmask=255.255.255.0
  uci set network.swy_inventory.ip6addr=2001:db8::1/64
  uci set network.swy_inventory.description="$3"
  uci commit network
  ubus call network reload
}
wait_probe() {
  for attempt in $(seq 1 30); do
    if [ "$(ubus -S call network.interface.swy_inventory status | jsonfilter -e '@.l3_device')" = "$1" ] &&
       [ "$(ubus -S call network.interface.swy_mgmt status | jsonfilter -e '@.up')" = true ]; then return 0; fi
    sleep 1
  done
  return 1
}
report() {
  point=a
  if [ "$1" = other-point ]; then point=b; fi
  before=$(sha256sum /etc/config/network /etc/config/firewall)
  switchyard node-openwrt-inventory --config "$fixture/$point.json" --sign-key "$fixture/inventory.seed" > /tmp/inventory-proof.json
  test "$before" = "$(sha256sum /etc/config/network /etc/config/firewall)"
  printf 'SWY_INVENTORY_%s=' "$1"
  cat /tmp/inventory-proof.json
  read -r checked
  test "$checked" = "SWY_INVENTORY_CHECKED_$1"
}
if [ -f /etc/switchyard/inventory-reboot ]; then
  wait_probe swy-inventory
  bind_namespace
  report rebooted
  echo SWY_INVENTORY_DONE
  exit 0
fi
configure_probe swy-inventory 1500 'Original native description'
wait_probe swy-inventory
bind_namespace
report initial
configure_probe swy-renamed 1450 'Renamed native description'
wait_probe swy-renamed
test "$(cat /sys/class/net/swy-renamed/mtu)" = 1450
report renamed
uci delete network.swy_inventory
uci delete network.swy_inventory_device
uci commit network
ubus call network reload
for attempt in $(seq 1 30); do
  if ! ubus -S call network.interface.swy_inventory status >/dev/null 2>&1; then break; fi
  sleep 1
done
if ubus -S call network.interface.swy_inventory status >/dev/null 2>&1; then exit 1; fi
report deleted
configure_probe swy-inventory 1500 'Rebuilt native description'
wait_probe swy-inventory
report recreated
report other-point
touch /etc/switchyard/inventory-reboot
sync
echo SWY_INVENTORY_REBOOT
reboot -f
