#!/bin/sh
# Native FreeBSD/OPNsense inventory only; no PF or FRR mutation.
set -eu
umask 077
test "$(opnsense-version)" = 'OPNsense 26.1.11_10 (amd64)'
test "$(sysctl -n security.jail.jailed)" = 0
test "$(sysctl -n dev.vtblk.0.writecache_mode)" = 0
ifconfig lo0 inet 127.0.0.1/8 up
ifconfig vtnet0 inet 10.0.2.15/24 up
test -f /conf/config.xml || install -m 0600 /usr/local/etc/config.xml.sample /conf/config.xml
/usr/local/etc/rc.subr.d/php
if [ ! -f /etc/switchyard/inventory-reboot ]; then
  mkdir -p /etc/switchyard/inventory-journal
  chmod 0700 /etc/switchyard/inventory-journal
  cp -R /mnt/probe/inventory-node-fixture /etc/switchyard/inventory-node-fixture
  cp /mnt/probe/switchyard /usr/local/sbin/switchyard
  cp /mnt/probe/verify.sh /etc/switchyard/inventory-verify.sh
  chmod 0755 /usr/local/sbin/switchyard
  chmod 0700 /etc/switchyard/inventory-node-fixture
  chmod 0600 /etc/switchyard/inventory-node-fixture/*
fi
fixture=/etc/switchyard/inventory-node-fixture
ln -s "$fixture" /tmp/inventory-node-fixture
create_probe() {
  probe=$(ifconfig epair create)
  ifconfig "$probe" name swy_inventory
  ifconfig swy_inventory inet 192.0.2.1/24 up
  ifconfig swy_inventory inet6 2001:db8::1/64
}
declare_probe() {
  php -r '
    require_once("/usr/local/opnsense/mvc/script/load_phalcon.php");
    $c=\OPNsense\Core\Config::getInstance();$c->lock();$x=$c->object();
    if ($argv[1]==="delete") { unset($x->interfaces->opt7); }
    else { $x->interfaces->opt7->if=$argv[1];$x->interfaces->opt7->descr=$argv[2];$x->interfaces->opt7->enable="1"; }
    $c->save();
  ' "$1" "${2:-}"
}
report() {
  point=a
  if [ "$1" = other-point ]; then point=b; fi
  before=$(sha256 -q /conf/config.xml)
  switchyard node-opnsense-inventory --config "$fixture/$point.json" --sign-key "$fixture/inventory.seed" > /tmp/inventory-proof.json
  test "$before" = "$(sha256 -q /conf/config.xml)"
  printf 'SWY_INVENTORY_%s=' "$1"
  cat /tmp/inventory-proof.json
  read -r checked
  test "$checked" = "SWY_INVENTORY_CHECKED_$1"
}
create_probe
switchyard node-opnsense-inspect --inventory > /tmp/inventory-diagnostic.json
kernel_boot=$(sysctl -b kern.boot_id | od -An -tx1 | tr -d ' \n')
test "$(jq -r .census.bootId /tmp/inventory-diagnostic.json | tr -d '-')" = "$kernel_boot"
if [ -f /etc/switchyard/inventory-reboot ]; then
  report rebooted
  echo SWY_INVENTORY_DONE
  exit 0
fi
declare_probe swy_inventory 'Original native description'
report initial
ifconfig swy_inventory name swy_renamed
ifconfig swy_renamed mtu 1450
declare_probe swy_renamed 'Renamed native description'
report renamed
declare_probe delete
ifconfig swy_renamed destroy
report deleted
create_probe
declare_probe swy_inventory 'Rebuilt native description'
report recreated
report other-point
touch /etc/switchyard/inventory-reboot
sync
echo SWY_INVENTORY_REBOOT
reboot -q
