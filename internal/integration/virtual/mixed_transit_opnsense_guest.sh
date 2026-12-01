#!/bin/sh
# This fixture runs from the read-only payload disk of a disposable guest.
set -eu
umask 077

match_return() {
  /mnt/probe/switchyard node-opnsense-inspect --return-destination "$1" > "/tmp/mixed-pf-$5-$phase.json"
  jq -e --arg dest "$1" --arg prefix "$2" --arg via "$3" --arg connected "$4" '
    .schemaVersion == "switchyard.opnsense-return-route.v2" and .fib == 0 and .device == "vtnet0"
      and .destination == $dest and .prefix == $prefix and .gateway == $via and .gatewayPrefix == $connected
  ' "/tmp/mixed-pf-$5-$phase.json" >/dev/null
  cat "/tmp/mixed-pf-$5-$phase.json"
}
inspect_returns() {
  match_return 192.0.2.42 192.0.2.0/24 198.51.100.1 198.51.100.0/30 v4
  match_return 2001:db8:100::42 2001:db8:100::/64 2001:db8:200::1 2001:db8:200::/64 v6
}
case "${1:-}" in
  '') phase=initial ;;
  fault-v4|fault-v6)
    phase=$1
    inspect_returns
    cmp -s /tmp/mixed-pf-v4-initial.json "/tmp/mixed-pf-v4-$phase.json"
    cmp -s /tmp/mixed-pf-v6-initial.json "/tmp/mixed-pf-v6-$phase.json"
    echo "PF continued to select the same Linux return gateway for both families during $phase"
    exit ;;
  *) exit 2 ;;
esac

interfaces=$(ifconfig -l)
for interface in vtnet0 vtnet1; do printf '%s\n' "$interfaces" | grep -wq "$interface"; done
printf '%s\n' "$interfaces" | tr ' ' '\n' |
  awk '!/^(lo0|enc0|pflog0|pfsync0|vtnet0|vtnet1)$/ {print "unexpected guest interface: " $0; exit 1}'
test "$(sysctl -n net.fibs)" = 1
ifconfig vtnet0 inet 198.51.100.2/30 up
ifconfig vtnet0 inet6 2001:db8:200::2/64 no_dad alias
ifconfig vtnet1 inet 203.0.113.65/28 up
ifconfig vtnet1 inet6 2001:db8:300::65/64 no_dad alias
sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1
# These are the isolated topology's routes, configured before either observer runs.
route -n add -net 192.0.2.0/24 198.51.100.1
route -n add -inet6 -net 2001:db8:100::/64 2001:db8:200::1
for family in inet inet6; do
  netstat -rn -f "$family" | awk '$1 == "default" {print "unexpected guest default route"; exit 1}'
done

test -f /conf/config.xml || install -m 0600 /usr/local/etc/config.xml.sample /conf/config.xml
/usr/local/opnsense/service/template_ctl.py OPNsense/WebGui
/usr/local/etc/rc.subr.d/php
cat > /tmp/setup-mixed-filter.php <<'PHP'
<?php
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
$root = $config->object();
$root->interfaces->lan->if = 'vtnet0';
$root->interfaces->lan->ipaddr = '198.51.100.2';
$root->interfaces->lan->subnet = '30';
$root->interfaces->lan->ipaddrv6 = '2001:db8:200::2';
$root->interfaces->lan->subnetv6 = '64';
$root->interfaces->wan->if = 'vtnet1';
$root->interfaces->wan->ipaddr = '203.0.113.65';
$root->interfaces->wan->subnet = '28';
$root->interfaces->wan->ipaddrv6 = '2001:db8:300::65';
$root->interfaces->wan->subnetv6 = '64';
unset($root->interfaces->wan->blockpriv, $root->interfaces->wan->blockbogons);
unset($root->system->disablefilter);
$root->nat->outbound->mode = 'advanced';
unset($root->filter->rule, $root->nat->outbound->rule);
foreach (['inet' => ['192.0.2.0/24', '203.0.113.66'], 'inet6' => ['2001:db8:100::/64', '2001:db8:300::66']] as $family => [$source, $target]) {
    foreach (['block' => '18082', 'pass' => '18081'] as $action => $port) {
        $rule = $root->filter->addChild('rule');
        $rule->type = $action;
        $rule->interface = 'lan';
        $rule->direction = 'in';
        $rule->ipprotocol = $family;
        $rule->protocol = 'tcp';
        $rule->descr = "mixed topology $family $action";
        $rule->addChild('source')->addChild('address', $source);
        $destination = $rule->addChild('destination');
        $destination->addChild('address', $target);
        $destination->addChild('port', $port);
    }
}
$config->save();
PHP
php /tmp/setup-mixed-filter.php
kldstat -n pf.ko >/dev/null || kldload pf
service configd onestart
reload=$(configctl filter reload)
printf '%s\n' "$reload"
case "$reload" in
  OK) ;;
  *)
    php --ini
    if [ -r /var/log/configd/latest.log ]; then tail -24 /var/log/configd/latest.log; fi
    if [ -r /tmp/rules.error ]; then cat /tmp/rules.error; fi
    if [ -r /tmp/rules.debug ]; then pfctl -nf /tmp/rules.debug; fi
    exit 1 ;;
esac
pfctl -s info | grep -q '^Status: Enabled'
inspect_returns
pfctl -sr >/tmp/mixed-pf-loaded
grep -E '^((pass|block drop) in quick on vtnet0) inet6? proto tcp .* (18081|18082) ' /tmp/mixed-pf-loaded ||
  { cat /tmp/mixed-pf-loaded; exit 1; }
opnsense-version
freebsd-version -k
