#!/bin/sh
# Disposable QEMU guest with private transit, exit and control interfaces.
set -eu
umask 077
test "$(sysctl -n net.fibs)" = 1
ifconfig -l | tr ' ' '\n' | awk '
  /^vtnet[012]$/ {seen[$0]++; next}
  !/^(lo0|enc0|pflog0|pfsync0)$/ {print "unexpected device: " $0; exit 1}
  END {if (length(seen) != 3) exit 1}'
if [ -f /mnt/probe/mixed-reverse ]; then
  ifconfig vtnet0 inet 192.0.2.1/24 up
  ifconfig vtnet0 inet6 2001:db8:1::1/64 no_dad alias
  ifconfig vtnet1 inet 198.51.100.2/29 up
  ifconfig vtnet1 inet6 2001:db8:2::2/64 no_dad alias
  client_mac=$(cat /mnt/probe/client-mac)
  ndp -s 2001:db8:1::2 "$client_mac"
  ndp -s 2001:db8:1::3 "$client_mac"
else
  ifconfig vtnet0 inet 198.51.100.2/30 up
  ifconfig vtnet0 inet6 2001:db8:2::2/64 no_dad alias
  ifconfig vtnet1 inet 203.0.113.65/28 up
  ifconfig vtnet1 inet6 2001:db8:300::65/64 no_dad alias
fi
ifconfig vtnet2 inet 10.0.2.15/24 up
ifconfig lo0 up
sysctl net.inet.ip.forwarding=1 net.inet6.ip6.forwarding=1
if [ -f /mnt/probe/mixed-reverse ]; then
  route -n add -host 203.0.113.80 198.51.100.3
  route -n add -inet6 -host 2001:db8:80::1 2001:db8:2::3
else
  route -n add -net 192.0.2.0/24 198.51.100.1
  route -n add -inet6 -net 2001:db8:1::/64 2001:db8:2::1
  route -n add -host 203.0.113.80 203.0.113.67
  route -n add -inet6 -host 2001:db8:80::1 2001:db8:300::67
fi
for family in inet inet6; do
  netstat -rn -f "$family" | awk '$1 == "default" {print "unexpected default route"; exit 1}'
done

test -f /conf/config.xml || install -m 0600 /usr/local/etc/config.xml.sample /conf/config.xml
/usr/local/opnsense/service/template_ctl.py OPNsense/WebGui
/usr/local/etc/rc.subr.d/php
install -d -m 0755 /usr/local/opnsense/scripts/Switchyard /etc/rc.conf.d
install -m 0644 /mnt/probe/scoped-filter.php /usr/local/opnsense/scripts/Switchyard/scoped_filter.php
install -m 0644 /mnt/probe/actions_switchyard.conf /usr/local/opnsense/service/conf/actions.d/actions_switchyard.conf
install -m 0644 /mnt/probe/switchyard_gateway.rc.conf /etc/rc.conf.d/switchyard_gateway
install -m 0555 /mnt/probe/switchyard_gateway /usr/local/etc/rc.d/switchyard_gateway
install -m 0555 /mnt/probe/switchyard /usr/local/sbin/switchyard

# Seed operator-provided declarations before the formal Work exists. The
# actual release changes its scoped model through the installed configd action.
php <<'PHP'
<?php
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$config = \OPNsense\Core\Config::getInstance();
$config->lock();
try {
    $reverse = file_exists('/mnt/probe/mixed-reverse');
    $root = $config->object();
    unset($root->interfaces->wan, $root->interfaces->opt1, $root->interfaces->opt3);
    foreach ([
        'lan' => ['vtnet2', '10.0.2.15', '24', '', ''],
        'opt1' => $reverse ? ['vtnet1', '198.51.100.2', '29', '2001:db8:2::2', '64'] : ['vtnet1', '203.0.113.65', '28', '2001:db8:300::65', '64'],
        'opt3' => $reverse ? ['vtnet0', '192.0.2.1', '24', '2001:db8:1::1', '64'] : ['vtnet0', '198.51.100.2', '30', '2001:db8:2::2', '64'],
    ] as $id => [$device, $ip, $bits, $ip6, $bits6]) {
        $entry = isset($root->interfaces->{$id}) ? $root->interfaces->{$id} : $root->interfaces->addChild($id);
        $entry->descr = $id;
        $entry->if = $device;
        $entry->enable = '1';
        $entry->ipaddr = $ip;
        $entry->subnet = $bits;
        $entry->ipaddrv6 = $ip6;
        $entry->subnetv6 = $bits6;
        unset($entry->blockpriv, $entry->blockbogons);
    }
    unset($root->filter->rule, $root->system->disablefilter, $root->nat->outbound->rule);
    $root->nat->outbound->mode = 'advanced';
    $root->system->webgui->noantilockout = '1';
    // This lab's operator supplies a protected ingress with only its own
    // link-local control rules. The native RFC4890 wildcard pass precedes
    // user rules and would admit traffic from the managed IPv6 source.
    $root->system->no_ipv6_rfc4890_req = '1';

    $vendor = isset($root->OPNsense) ? $root->OPNsense : $root->addChild('OPNsense');
    $gateways = isset($vendor->Gateways) ? $vendor->Gateways : $vendor->addChild('Gateways');
    $gateways['version'] = '1.0.0';
    foreach ([
        'SWY_MIXED_4A' => ['inet', $reverse ? '198.51.100.3' : '203.0.113.67', '000000000001'],
        'SWY_MIXED_4B' => ['inet', $reverse ? '198.51.100.1' : '203.0.113.66', '000000000002'],
        'SWY_MIXED_6A' => ['inet6', $reverse ? '2001:db8:2::3' : '2001:db8:300::67', '000000000003'],
        'SWY_MIXED_6B' => ['inet6', $reverse ? '2001:db8:2::1' : '2001:db8:300::66', '000000000004'],
    ] as $name => [$family, $hop, $id]) {
        $gateway = $gateways->addChild('gateway_item');
        $gateway['uuid'] = 'ee39550a-ae42-45cb-9ac3-' . $id;
        foreach (['name' => $name, 'gateway' => $hop, 'interface' => 'opt1', 'ipprotocol' => $family,
                  'monitor_disable' => '1', 'disabled' => '0', 'force_down' => '0', 'upstream' => '0', 'priority' => '255'] as $key => $value) {
            $gateway->{$key} = $value;
        }
    }

    $firewall = isset($vendor->Firewall) ? $vendor->Firewall : $vendor->addChild('Firewall');
    $filter = isset($firewall->Filter) ? $firewall->Filter : $firewall->addChild('Filter');
    $rules = isset($filter->rules) ? $filter->rules : $filter->addChild('rules');
    unset($rules->rule);
    foreach ([
        ['inet', '192.0.2.2', '203.0.113.80', 'SWY_MIXED_4A', 'mixed-v4'],
        ['inet6', '2001:db8:1::2', '2001:db8:80::1', 'SWY_MIXED_6A', 'mixed-v6'],
    ] as $index => [$family, $source, $destination, $gateway, $lease]) {
        foreach (['pass', 'block'] as $offset => $action) {
            $allow = $action === 'pass';
            $rule = $rules->addChild('rule');
            $id = 1 + 2 * $index + $offset;
            $rule['uuid'] = '5f0217da-1933-4dde-a621-' . sprintf('%012d', $id);
            foreach (['description' => $allow ? 'switchyard:' . $lease : 'Independent source boundary ' . $family,
                      'sequence' => (string)(100 + 10 * $id), 'action' => $action, 'enabled' => '1', 'quick' => '1',
                      'interface' => 'opt3', 'interfacenot' => '0', 'direction' => 'in', 'ipprotocol' => $family,
                      'protocol' => $allow ? 'TCP' : 'any', 'source_net' => $source, 'source_not' => '0',
                      'destination_net' => $allow ? $destination : 'any', 'destination_not' => '0',
                      'destination_port' => $allow ? '18081' : '', 'gateway' => $allow ? $gateway : '',
                      'statetype' => 'keep', 'log' => '0'] as $key => $value) {
                $rule->{$key} = $value;
            }
        }
    }
    foreach ([
        ['opt3', $reverse ? 'fe80::/10' : '2001:db8:2::1'], ['opt3', 'fe80::/10'],
        ['opt1', $reverse ? '2001:db8:2::/64' : '2001:db8:300::/64'], ['opt1', 'fe80::/10'],
    ] as $index => [$interface, $source]) {
        $rule = $rules->addChild('rule');
        $rule['uuid'] = '5f0217da-1933-4dde-a621-' . sprintf('%012d', 5 + $index);
        foreach (['description' => 'Isolated link neighbor discovery', 'sequence' => (string)(150 + 10 * $index),
                  'action' => 'pass', 'enabled' => '1', 'quick' => '1', 'direction' => 'in', 'interface' => $interface,
                  'interfacenot' => '0', 'ipprotocol' => 'inet6', 'protocol' => 'ipv6-icmp', 'icmp6type' => '135,136',
                  'source_net' => $source, 'source_not' => '0', 'destination_net' => 'any', 'destination_not' => '0',
                  'statetype' => 'none', 'log' => '0'] as $key => $value) {
            $rule->{$key} = $value;
        }
    }
    foreach ([['inet', '192.0.2.3', '203.0.113.80', 'SWY_MIXED_4A'],
              ['inet6', '2001:db8:1::3', '2001:db8:80::1', 'SWY_MIXED_6A']] as $index => [$family, $source, $destination, $gateway]) {
        $rule = $rules->addChild('rule');
        $rule['uuid'] = '5f0217da-1933-4dde-a621-' . sprintf('%012d', 9 + $index);
        foreach (['description' => 'Independent forwarding ' . $family, 'sequence' => (string)(300 + $index * 10),
                  'action' => 'pass', 'enabled' => '1', 'quick' => '1', 'interface' => 'opt3', 'interfacenot' => '0',
                  'direction' => 'in', 'ipprotocol' => $family, 'protocol' => 'TCP', 'source_net' => $source, 'source_not' => '0',
                  'destination_net' => $destination, 'destination_not' => '0', 'destination_port' => '18081', 'gateway' => $gateway,
                  'statetype' => 'keep', 'log' => '0'] as $key => $value) {
            $rule->{$key} = $value;
        }
    }
    $config->save();
} finally {
    $config->unlock();
}
PHP

kldstat -n pf.ko >/dev/null || kldload pf
service configd onestart
reload=$(configctl filter reload)
if [ "$reload" != OK ]; then
  printf '%s\n' "$reload" >&2
  if [ -f /tmp/rules.error ]; then cat /tmp/rules.error >&2; fi
  exit 1
fi
pfctl -s info | grep -q '^Status: Enabled'
if [ -f /mnt/probe/mixed-reverse ]; then
  # Operator-supplied static neighbor declarations keep this strict managed
  # source boundary independent of forwarding neighbor-discovery exceptions.
  client_mac=$(cat /mnt/probe/client-mac)
  linux_mac=$(cat /mnt/probe/linux-lan-mac)
  ndp -s 2001:db8:1::2 "$client_mac"
  ndp -s 2001:db8:1::3 "$client_mac"
  ndp -s 2001:db8:2::1 "$linux_mac"
  ndp -s 2001:db8:2::3 "$linux_mac"
fi
opnsense-version
freebsd-version -k

client=/tmp/pf-node-client
install -d -m 0700 "$client"
for file in stage.json management.json signing.seed work.pem work-key.pem intent-node.pem intent-node-key.pem recovery-node.pem recovery-node-key.pem; do
  install -m 0600 "/mnt/probe/pf-node-client/$file" "$client/$file"
done
service switchyard_gateway start
for attempt in $(seq 1 40); do
  if [ -f /conf/switchyard/.gateway-watch ] &&
     ! /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null; then break; fi
  sleep .1
done
if [ ! -f /conf/switchyard/.gateway-watch ] ||
   /usr/bin/lockf -t 0 -k /conf/switchyard/.gateway-watch /usr/bin/true 2>/dev/null; then
  echo 'Native OPNsense recovery service did not acquire its lock' >&2
  ls -ald /conf/switchyard /conf/switchyard/.gateway-watch /var/run/switchyard_gateway.pid >&2 || :
  /usr/bin/timeout 3 /usr/local/sbin/switchyard node-opnsense-watch >&2 || :
  exit 1
fi

observe_rule() {
  file="/tmp/mixed-$1-evidence.json"
  if ! /usr/local/sbin/switchyard node-opnsense-inspect --rule "$2" --lease "$3" --gateway "$4" > "$file"; then
    php /mnt/probe/scoped-filter.php observe "$2" "$3" "$4" >&2 || :
    pfctl -sr | grep -E '192[.]0[.]2[.]2|2001:db8:1::2' >&2 || :
    return 1
  fi
  jq -nMc --arg family "$1" --slurpfile result "$file" \
    '{switchyardFixture:"mixed-pf-observation",family:$family,result:$result[0]}'
}
observe_rule ipv4 5f0217da-1933-4dde-a621-000000000001 mixed-v4 SWY_MIXED_4B
observe_rule ipv6 5f0217da-1933-4dde-a621-000000000003 mixed-v6 SWY_MIXED_6B

: > /tmp/mixed-pf-follower.jsonl
start_mixed_pf_follower() {
  /bin/sh -ec '
    printf "%s\n" "$$" > /tmp/mixed-pf-follower.pid
    exec /usr/local/sbin/switchyard node-opnsense-follow-stages --config "$1/stage.json" \
      --management "$1/management.json" --sign-key "$1/signing.seed"
  ' mixed-pf "$client" >> /tmp/mixed-pf-follower.jsonl &
  follower=$!
}
if [ -r /mnt/probe/unsigned-fault.sh ]; then
  . /mnt/probe/unsigned-fault.sh
  prepare_mixed_pf_first_receipt_fault
fi
start_mixed_pf_follower
tail -f /tmp/mixed-pf-follower.jsonl &
reporter=$!
trap 'kill "$follower" "$reporter" 2>/dev/null || :' EXIT
if [ -r /mnt/probe/unsigned-fault.sh ]; then
  interrupt_mixed_pf_first_receipt
  IFS= read -r resume
  test "$resume" = SWY_MIXED_RESUME_UNSIGNED
  verify_mixed_pf_first_receipt_recovery
  start_mixed_pf_follower
fi
for attempt in $(seq 1 220); do
  if jq -es 'any(.[]; .stage == "activate-ingress" and .state == "confirmed")' /tmp/mixed-pf-follower.jsonl >/dev/null; then break; fi
  kill -0 "$follower"
  sleep .25
done
if ! jq -es 'any(.[]; .stage == "activate-ingress" and .state == "confirmed")' /tmp/mixed-pf-follower.jsonl >/dev/null; then
  pfctl -P -s rules >&2
  exit 1
fi
pfctl -sr > /tmp/mixed-active-pf
hop4=203.0.113.66; hop6=2001:db8:300::66
if [ -f /mnt/probe/mixed-reverse ]; then hop4=198.51.100.1; hop6=2001:db8:2::1; fi
if ! grep -F "pass in quick on vtnet0 route-to (vtnet1 $hop4) inet proto tcp from 192.0.2.2 to 203.0.113.80 port = 18081" /tmp/mixed-active-pf ||
   ! grep -F "pass in quick on vtnet0 route-to (vtnet1 $hop6) inet6 proto tcp from 2001:db8:1::2 to 2001:db8:80::1 port = 18081" /tmp/mixed-active-pf; then
  cat /tmp/mixed-active-pf >&2
  exit 1
fi
grep '^block drop in quick on vtnet0 ' /tmp/mixed-active-pf | grep -E '192[.]0[.]2[.]2|2001:db8:1::2'
echo SWY_MIXED_PF_ACTIVE
if [ -r /mnt/probe/mixed-recovery.sh ]; then . /mnt/probe/mixed-recovery.sh; fi
if [ -r /mnt/probe/mixed-upgrade.sh ]; then . /mnt/probe/mixed-upgrade.sh; fi
if [ -r /mnt/probe/reverse-guard.sh ]; then
  . /mnt/probe/reverse-guard.sh
  exercise_reverse_pf_guard
fi
if [ -r /mnt/probe/confirmed-conflict.sh ]; then
  . /mnt/probe/confirmed-conflict.sh
  exercise_mixed_pf_confirmed_drift
fi
wait "$follower"
