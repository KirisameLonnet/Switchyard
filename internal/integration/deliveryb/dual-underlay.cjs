'use strict';
const assert = require('node:assert/strict');
const {execFile} = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const {promisify} = require('node:util');
const run = promisify(execFile);
const lab = process.env.SWITCHYARD_PERSONAL_LAB;
const report = path.join(lab, 'dual-underlay.json');
const stages = {};
async function guest(node, script) {
  const {stdout} = await run(process.execPath, [path.join(lab,'personal_network_lab.cjs'), 'command', node, 'set -eu\n'+script], {maxBuffer:1024*1024});
  const response = JSON.parse(stdout);
  stages[node] = response;
  fs.writeFileSync(report, JSON.stringify(stages,null,2));
  assert.equal(response.code,0,node);
}
async function main() {
  await Promise.all([
    guest('internet',`
ip -6 addr replace 2001:db8:181::1/64 dev eth3
ip -6 addr replace 2001:db8:90::1/64 dev eth4
sysctl -w net.ipv6.conf.all.forwarding=1
wget -q -O /tmp/swy-dns-witness http://10.0.2.2:18117/dns-witness
chmod 700 /tmp/swy-dns-witness
/tmp/swy-dns-witness serve >/tmp/swy-dns-witness.log 2>&1 </dev/null &
`),
    guest('restricted-site',`
ip -6 addr replace 2001:db8:90::90/64 dev eth1
ip -6 addr replace 2001:db8:90::91/64 dev eth1
ip -6 route replace default via 2001:db8:90::1
`),
    guest('residential',`
sysctl -w net.ipv6.conf.all.forwarding=1
ip -6 addr replace 2001:db8:181::30/64 dev eth2
ip -6 route replace default via 2001:db8:181::1
wg set wg_a peer "$(wg show wg_a peers)" allowed-ips 0.0.0.0/0,::/0
ip -6 route replace fd00:66:20::/64 dev wg_a
nft add table ip6 lab_nat6
nft 'add chain ip6 lab_nat6 post { type nat hook postrouting priority srcnat; policy accept; }'
nft add rule ip6 lab_nat6 post oifname eth2 counter snat to 2001:db8:181::30
`),
    guest('relay-a',`
sysctl -w net.ipv6.conf.all.forwarding=1
ip -6 addr replace fd00:19::a/126 dev tun2
wg set wg_home peer "$(wg show wg_home peers)" allowed-ips 0.0.0.0/0,::/0
ip -6 route replace table 102 default dev wg_home
ip -6 rule add priority 120 iif tun2 table 102
ip -6 route replace fd00:66:20::/64 dev tun2
`),
    guest('openwrt',`
uci add_list network.wg_site.addresses=fd00:65::1/64
uci add_list network.wg_site_peer0.allowed_ips=fd00:65::2/128
uci add_list network.wg_site_peer0.allowed_ips=fd00:66:20::/64
uci -q delete network.lan.ip6assign || true
uci set network.lan.ip6addr=fd00:64:10::1/64
uci set network.tun2.ip6addr=fd00:19::9/126
uci batch <<'UCI'
set network.site_route6=route6
set network.site_route6.interface=wg_site
set network.site_route6.target=fd00:66:20::/64
set network.swy_policy_home6_lookup=rule6
set network.swy_policy_home6_lookup.priority=78
set network.swy_policy_home6_lookup.lookup=22006
set network.swy_policy_home6_lookup.mark=0x60000/0xff0000
set network.swy_policy_home6_terminal=rule6
set network.swy_policy_home6_terminal.priority=79
set network.swy_policy_home6_terminal.mark=0x60000/0xff0000
set network.swy_policy_home6_terminal.action=unreachable
set network.swy_policy_home6_route=route6
set network.swy_policy_home6_route.interface=tun2
set network.swy_policy_home6_route.gateway=fd00:19::a
set network.swy_policy_home6_route.target=::/0
set network.swy_policy_home6_route.table=22006
commit network
UCI
/etc/init.d/network reload
sysctl -w net.ipv6.conf.all.forwarding=1
# The established WireGuard device retains its live configuration on an incremental reload.
ifdown wg_site
ifup wg_site
native_ready=0
for attempt in $(seq 1 18); do
  if ip -o -6 addr show dev wg_site | grep -Fq fd00:65::1/64 &&
    wg show wg_site allowed-ips | grep -Fq fd00:65::2/128 &&
    wg show wg_site allowed-ips | grep -Fq fd00:66:20::/64; then
    native_ready=1
    break
  fi
  sleep 1
done
test "$native_ready" -eq 1
printf 'NATIVE_WG_SITE_IPV6_READY\n'
ip -o -6 addr show dev wg_site
wg show wg_site allowed-ips | cut -f2
`),
    guest('opnsense',`
fetch -q -o /tmp/pf-dns-underlay.php http://10.0.2.2:18117/pf-dns-underlay.php
php /tmp/pf-dns-underlay.php
configctl wireguard configure
v6_client=$(wg show wg1 allowed-ips | awk '$2=="10.66.20.11/32" {print $1}')
test -n "$v6_client"
wg set wg1 peer "$v6_client" allowed-ips 10.66.20.11/32,fd00:66:20::11/128
wg set wg0 peer "$(wg show wg0 peers)" allowed-ips 0.0.0.0/0,::/0
ifconfig wg0 inet6 fd00:65::2/64 alias 2>/dev/null || ifconfig wg0 inet6 |grep -q fd00:65::2
ifconfig wg1 inet6 fd00:66:20::1/64 alias 2>/dev/null || ifconfig wg1 inet6 |grep -q fd00:66:20::1
route add -inet6 fd00:64:10::/64 -iface wg0
sysctl net.inet6.ip6.forwarding=1
configctl filter reload
install -d -o root -g wheel -m 0755 /usr/local/etc/dnsmasq.conf.d
fetch -q -o /usr/local/etc/dnsmasq.conf http://10.0.2.2:18117/pf-dns-masq.conf
chmod 644 /usr/local/etc/dnsmasq.conf
grep -Fx port=5353 /usr/local/etc/dnsmasq.conf
/usr/local/sbin/dnsmasq --test
/usr/local/etc/rc.d/dnsmasq restart
fetch -q -o /tmp/pf-unbound-forward.php http://10.0.2.2:18117/pf-unbound-forward.php
php /tmp/pf-unbound-forward.php add
configctl unbound restart
/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf list_forwards
umask 077
install -d -o root -g wheel -m 0700 /conf/switchyard-node
printf '%s\n' '{"resolverId":"company-dns","generation":"1","ingressDevice":"wg1","idleTimeoutSeconds":3600}' > /conf/switchyard-node/dnsmasq-pf.json
`),
  ]);
  await Promise.all([
    guest('lan-wrt-5',`
ip -6 addr replace fd00:64:10::15/64 dev eth1
for check in $(seq 1 12); do
  if ping -6 -c 1 -W 1 fd00:64:10::1; then exit 0; fi
  sleep 2
done
exit 1
`),
    guest('wg-pf-1',`
wg set wg0 peer "$(wg show wg0 peers)" allowed-ips 0.0.0.0/0,::/0
ip -6 addr replace fd00:66:20::11/64 dev wg0
ip -6 route replace default dev wg0
ping -6 -c 2 -W 1 fd00:66:20::1
`),
  ]);
}
main().catch(error=>{console.error(error.message);process.exitCode=1});
