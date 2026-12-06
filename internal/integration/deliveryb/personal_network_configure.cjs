'use strict';
const fs = require('node:fs');
const net = require('node:net');
const { randomUUID } = require('node:crypto');
const path = require('node:path');
const lab = process.env.SWITCHYARD_PERSONAL_LAB || __dirname;
const assetPort=Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT||18080);
if(!Number.isInteger(assetPort)||assetPort<1024||assetPort>65535)throw Error('Invalid isolated asset port');
const privateAssets=script=>script.replaceAll('http://10.0.2.2:18080', 'http://10.0.2.2:'+assetPort);
const topology = JSON.parse(fs.readFileSync(path.join(lab, 'topology.json')));
const keys = JSON.parse(fs.readFileSync(path.join(lab, 'keys.json')));
const meshTransit = Boolean(keys['wrt-mesh-transit'] && keys['relay-mesh-transit']);
const scripts = {};
const textFile = (file, text) => `cat > ${file} <<'LAB_FILE'\n${text}\nLAB_FILE\n`;
const network = (device, address) => `ip link set ${device} up\nip addr replace ${address} dev ${device}\n`;
const linux = `set -eu\numask 077\n${network('lo', '127.0.0.1/8')}${network('eth0', '10.0.2.15/24')}apk add --force-non-repository --no-network --allow-untrusted /mnt/lab/apk/*.apk\n` +
  `if [ ! -s /etc/network/interfaces ]; then printf 'auto lo\\niface lo inet loopback\\n' > /etc/network/interfaces; fi\n` +
  `pkill -f '^/tmp/personallab tun' || true\npkill -f '^/tmp/personallab site' || true\n` +
  `wget -q -O /tmp/personallab.new http://10.0.2.2:18080/personallab\nchmod 700 /tmp/personallab.new\nmv /tmp/personallab.new /tmp/personallab\n` +
  `sysctl -w net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0\n`;
function wg(name, ownKey, address, port, peers, freebsd = false) {
  let config = `[Interface]\nPrivateKey = ${keys[ownKey].private}\nListenPort = ${port}\n`;
  for (const p of peers) config += `\n[Peer]\nPublicKey = ${keys[p.key].public}\nAllowedIPs = ${p.allowed}\n${p.endpoint ? `Endpoint = ${p.endpoint}\nPersistentKeepalive = 15\n` : ''}`;
  return textFile(`/tmp/${name}.wg`, config) + (freebsd ? `ifconfig ${name} create\nwg setconf ${name} /tmp/${name}.wg\nifconfig ${name} inet ${address} mtu 1380 up\n` :
    `ip link del ${name} 2>/dev/null || true\nip link add ${name} type wireguard\nwg setconf ${name} /tmp/${name}.wg\n${network(name, address)}ip link set ${name} mtu 1380\n`);
}
function tun(name, address, port, remote) {
  return `ip tuntap add dev ${name} mode tun 2>/dev/null || true\n/tmp/personallab tun --name ${name} --listen 0.0.0.0:${port} --peer ${remote}:${port} > /tmp/${name}.transport.log 2>&1 &\n` +
    `for n in 1 2 3 4 5; do test -e /sys/class/net/${name} && break; sleep 1; done\n${network(name, address)}ip link set ${name} mtu 1380\n`;
}
function nat(address, outbound) {
  return `nft add table ip lab_nat\nnft 'add chain ip lab_nat post { type nat hook postrouting priority srcnat; policy accept; }'\nnft add rule ip lab_nat post oifname ${outbound} counter snat to ${address}\n`;
}
scripts.internet = linux + network('eth1', '192.0.2.1/24') + network('eth2', '198.51.100.1/24') + network('eth3', '198.18.1.1/24') + network('eth4', '203.0.113.1/24') +
  `nft add table inet lab_underlay\nnft 'add chain inet lab_underlay forward { type filter hook forward priority filter; policy accept; }'\n`;
scripts['restricted-site'] = linux + network('eth1', '203.0.113.100/24') + network('eth1', '203.0.113.10/24') + network('eth1', '203.0.113.20/24') + network('eth1', '203.0.113.90/24') +
  `ip route replace default via 203.0.113.1\n/tmp/personallab site > /tmp/site-access.jsonl 2>&1 &\n`;
const clientRanges = ['10.64.10.0/24', '10.64.20.0/24', '10.66.10.0/24', '10.66.20.0/24'];
for (const [i, letter] of ['a', 'b'].entries()) {
  const number = i + 1;
  scripts[`relay-${letter}`] = linux + network('eth1', `10.64.30.${11 + i}/24`) + network('eth2', `198.18.1.${11 + i}/24`) + `ip route replace default via 198.18.1.1\n` +
    tun('tun0', `172.19.0.${2 + i * 4}/30`, 52001 + i, '10.64.30.1') +
    wg('wg_home', `home-${letter}`, `10.65.${10 + number}.1/30`, 52100 + number, [{ key: 'home-route', allowed: '0.0.0.0/0', endpoint: `10.64.30.30:${52100 + number}` }]) +
    clientRanges.map(p => `ip route replace ${p} dev tun0`).join('\n') + '\n' +
    nat(`198.18.1.${11 + i}`, 'eth2');
  if (i === 0) scripts[`relay-${letter}`] += tun('tun2', '172.19.0.10/30', 52011, '10.64.30.1') +
    `ip route add table 102 default dev wg_home\nip rule add priority 120 iif tun2 table 102\n`;
}
// Supply the existing middle-to-dorm tunnel and its native forwarding zone.
// Switchyard determines which device traffic may use it during policy publication.
if (meshTransit) {
  scripts['relay-a'] += wg('swy_mesh', 'relay-mesh-transit', '10.73.118.1/30', 51831,
    [{ key: 'wrt-mesh-transit', allowed: '10.73.118.2/32' }]);
}
scripts.residential = linux + network('eth1', '10.64.30.30/24') + network('eth2', '198.18.1.30/24') + `ip route replace default via 198.18.1.1\n` +
  wg('wg_a', 'home-route', '10.65.11.2/30', 52101, [{ key: 'home-a', allowed: '0.0.0.0/0', endpoint: '10.64.30.11:52101' }]) +
  wg('wg_b', 'home-route', '10.65.12.2/30', 52102, [{ key: 'home-b', allowed: '0.0.0.0/0', endpoint: '10.64.30.12:52102' }]) +
  clientRanges.map(p => `ip route replace ${p} dev wg_a`).join('\n') + '\n' + nat('198.18.1.30', 'eth2') +
  `nft add table inet lab_home_guard\nnft 'add chain inet lab_home_guard input { type filter hook input priority filter; policy accept; }'\n` +
  `nft add rule inet lab_home_guard input iifname eth1 ip saddr '{ 10.64.30.11, 10.64.30.12 }' udp dport '{ 52101, 52102 }' counter accept\n` +
  `nft add rule inet lab_home_guard input iifname eth1 counter drop\nnft add rule inet lab_home_guard input iifname eth2 ip saddr != 198.18.1.1 counter drop\n` +
  `nft 'add chain inet lab_home_guard forward { type filter hook forward priority filter; policy drop; }'\n` +
  `nft add rule inet lab_home_guard forward iifname '{ wg_a, wg_b }' oifname eth2 counter accept\nnft add rule inet lab_home_guard forward ct state established,related counter accept\n`;
for (const side of ['wrt', 'pf']) {
  const segment = side === 'wrt' ? 10 : 20;
  for (let i = 1; i <= 5; i++) {
    const name = `lan-${side}-${i}`;
    scripts[name] = linux + network('eth1', `10.64.${segment}.${10 + i}/24`) + `ip route replace default via 10.64.${segment}.1\nping -c 2 -W 1 10.64.${segment}.1 || true\n`;
  }
  for (let i = 1; i <= (side === 'wrt' ? 3 : 2); i++) {
    const name = `wg-${side}-${i}`;
    const underlay = side === 'wrt' ? '192.0.2' : '198.51.100';
    scripts[name] = linux + network('eth1', `${underlay}.${100 + i}/24`) +
      `ip route replace ${underlay}.2/32 dev eth1\n` +
      wg('wg0', name, `10.66.${segment}.${10 + i}/24`, 51900 + i, [{ key: `${side}-clients`, allowed: '0.0.0.0/0', endpoint: `${underlay}.2:51821` }]) +
      `ip route replace default dev wg0\nping -c 2 -W 1 10.66.${segment}.1 || true\n`;
  }
}
// These baseline configurations belong to the simulated operator, before
// Switchyard takes ownership of any subset.
let wrt = `set -eu\nip link set eth0 nomaster || true\nip addr replace 10.0.2.15/24 dev eth0\nip link set eth0 up\nip route replace default via 10.0.2.2\necho nameserver 10.0.2.3 > /etc/resolv.conf\n` +
  `if command -v apk >/dev/null; then apk update; apk add wireguard-tools kmod-wireguard kmod-tun bird2 bird2c ip-full coreutils-base64 coreutils-stty; else opkg update; opkg install wireguard-tools kmod-wireguard kmod-tun bird2 bird2c ip-full coreutils-base64 coreutils-stty; fi\n` +
  `wget -q -O /tmp/personallab http://10.0.2.2:18080/personallab\nchmod 700 /tmp/personallab\n` +
  `uci -q delete network.@device[0].ports || true\nuci set network.lan.device=eth2\nuci set network.lan.ipaddr=10.64.10.1\nuci set network.lan.netmask=255.255.255.0\nuci set network.wan.proto=static\nuci set network.wan.device=eth1\nuci set network.wan.ipaddr=192.0.2.2\nuci set network.wan.netmask=255.255.255.0\nuci set network.wan.gateway=192.0.2.1\nuci set network.management=interface\nuci set network.management.proto=static\nuci set network.management.device=eth0\nuci set network.management.ipaddr=10.0.2.15\nuci set network.management.netmask=255.255.255.0\n` +
  `uci set network.transit=interface\nuci set network.transit.proto=static\nuci set network.transit.device=eth3\nuci set network.transit.ipaddr=10.64.30.1\nuci set network.transit.netmask=255.255.255.0\n`;
function uciWG(name, own, address, port, peers) {
  let value = `uci -q delete network.${name} || true\nuci set network.${name}=interface\nuci set network.${name}.proto=wireguard\nuci set network.${name}.private_key='${keys[own].private}'\nuci set network.${name}.listen_port=${port}\nuci add_list network.${name}.addresses=${address}\n`;
  for (const [i, p] of peers.entries()) {
    const id = `${name}_peer${i}`;
    value += `uci -q delete network.${id} || true\nuci set network.${id}=wireguard_${name}\nuci set network.${id}.public_key='${keys[p.key].public}'\nuci set network.${id}.route_allowed_ips=0\n`;
    for (const cidr of p.allowed.split(',')) value += `uci add_list network.${id}.allowed_ips=${cidr.trim()}\n`;
    if (p.endpoint) { const [host, port] = p.endpoint.split(':'); value += `uci set network.${id}.endpoint_host=${host}\nuci set network.${id}.endpoint_port=${port}\nuci set network.${id}.persistent_keepalive=15\n`; }
  }
  return value;
}
wrt += uciWG('wg_site', 'wrt-site', '10.65.0.1/30', 51820, [{ key: 'pf-site', allowed: '10.65.0.2/32,10.64.20.0/24,10.66.20.0/24', endpoint: '198.51.100.2:51820' }]);
wrt += 'uci set network.wg_site.tunlink=wan\nuci set network.wg_site.nohostroute=1\n';
wrt += uciWG('wg_clients', 'wrt-clients', '10.66.10.1/24', 51821, [1, 2, 3].map(i => ({ key: `wg-wrt-${i}`, allowed: `10.66.10.${10 + i}/32` })));
if (meshTransit) {
  wrt += uciWG('swy_mesh', 'wrt-mesh-transit', '10.73.118.2/30', 51832,
    [{ key: 'relay-mesh-transit', allowed: '10.73.118.1/32', endpoint: '10.64.30.11:51831' }]);
  wrt += 'uci set network.swy_mesh.mtu=1380\n';
}
for (const [i, name] of ['tun0', 'tun1', 'tun2'].entries()) wrt += `uci set network.${name}=interface\nuci set network.${name}.proto=static\nuci set network.${name}.device=${name}\nuci set network.${name}.ipaddr=172.19.0.${i * 4 + 1}\nuci set network.${name}.netmask=255.255.255.252\n`;
for (const [i, prefix] of ['10.64.20.0/24', '10.66.20.0/24'].entries()) wrt += `uci set network.site_route${i}=route\nuci set network.site_route${i}.interface=wg_site\nuci set network.site_route${i}.target=${prefix}\n`;
wrt += `uci commit network\n/etc/init.d/network restart\nsleep 3\n` + tun('tun0', '172.19.0.1/30', 52001, '10.64.30.11') + tun('tun1', '172.19.0.5/30', 52002, '10.64.30.12') + tun('tun2', '172.19.0.9/30', 52011, '10.64.30.11') +
  `uci set firewall.lab_tunnels=zone\nuci set firewall.lab_tunnels.name=lab_tunnels\nuci set firewall.lab_tunnels.input=ACCEPT\nuci set firewall.lab_tunnels.output=ACCEPT\nuci set firewall.lab_tunnels.forward=ACCEPT\n` +
  ['wg_site', 'wg_clients', 'tun0', 'tun1', 'tun2', 'transit', ...(meshTransit ? ['swy_mesh'] : [])]
    .map(n => `uci -q del_list firewall.lab_tunnels.network=${n} || true\nuci add_list firewall.lab_tunnels.network=${n}`).join('\n') + '\n' +
  `uci set firewall.lab_lan_tunnels=forwarding\nuci set firewall.lab_lan_tunnels.src=lan\nuci set firewall.lab_lan_tunnels.dest=lab_tunnels\nuci set firewall.lab_tunnels_wan=forwarding\nuci set firewall.lab_tunnels_wan.src=lab_tunnels\nuci set firewall.lab_tunnels_wan.dest=wan\n` +
  `uci set firewall.lab_wireguard=rule\nuci set firewall.lab_wireguard.name=lab-wireguard-underlay\nuci set firewall.lab_wireguard.src=wan\nuci set firewall.lab_wireguard.proto=udp\nuci set firewall.lab_wireguard.dest_port='51820 51821'\nuci set firewall.lab_wireguard.target=ACCEPT\nuci commit firewall\n/etc/init.d/firewall reload\n` +
  `uci set dhcp.lan.start=100\nuci set dhcp.lan.limit=50\nuci commit dhcp\n/etc/init.d/dnsmasq restart\n`;
const nativeOpenWrt = fs.readFileSync(path.join(__dirname, 'personal_network_native_openwrt.sh'), 'utf8');
scripts.openwrt = wrt + '\n' + nativeOpenWrt;
const peerIds = [randomUUID(), randomUUID(), randomUUID()];
const pfPeers = [
  { uuid: peerIds[0], name: 'Dorm site', pubkey: keys['wrt-site'].public, tunneladdress: '0.0.0.0/0', serveraddress: '192.0.2.2', serverport: '51820' },
  ...[1, 2].map(i => ({ uuid: peerIds[i], name: `WG client ${i}`, pubkey: keys[`wg-pf-${i}`].public, tunneladdress: `10.66.20.${10+i}/32` })),
];
const pfServers = [
  { uuid: randomUUID(), name: 'Dorm site', instance: '0', port: '51820', privkey: keys['pf-site'].private, pubkey: keys['pf-site'].public, tunneladdress: '10.65.0.2/30', peers: peerIds[0] },
  { uuid: randomUUID(), name: 'Client access', instance: '1', port: '51821', privkey: keys['pf-clients'].private, pubkey: keys['pf-clients'].public, tunneladdress: '10.66.20.1/24', peers: peerIds.slice(1).join(',') },
];
let pf = `set -eu\nstty -echo\n` + textFile('/tmp/lab-native.php', `<?php
$x=simplexml_load_file('/conf/config.xml');
$x->interfaces->lan->if='vtnet2'; $x->interfaces->lan->ipaddr='10.64.20.1'; $x->interfaces->lan->subnet='24'; $x->interfaces->lan->enable='1';
$x->interfaces->wan->if='vtnet1'; $x->interfaces->wan->ipaddr='198.51.100.2'; $x->interfaces->wan->subnet='24'; $x->interfaces->wan->enable='1';
unset($x->interfaces->wan->blockpriv,$x->interfaces->wan->blockbogons);
$m=$x->interfaces->opt1; $m->if='vtnet0'; $m->descr='LabManagement'; $m->enable='1'; $m->ipaddr='10.0.2.15'; $m->subnet='24';
$x->interfaces->opt2->if='wg0'; $x->interfaces->opt2->descr='DormSite'; $x->interfaces->opt2->enable='1';
$x->interfaces->opt3->if='wg1'; $x->interfaces->opt3->descr='WGClients'; $x->interfaces->opt3->enable='1';
unset($x->OPNsense->wireguard);
$w=$x->OPNsense->addChild('wireguard');
$general=$w->addChild('general');$general->enabled='1';$general->addAttribute('version','0.0.1');
$client=$w->addChild('client');$client->addAttribute('version','1.0.0');$clients=$client->addChild('clients');
$server=$w->addChild('server');$server->addAttribute('version','1.0.1');$servers=$server->addChild('servers');
foreach(json_decode('${JSON.stringify(pfPeers)}',true) as $p){$n=$clients->addChild('client');$n->addAttribute('uuid',$p['uuid']);unset($p['uuid']);$p['enabled']='1';$p['keepalive']='15';foreach($p as $k=>$v)$n->$k=$v;}
foreach(json_decode('${JSON.stringify(pfServers)}',true) as $p){$n=$servers->addChild('server');$n->addAttribute('uuid',$p['uuid']);unset($p['uuid']);$p['enabled']='1';$p['disableroutes']='1';$p['mtu']='1380';$p['debug']='0';foreach($p as $k=>$v)$n->$k=$v;}
unset($x->gateways); $gateways=$x->addChild('gateways');$g=$gateways->addChild('gateway_item');$g->interface='wan';$g->name='LAB_WAN';$g->gateway='198.51.100.1';$g->ipprotocol='inet';$g->defaultgw='1';$g->descr='Existing WAN';$x->interfaces->wan->gateway='LAB_WAN';
$g=$x->gateways->addChild('gateway_item');$g->interface='opt2';$g->name='LAB_DORM';$g->gateway='10.65.0.1';$g->ipprotocol='inet';$g->far_gw='1';$g->monitor_disable='1';$g->descr='Existing dorm route';
unset($x->filter);$x->addChild('filter');
function rule($x,$iface,$source,$gateway=''){$r=$x->filter->addChild('rule');$r->type='pass';$r->interface=$iface;$r->ipprotocol='inet';$r->statetype='keep state';$r->descr='Existing operator rule';if($source==='any')$r->source->any='';else $r->source->address=$source;$r->destination->any='';if($gateway!=='')$r->gateway=$gateway;return $r;}
$legacy=rule($x,'lan','10.64.20.15','LAB_DORM');unset($legacy->destination->any);$legacy->destination->address='203.0.113.20/32';
rule($x,'lan','any');rule($x,'opt1','any');rule($x,'opt2','any');rule($x,'opt3','any');
$r=rule($x,'wan','any');$r->protocol='udp';unset($r->destination->any);$r->destination->network='wanip';$r->destination->port='51820-51821';
$x->nat->outbound->mode='hybrid';
foreach($x->nat->outbound->rule as $old)if((string)$old->descr==='Existing WG client outbound NAT'){unset($old[0]);}
$n=$x->nat->outbound->addChild('rule');$n->source->network='10.66.20.0/24';$n->destination->any='1';$n->descr='Existing WG client outbound NAT';$n->interface='wan';$n->ipprotocol='inet';$n->target='';$n->targetip_subnet='0';
$x->system->primaryconsole='serial'; $x->system->serialspeed='115200';
exit($x->asXML('/conf/config.xml')?0:1);`) +
  `php /tmp/lab-native.php\n/bin/sh /etc/rc\nsysctl net.inet.ip.forwarding=1\nconfigctl wireguard configure\nroute add default 198.51.100.1 || true\n` +
  `route add -net 10.64.10.0/24 -iface wg0\nroute add -net 10.66.10.0/24 -iface wg0\nconfigctl filter reload\n`;
scripts.opnsense = pf;
const clients = side => [1,2,3,4,5].filter(i=>topology.nodes[`lan-${side}-${i}`]).map(i=>({name:`lan-${side}-${i}`,ip:`10.64.${side==='wrt'?10:20}.${10+i}`,mac:topology.nodes[`lan-${side}-${i}`].properties.mac_address}));
const wrtDHCP='set -eu\n'+clients('wrt').map((r,i)=>`uci set dhcp.lab_client${i}=host\nuci set dhcp.lab_client${i}.name=${r.name}\nuci set dhcp.lab_client${i}.ip=${r.ip}\nuci set dhcp.lab_client${i}.mac=${r.mac}\n`).join('')+'uci commit dhcp\n/etc/init.d/dnsmasq restart\n';
const pfDHCP=`<?php
$x=simplexml_load_file('/conf/config.xml');
foreach($x->dnsmasq->dhcp_ranges as $r)if(str_contains((string)$r->start_addr,'.')){$r->start_addr='10.64.20.100';$r->end_addr='10.64.20.149';}
foreach(json_decode('${JSON.stringify(clients('pf'))}',true) as $row){$h=null;foreach($x->dnsmasq->hosts as $existing)if((string)$existing->host===$row['name'])$h=$existing;if($h===null){$h=$x->dnsmasq->addChild('hosts');$h->addAttribute('uuid',sprintf('%s-%s-%s-%s-%s',bin2hex(random_bytes(4)),bin2hex(random_bytes(2)),bin2hex(random_bytes(2)),bin2hex(random_bytes(2)),bin2hex(random_bytes(6))));}$h->host=$row['name'];$h->ip=$row['ip'];$h->hwaddr=$row['mac'];$h->lease_time='3600';$h->local='1';$h->ignore='0';}
exit($x->asXML('/conf/config.xml')?0:1);`;
fs.writeFileSync(path.join(lab,'media','wrt-dhcp.sh'),wrtDHCP,{mode:0o600});
fs.writeFileSync(path.join(lab,'media','wrt-native.sh'),nativeOpenWrt,{mode:0o600});
fs.writeFileSync(path.join(lab,'media','pf-dhcp.php'),pfDHCP,{mode:0o600});
for (const [name, script] of Object.entries(scripts)) fs.writeFileSync(path.join(lab, 'media', `${name}.sh`), privateAssets(script), { mode: 0o600 });
async function command(node, command, timeout = 180000) {
  const socket = net.createConnection(path.join(lab, 'control.sock'));
  socket.write(JSON.stringify({ node, command: privateAssets(command), timeout }) + '\n');
  let buffer = ''; for await (const c of socket) buffer += c;
  const response = JSON.parse(buffer);
  fs.writeFileSync(path.join(lab, 'state', `${node}.configure.json`), JSON.stringify(response, null, 2), { mode: 0o600 });
  if (!response.ok || response.result.code) throw Error(`${node} configuration failed; inspect private transcript`);
  console.log('CONFIGURED', node);
}
async function main() {
  const selected = process.argv.slice(2);
  if (selected[0] === 'generate') return;
  if(selected[0]==='dhcp'){
    await command('openwrt','wget -q -O /tmp/wrt-dhcp.sh http://10.0.2.2:18080/wrt-dhcp.sh && sh /tmp/wrt-dhcp.sh');
    await command('opnsense','fetch -q -o /tmp/pf-dhcp.php http://10.0.2.2:18080/pf-dhcp.php && php /tmp/pf-dhcp.php && configctl dnsmasq restart');
    await Promise.all([...clients('wrt'),...clients('pf')].map(r=>command(r.name,`udhcpc -b -i eth1 -p /run/udhcpc-eth1.pid -x hostname:${r.name} -t 3 -T 2`)));
    return;
  }
  if (selected.includes('openwrt')) await command('openwrt', 'ip link set eth0 nomaster || true; ip addr replace 10.0.2.15/24 dev eth0; ip link set eth0 up; wget -q -O /tmp/lab-setup.sh http://10.0.2.2:18080/openwrt.sh && sh /tmp/lab-setup.sh');
  if (selected.includes('opnsense')) await command('opnsense', 'ifconfig vtnet0 inet 10.0.2.15/24 up; fetch -q -o /tmp/lab-setup.sh http://10.0.2.2:18080/opnsense.sh && sh /tmp/lab-setup.sh');
  const guests = selected.length ? selected.filter(n => !['openwrt', 'opnsense'].includes(n)) : Object.keys(scripts).filter(n => !['openwrt', 'opnsense'].includes(n));
  await Promise.all(guests.map(n => command(n, `ip link set eth0 up; ip addr replace 10.0.2.15/24 dev eth0; wget -q -O /tmp/lab-setup.sh http://10.0.2.2:18080/${n}.sh && sh /tmp/lab-setup.sh`)));
}
main().catch(e => { console.error(e); process.exitCode = 1; });
