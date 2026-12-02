'use strict';
// Operator-owned lab transports. These are existing L3 exits presented to
// Switchyard; the product creates neither WireGuard peers nor proxy services.
const fs=require('node:fs'),net=require('node:net'),path=require('node:path');
const {generateKeyPairSync,randomUUID}=require('node:crypto');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const assetPort=Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT||18080);
if(!Number.isInteger(assetPort)||assetPort<1024||assetPort>65535)throw Error('Invalid isolated asset port');
const privateFile=path.join(lab,'company-egress-keys.json');
function keypair(){const k=generateKeyPairSync('x25519');return{private:k.privateKey.export({format:'der',type:'pkcs8'}).subarray(-32).toString('base64'),public:k.publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('base64')}}
const keys=fs.existsSync(privateFile)?JSON.parse(fs.readFileSync(privateFile)):Object.fromEntries(['proxy-a','proxy-b','home'].map(id=>[id,{pf:keypair(),relay:keypair(),peerUUID:randomUUID(),serverUUID:randomUUID()}]));
for(const value of Object.values(keys))value.gatewayUUID ||= randomUUID();
fs.writeFileSync(privateFile,JSON.stringify(keys),{mode:0o600});
const exits=[{id:'proxy-a',relay:'relay-a',endpoint:'10.64.30.11',name:'LAB_PROXY_A',description:'Proxy A'}, {id:'proxy-b',relay:'relay-b',endpoint:'10.64.30.12',name:'LAB_PROXY_B',description:'Proxy B'}, {id:'home',relay:'relay-a',endpoint:'10.64.30.11',name:'LAB_HOME_PROXY',description:'Residential through proxy A'}].map((e,i)=>({...e,index:i+2,network:i+1,port:52901+i,interface:'opt'+(i+4),table:201+i,mark:(i+33)*0x01000000}));
const files={};
function textFile(file,body){return`cat > ${file} <<'COMPANY_LAB_FILE'\n${body}\nCOMPANY_LAB_FILE\n`}
for(const relay of ['relay-a','relay-b']){
 let script='#!/bin/sh\nset -eu\numask 077\nip route replace 10.65.0.2/32 via 10.64.30.1 dev eth1\n';
 script+='nft list table inet lab_pf_return >/dev/null 2>&1 || nft add table inet lab_pf_return\n';
 script+='nft list chain inet lab_pf_return prerouting >/dev/null 2>&1 || nft \'add chain inet lab_pf_return prerouting { type filter hook prerouting priority -140; policy accept; }\'\n';
 script+='nft flush chain inet lab_pf_return prerouting\n';
 for(const e of exits.filter(e=>e.relay===relay)){
  const k=keys[e.id],device='wg_pf_'+e.network;
  const config=`[Interface]\nPrivateKey = ${k.relay.private}\nListenPort = ${e.port}\n\n[Peer]\nPublicKey = ${k.pf.public}\nAllowedIPs = 10.67.${e.network}.1/32, 10.64.20.0/24, 10.66.20.0/24\nEndpoint = 10.65.0.2:${e.port}\nPersistentKeepalive = 15\n`;
  script+=textFile('/tmp/'+device+'.conf',config);
  script+=`ip link show ${device} >/dev/null 2>&1 || ip link add ${device} type wireguard\nwg setconf ${device} /tmp/${device}.conf\nip addr replace 10.67.${e.network}.2/30 dev ${device}\nip link set ${device} mtu 1280 up\n`;
  for(const prefix of ['10.64.20.0/24','10.66.20.0/24'])script+=`ip route replace table ${e.table} ${prefix} dev ${device}\n`;
  script+=`ip rule del priority ${110+e.network} 2>/dev/null || true\nip rule add priority ${110+e.network} fwmark ${e.mark}/4278190080 lookup ${e.table}\n`;
  script+=`nft add rule inet lab_pf_return prerouting iifname ${device} ct direction original ct mark set ${e.mark}\nnft add rule inet lab_pf_return prerouting ct direction reply ct mark '&' 4278190080 == ${e.mark} meta mark set ct mark\n`;
  if(e.id==='home')script+=`ip rule del priority 123 2>/dev/null || true\nip rule add priority 123 iif ${device} lookup 102\n`;
 }
 files['company-'+relay+'.sh']=script;
}
const rows=exits.map(e=>({...e,...keys[e.id]}));
const php=`<?php
// Add only these three operator transports and gateways. Preserve all legacy
// firewall, NAT, site tunnel, client peers and native policy configuration.
require_once('/usr/local/opnsense/mvc/script/load_phalcon.php');
$config=\\OPNsense\\Core\\Config::getInstance();$config->lock();$x=$config->object();
$before=hash('sha256',$x->filter->asXML());
if(!file_exists('/conf/switchyard/personal/company-egress-before.xml')){copy('/conf/config.xml','/conf/switchyard/personal/company-egress-before.xml');chmod('/conf/switchyard/personal/company-egress-before.xml',0600);}
foreach(json_decode('${JSON.stringify(rows)}',true) as $e){
 $uuid=$e['peerUUID'];$found=$x->xpath("./OPNsense/wireguard/client/clients/client[@uuid='$uuid']");
 $p=count($found)?$found[0]:$x->OPNsense->wireguard->client->clients->addChild('client');if(!count($found))$p->addAttribute('uuid',$uuid);
 $p->enabled='1';$p->name='Company '.$e['description'];$p->pubkey=$e['relay']['public'];$p->tunneladdress='0.0.0.0/0';$p->serveraddress=$e['endpoint'];$p->serverport=(string)$e['port'];$p->keepalive='15';
 $uuid=$e['serverUUID'];$found=$x->xpath("./OPNsense/wireguard/server/servers/server[@uuid='$uuid']");
 $s=count($found)?$found[0]:$x->OPNsense->wireguard->server->servers->addChild('server');if(!count($found))$s->addAttribute('uuid',$uuid);
 $s->enabled='1';$s->name='Company '.$e['description'];$s->instance=(string)$e['index'];$s->port=(string)$e['port'];$s->privkey=$e['pf']['private'];$s->pubkey=$e['pf']['public'];$s->tunneladdress='10.67.'.$e['network'].'.1/30';$s->peers=$e['peerUUID'];$s->disableroutes='1';$s->mtu='1280';$s->debug='0';
 $if=$e['interface'];$x->interfaces->$if->if='wg'.$e['index'];$x->interfaces->$if->descr=$e['description'];$x->interfaces->$if->enable='1';
 $g=null;foreach($x->OPNsense->Gateways->gateway_item as $candidate)if((string)$candidate->name===$e['name'])$g=$candidate;
 if($g===null){$g=$x->OPNsense->Gateways->addChild('gateway_item');$g->addAttribute('uuid',$e['gatewayUUID']);}$g->disabled='0';$g->defaultgw='0';$g->interface=$if;$g->name=$e['name'];$g->gateway='10.67.'.$e['network'].'.2';$g->ipprotocol='inet';$g->monitor_disable='1';$g->descr=$e['description'];
 foreach($x->gateways->gateway_item as $legacy)if((string)$legacy->name===$e['name']&&(string)$legacy->interface===$if&&(string)$legacy->descr===$e['description'])unset($legacy[0]);
}
foreach(['10.64.30.11/32','10.64.30.12/32'] as $network){$r=null;foreach($x->staticroutes->route as $candidate)if((string)$candidate->descr==='Company proxy underlay '.$network)$r=$candidate;if($r===null)$r=$x->staticroutes->addChild('route');$r->network=$network;$r->gateway='LAB_DORM';$r->descr='Company proxy underlay '.$network;}
if($before!==hash('sha256',$x->filter->asXML()))exit(3);
$config->save();$config->unlock();
echo json_encode(['legacyFirewallPreserved'=>true,'operatorL3Exits'=>3]),"\\n";
`;
files['company-opnsense.php']=php;
for(const [name,body]of Object.entries(files))fs.writeFileSync(path.join(lab,'media',name),body,{mode:0o600});
fs.writeFileSync(path.join(lab,'company-egresses.json'),JSON.stringify(exits,null,2),{mode:0o600});
async function command(node,command,timeout=180000){const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify({node,command:command.replaceAll('http://10.0.2.2:18080','http://10.0.2.2:'+assetPort),timeout})+'\n');let raw='';for await(const b of socket)raw+=b;const reply=JSON.parse(raw);fs.writeFileSync(path.join(lab,'company-'+node+'-transport.json'),raw,{mode:0o600});if(!reply.ok||reply.result.code)throw Error(node+': native transport operation failed; inspect the private transcript');return reply.result;}
async function main(){
 const stage=process.argv[2]||'generate';
 if(stage==='relays')await Promise.all(['relay-a','relay-b'].map(name=>command(name,`wget -q -O /tmp/company-egress.sh http://10.0.2.2:18080/company-${name}.sh && sh /tmp/company-egress.sh`)));
 else if(stage==='model')await command('opnsense','fetch -q -o /tmp/company-egress.php http://10.0.2.2:18080/company-opnsense.php && php /tmp/company-egress.php');
 else if(stage==='opnsense')await command('opnsense','fetch -q -o /tmp/company-egress.php http://10.0.2.2:18080/company-opnsense.php && php /tmp/company-egress.php && configctl template reload OPNsense/Wireguard && configctl wireguard configure && (route -n add -host 10.64.30.11 -iface wg0 || route -n get 10.64.30.11 | grep -q "interface: wg0") && (route -n add -host 10.64.30.12 -iface wg0 || route -n get 10.64.30.12 | grep -q "interface: wg0") && configctl filter reload');
 else if(stage!=='generate')throw Error('Use generate, relays, opnsense or model');
 console.log('Company egress transports:',stage,'(no client policy installation)');
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
