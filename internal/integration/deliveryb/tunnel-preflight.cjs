'use strict';
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const fs=require('node:fs'),net=require('node:net'),path=require('node:path');
const lab=process.env.SWITCHYARD_PERSONAL_LAB;
const gate=process.argv[2]||'underlay';
assert(lab&&path.dirname(fs.realpathSync(lab))==='/var/tmp'&&/^[a-z-]+$/.test(gate));
const topology=JSON.parse(fs.readFileSync(path.join(lab,'topology.json')));
assert.equal(topology.project.name,'Switchyard 1188 Final '+path.basename(lab).split('.').at(-1));
const helperSha='49a5454a93366820edc4799fa759e3b3717067c234db573aecdfaeedd14626cc';
const served=createHash('sha256').update(fs.readFileSync(path.join(lab,'media/personallab'))).digest('hex');
assert.equal(served,helperSha,'the served laboratory TUN helper must match the previously verified build');
const evidence=path.join(lab,'tunnel-preflight.json');
const result=fs.existsSync(evidence)?JSON.parse(fs.readFileSync(evidence)):{
 candidate:JSON.parse(fs.readFileSync(path.join(lab,'build.json'))).candidateCommit,knownHelperSha256:helperSha,checks:[],heals:[]};
const write=()=>fs.writeFileSync(evidence,JSON.stringify(result,null,2)+'\n',{mode:0o600});
const peers=[
 ['openwrt','tun0',52001,'10.64.30.11'],['openwrt','tun1',52002,'10.64.30.12'],['openwrt','tun2',52011,'10.64.30.11'],
 ['relay-a','tun0',52001,'10.64.30.1'],['relay-a','tun2',52011,'10.64.30.1'],['relay-b','tun0',52002,'10.64.30.1'],
];
function guest(node,command){
 return new Promise((resolve,reject)=>{
  assert(topology.nodes[node]?.node_type==='qemu');
  const socket=net.createConnection(path.join(lab,'control.sock'));
  socket.setTimeout(36000,()=>socket.destroy(Error(node+' native probe timed out')));
  let raw='';
  socket.on('error',reject);
  socket.on('connect',()=>socket.write(JSON.stringify({node,command,timeout:29000})+'\n'));
  socket.on('data',chunk=>raw+=chunk);
  socket.on('end',()=>{try{const data=JSON.parse(raw);if(!data.ok)throw Error(data.error);resolve(data.result)}catch(err){reject(err)}});
 });
}
const observedCarrier=(reply,name)=>reply.code===0&&reply.output.split(/\r?\n/).some(line=>
 line.includes(name+': <')&&line.includes('LOWER_UP')&&!line.includes('NO-CARRIER'));
async function ensureCarrier([node,name,port,peer]){
 const check=()=>guest(node,`ip -o link show dev ${name}; sha256sum /tmp/personallab; tail -4 /tmp/${name}.transport.log`);
 let current=await check();
 assert(current.output.includes(helperSha),node+' helper SHA-256 differs');
 while(!observedCarrier(current,name)){
  const same=result.heals.filter(row=>row.node===node&&row.interface===name);
  assert(same.length<3,node+'/'+name+' still has no carrier after three recorded repairs');
  const entry={gate,node,interface:name,attempt:same.length+1,at:new Date().toISOString(),before:current};result.heals.push(entry);write();
  entry.restart=await guest(node,`set -eu
test "$(sha256sum /tmp/personallab | awk '{print $1}')" = ${helperSha}
test -e /sys/class/net/${name}
launcher=$(command -v setsid)
printf 'TUN_RESTART_LAUNCHER %s\\n' "$launcher"
for pid in $(pidof personallab || true); do
  test "$(readlink /proc/"$pid"/exe 2>/dev/null)" = /tmp/personallab || continue
  expected='/tmp/personallab tun --name ${name} --listen 0.0.0.0:${port} --peer ${peer}:${port} '
  actual=$(tr '\\000' ' ' </proc/"$pid"/cmdline 2>/dev/null) || continue
  if [ "$actual" = "$expected" ]; then kill -TERM "$pid"; fi
done
sleep 1
"$launcher" /tmp/personallab tun --name ${name} --listen 0.0.0.0:${port} --peer ${peer}:${port} </dev/null >/tmp/${name}.transport.log 2>&1 &
sleep 2
true`);
  write();
  assert.equal(entry.restart.code,0,node+'/'+name+' restart did not run');
  current=await check();entry.after=current;
  entry.recovered=observedCarrier(current,name);write();
 }
 return {node,interface:name,readback:current};
}
async function reservations(check){
 const capture=await guest('openwrt',`set -eu
uci show network | sed -n "s/^network\\.\\(swy_policy_.*_route\\)=route6\\{0,1\\}$/\\1/p" | while read -r section; do
  kind=$(uci get "network.$section")
  iface=$(uci get "network.$section.interface")
  device=$(ubus call "network.interface.$iface" status | jsonfilter -e '@.l3_device')
  table=$(uci get "network.$section.table")
  hop=$(uci get "network.$section.gateway")
  printf '\\nRESERVATION %s %s %s %s %s\\n' "$kind" "$iface" "$device" "$table" "$hop"
done`);
 check.reservationInventory=capture;write();
 assert.equal(capture.code,0);
 const rows=[...capture.output.matchAll(/^RESERVATION (route6?) ([a-zA-Z0-9_]+) ([a-zA-Z0-9_]+) ([0-9]+) ([0-9a-f:.]+)\r?$/gm)];
 assert.equal(rows.length,5,'require all five private test routing reservations');
 assert.deepEqual(rows.map(row=>Number(row[4])).sort((a,b)=>a-b),[22000,22001,22002,22003,22006]);
 const reads=[];
 for(const [_,kind,iface,device,table,hop] of rows){
  const reply=await guest('openwrt',`set -eu; ip -o link show dev ${device} | grep -F LOWER_UP; ip -${kind==='route6'?'6':'4'} route show table ${table}`);
  const route=reply.output.split(/\r?\n/).find(line=>line.startsWith(`default via ${hop} dev ${device} proto static`)&&!line.includes('linkdown'));
  reads.push({kind,interface:iface,device,table,hop,confirmed:reply.code===0&&!!route,readback:reply});
 }
 return reads;
}
(async()=>{
 const check={gate,startedAt:new Date().toISOString(),tunnels:[],reservations:[],passed:false};
 result.checks.push(check);write();
 try{
  for(const peer of peers){check.tunnels.push(await ensureCarrier(peer));write();}
  check.reservations=await reservations(check);write();
  assert(check.reservations.every(route=>route.confirmed),'a reserved egress has no usable netifd route');
  const witness=await guest('openwrt','ping -I tun2 -c 1 -W 2 172.19.0.10 && test -s /etc/bird.conf && birdc show status | head -2');
  check.witness=witness;write();assert.equal(witness.code,0,'tun2 peer or native BIRD unavailable');
  check.passed=true;
  console.log(JSON.stringify({gate,passed:true,reservations:check.reservations.map(r=>r.table),heals:result.heals.length}));
 }catch(err){check.failure=err.message;console.error(check.failure);process.exitCode=1;}
 finally{check.finishedAt=new Date().toISOString();write();}
})().catch(err=>{console.error(err.message);process.exitCode=1;});
