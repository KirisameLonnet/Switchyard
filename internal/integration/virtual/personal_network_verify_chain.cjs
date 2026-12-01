'use strict';
// Fault injection belongs to this disposable lab, never to the product agent.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net'),assert=require('node:assert/strict');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const evidence={at:new Date().toISOString(),checks:[],transcripts:[]};
async function command(node,command,timeout=60000){const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify({node,command,timeout})+'\n');let raw='';for await(const part of socket)raw+=part;const r=JSON.parse(raw);assert.ok(r.ok,node+': command transport failed');evidence.transcripts.push({node,command,code:r.result.code,output:r.result.output});return r.result;}
async function get(node,service){const r=await command(node,`timeout -s KILL 7 wget -T 5 -q -O - http://203.0.113.${service}/chain-check/${node}`);const line=r.output.split(/\r?\n/).find(l=>l.includes('{"alerts":'));return{code:r.code,response:line?JSON.parse(line.slice(line.indexOf('{'))):null};}
async function main(){
 let interrupted=false;
 try{
  const result=await command('opnsense','ifconfig wg0 down');interrupted=true;assert.equal(result.code,0);
  const [home,remoteHome,direct,otherSite]=await Promise.all([get('lan-pf-4','90'),get('wg-pf-2','90'),get('lan-pf-1','10'),get('wg-wrt-3','90')]);
  assert.notEqual(home.code,0);assert.equal(home.response,null);assert.notEqual(remoteHome.code,0);assert.equal(remoteHome.response,null);
  assert.equal(direct.code,0);assert.equal(direct.response.source,'198.51.100.2');assert.equal(otherSite.code,0);assert.equal(otherSite.response.source,'198.18.1.30');
  evidence.checks.push({name:'site-tunnel-down',companyLanHomeBlocked:true,companyWireGuardHomeBlocked:true,companyDirectRetained:true,dormHomeRetained:true});
 }finally{if(interrupted)assert.equal((await command('opnsense','ifconfig wg0 up')).code,0);}
 const restored=await command('lan-pf-4','for attempt in 1 2 3 4 5 6; do if timeout -s KILL 7 wget -T 5 -q -O - http://203.0.113.90/chain-restored/lan-pf-4; then exit 0; fi; sleep 2; done',90000);
 assert.equal(restored.code,0);assert.ok(restored.output.includes('"source":"198.18.1.30"'));evidence.checks.push({name:'site-tunnel-restored',companyHomeSource:'198.18.1.30'});
 for(const node of ['openwrt','opnsense'])for(const target of ['10.64.30.30','198.18.1.30']){
  const flags=node==='openwrt'?'-c 1 -W 2':'-c 1 -t 3';const r=await command(node,`ping ${flags} ${target}`);
  assert.notEqual(r.code,0,node+': router directly reached residential host');evidence.checks.push({name:'direct-residential-bypass-rejected',node,target});
 }
 const counters=await command('residential','nft list table inet lab_home_guard');assert.equal(counters.code,0);evidence.checks.push({name:'residential-guard-counters-recorded'});
 fs.writeFileSync(path.join(lab,'personal-network-chain-verified.json'),JSON.stringify(evidence,null,2)+'\n',{mode:0o600});console.log('Verified site-tunnel dependency, retained independent paths, recovery, and both routers rejecting direct residential access.');
}
main().catch(e=>{fs.writeFileSync(path.join(lab,'personal-network-chain-diagnostic.json'),JSON.stringify({...evidence,error:e.message},null,2),{mode:0o600});console.error(e.message);process.exitCode=1});
