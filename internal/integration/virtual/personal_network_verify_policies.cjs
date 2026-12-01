'use strict';
// Check actual socket source addresses and the server-side allow/alarm log.
// No successful response is synthesized for a missing or rejected packet.
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),{createHash}=require('node:crypto');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const stage=process.argv[2]||'switchyard-both-policies';
const directWrt='192.0.2.2',directPf='198.51.100.2',a='198.18.1.11',b='198.18.1.12',home='198.18.1.30';
// An address in the residential column represents a real server rejection
// unless it is the residential egress. null means the router must block it.
const expected={
 'lan-wrt-1':[directWrt,null,null], 'lan-wrt-2':[a,a,a],
 'lan-wrt-3':[directWrt,a,null], 'lan-wrt-4':[directWrt,a,home],
 'lan-wrt-5':[b,b,b], 'wg-wrt-1':[b,b,b],
 'wg-wrt-2':[directWrt,a,null], 'wg-wrt-3':[home,home,home],
 'lan-pf-1':[directPf,null,null], 'lan-pf-2':[a,a,a],
 'lan-pf-3':[directPf,b,null], 'lan-pf-4':[directPf,a,home],
 'lan-pf-5':[directPf,a,directPf], 'wg-pf-1':[b,b,b], 'wg-pf-2':[home,home,home],
};
const imported=stage==='switchyard-imported-policies';
if(imported){expected['lan-wrt-3']=[directWrt,b,home];expected['lan-wrt-5']=[a,a,a];expected['lan-pf-5']=[directPf,b,directPf];}
const raw=fs.readFileSync(path.join(lab,stage+'.json')),run=JSON.parse(raw),matrix=[];
assert.equal(run.clients.length,15);assert.equal(new Set(run.clients.map(c=>c.node)).size,15);
let passed=0,blocked=0,alarmed=0;
for(const client of run.clients){
 assert.ok(expected[client.node],client.node);assert.equal(client.requests.length,3);
 for(const [i,service]of ['domestic','foreign','residential'].entries()){
  const actual=client.requests.find(r=>r.service===service),source=expected[client.node][i];
  assert.ok(actual,client.node+'/'+service);
  const events=run.websiteRequests.filter(r=>r.request===`/${stage}/${run.runId?run.runId+'/':''}${client.node}/${service}`);
  let outcome;
  if(source===null){assert.notEqual(actual.exitCode,0,client.node+'/'+service+' must be blocked');assert.equal(actual.response,null);assert.equal(events.length,0,'blocked flow reached the website');blocked++;outcome='router_blocked';}
  else{
   assert.ok(events.length>0,'missing actual server request');
   for(const event of events)assert.equal(event.source,source,client.node+'/'+service+' wrong egress');
   const allowed=service!=='residential'||source===home;
   for(const event of events)assert.equal(event.allowed,allowed,'wrong website allow/alarm decision');
   if(allowed){assert.equal(actual.exitCode,0);assert.equal(actual.response?.source,source);passed++;outcome='allowed';}
   else{assert.notEqual(actual.exitCode,0);assert.ok(events.every(e=>e.alerts>0));alarmed++;outcome='website_rejected_and_alarmed';}
  }
  matrix.push({client:client.node,service,expectedSource:source,outcome,actualSource:actual.response?.source||events[0]?.source||null});
 }
}
assert.equal(passed,imported?33:32);assert.equal(blocked,imported?6:7);assert.equal(alarmed,6);
const check={at:new Date().toISOString(),stage,clients:15,requests:45,allowed:passed,routerBlocked:blocked,websiteRejectedAndAlarmed:alarmed,rawSha256:createHash('sha256').update(raw).digest('hex'),matrix};
fs.writeFileSync(path.join(lab,stage+'-verified.json'),JSON.stringify(check,null,2)+'\n',{mode:0o600});
console.log('Verified 15 real clients / 45 requests:',passed,'allowed,',blocked,'router-blocked,',alarmed,'website-rejected with alarms.');
