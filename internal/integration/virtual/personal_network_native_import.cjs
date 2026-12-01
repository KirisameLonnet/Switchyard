'use strict';
// Explicit lab operator choices: import actual native semantics as product
// copies, then edit those copies before the normal preview/commit workflow.
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto'),{execFileSync}=require('node:child_process');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171',output=path.join(lab,'native-import');
const read=file=>JSON.parse(fs.readFileSync(file));
const sha=raw=>createHash('sha256').update(raw).digest('hex');
const save=(name,value)=>fs.writeFileSync(path.join(output,name),typeof value==='string'?value:JSON.stringify(value),{mode:0o600});
function prepare(name,config){
 config.sourceSha256=sha(fs.readFileSync(config.sourceFile));save(name+'-request.json',config);
 const result=readResult(execFileSync(path.join(lab,'media/switchyard-linux'),['import-native-policy','--config',path.join(output,name+'-request.json')],{encoding:'utf8',maxBuffer:4<<20}));
 save(name+'-proposal.json',result);save(name+'-candidate.json',result.candidate);
 console.log(name+': imported',result.rules.length,'native rule(s) as an explicit product copy.');return result;
}
function readResult(raw){const result=JSON.parse(raw);if(result.schemaVersion!=='switchyard.native-policy-import.v1'||result.installable!==false)throw Error('Unexpected import proposal');return result;}
function main(){
 const wm=read(path.join(lab,'openwrt-policy/model.json')),wi=read(path.join(lab,'openwrt-policy/intent.json')),pm=read(path.join(lab,'opnsense-policy/model.json')),pi=read(path.join(lab,'opnsense-policy/intent.json'));
 const ws=read(path.join(lab,'openwrt-policy/subjects.json'));
 const wrtSubjects=address=>wm.sources.filter(s=>s.source===address).map(s=>({source:s.source,interfaceKey:ws.find(c=>c.subjectId===s.subjectId).network,device:s.interface}));
 const wrtEgress=wm.egresses.map(e=>({id:e.id,interfaceKey:({direct:'wan',proxy_a:'tun0',proxy_b:'tun1',home:'tun2'})[e.id],device:e.interface,nextHop:e.gateway}));
 const removeFor=(intent,source)=>intent.rules.filter(r=>r.match.sources?.includes(source)).map(r=>r.id);
 const common={tenantId:'tenant-a',nodeId:wm.nodeId,namespaceId:wm.namespaceId,egresses:wrtEgress};
 const uci=prepare('uci',{...common,format:'uci-network.v1',sourceFile:path.join(output,'network.uci'),selections:['native_client'],subjects:wrtSubjects('10.64.10.15/32'),replaceRuleIds:removeFor(wi,'10.64.10.15/32'),baseIntentFile:path.join(lab,'openwrt-policy/intent.json')});
 const bird=prepare('bird',{...common,format:'bird-static.v1',sourceFile:path.join(output,'bird.conf'),selections:['native_domestic','native_proxy','native_residential'],subjects:wrtSubjects('10.64.10.13/32'),replaceRuleIds:removeFor(wi,'10.64.10.13/32'),baseIntentFile:path.join(output,'uci-candidate.json')});
 const pfSource=pm.sources.filter(s=>s.source==='10.64.20.15/32').map(s=>({source:s.source,interfaceKey:s.interfaceKey,device:s.device}));
 const pf=prepare('pf',{tenantId:'tenant-a',nodeId:pm.nodeId,namespaceId:pm.namespaceId,format:'opnsense-filter.v1',sourceFile:path.join(output,'opnsense.xml'),selections:['filter/rule/0'],subjects:pfSource,egresses:pm.egresses.map(e=>({id:e.id,interfaceKey:e.gateway.interfaceKey,device:e.gateway.device,gatewayName:e.gateway.name,nextHop:e.gateway.nextHop})),replaceRuleIds:pi.rules.filter(r=>r.match.sources?.includes('10.64.20.15/32')&&r.match.destinations?.includes('203.0.113.20/32')).map(r=>r.id),baseIntentFile:path.join(lab,'opnsense-policy/intent.json')});
 const editedWrt=structuredClone(bird.candidate),editedPf=structuredClone(pf.candidate),edits=[];
 const change=(intent,id,egress)=>{const rule=intent.rules.find(r=>r.id===id);if(!rule)throw Error('Missing imported rule');edits.push({ruleId:id,from:rule.action.egress,to:egress});rule.action.egress=egress;};
 change(editedWrt,uci.provenance.ruleIds[0],'proxy_a');
 const defaultRule=bird.rules.find(r=>r.match.destinations.includes('0.0.0.0/0'));if(!defaultRule)throw Error('BIRD default route was not imported');change(editedWrt,defaultRule.id,'proxy_b');
 change(editedPf,pf.provenance.ruleIds[0],'proxy_b');
 save('openwrt-edited-intent.json',editedWrt);save('opnsense-edited-intent.json',editedPf);save('explicit-edits.json',edits);
 console.log('Prepared three explicit edits of imported product rules; native source declarations remain read-only.');
}
main();
