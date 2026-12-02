'use strict';
// Build all seven company-client policies from accepted native reports. The
// existing source-specific route is mirrored for continuity. Explicit native
// import acceptance is separate; this fixture does not claim to implement it.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net');
const {randomUUID}=require('node:crypto'),{execFileSync}=require('node:child_process');
const {acceptedReports}=require('./personal_network_register_clients.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
async function control(message) {
 const socket=net.createConnection(path.join(lab,'control.sock'));
 socket.write(JSON.stringify({node:'opnsense',...message})+'\n');
 let body='';for await(const part of socket)body+=part;
 const reply=JSON.parse(body);fs.writeFileSync(path.join(lab,'company-policy-command.json'),body,{mode:0o600});
 if(!reply.ok||reply.result.code)throw Error('Native company policy operation failed; inspect the private transcript');
 return reply.result;
}
const command=(command,timeout=240000)=>control({command,timeout});
async function main(){
 const stage=process.argv[2]||'prepare';const output=process.env.SWITCHYARD_PERSONAL_PF_POLICY_DIRECTORY||path.join(lab,'opnsense-policy');fs.mkdirSync(output,{recursive:true,mode:0o700});
 if(['build','prepare','reserve'].includes(stage)){
  const leaseFile=path.join(output,'lease.json');if(!fs.existsSync(leaseFile))fs.writeFileSync(leaseFile,JSON.stringify({id:'company_clients',anchorUuid:randomUUID(),sequence:10000}),{mode:0o600});
  const sources=[],clients=[];
  for(const {observation}of await acceptedReports('opnsense'))for(const c of observation.snapshot.clients.clients){const iface=observation.snapshot.interfaces.find(row=>row.interfaceId===c.interfaceId);if(!iface||c.addresses.length!==1||c.visibility!=='individual'||c.state==='conflict')throw Error('An unambiguous observed company client is required');
   const interfaceKey=iface.nativeConfigId.replace(/^interfaces\//,'');if(!/^(lan|opt3)$/.test(interfaceKey))throw Error('Unexpected company ingress scope');
   const subjectId='client-'+c.candidateId.slice(0,24);sources.push({subjectId,interfaceKey,device:iface.nativeName,source:c.addresses[0]});clients.push({subjectId,address:c.addresses[0],kind:c.kind,alias:c.nativeName||c.addresses[0]});
  }
  if(sources.length!==7)throw Error('Seven real company clients are required');
  const exits=[['direct','LAB_WAN','wan','vtnet1','198.51.100.1',1500],['proxy_a','LAB_PROXY_A','opt4','wg2','10.67.1.2',1280],['proxy_b','LAB_PROXY_B','opt5','wg3','10.67.2.2',1280],['home','LAB_HOME_PROXY','opt6','wg4','10.67.3.2',1280],['site_existing','LAB_DORM','opt2','wg0','10.65.0.1',1380]].map(([id,name,interfaceKey,device,nextHop,minimumMtu])=>({id,gateway:{name,interfaceKey,device,nextHop},minimumMtu}));
  const model={tenantId:'tenant-a',nodeId:'company-router',namespaceId:'root',systemVersion:'26.1.11_10',lease:JSON.parse(fs.readFileSync(leaseFile)),scope:{schemaVersion:'switchyard.linux-block-scope.v1',internetDestinations:['0.0.0.0/0'],internalDestinations:['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'],managementDestinations:['198.51.100.2/32','198.51.100.255/32']},sources,egresses:exits};
  const rules=[];const add=(c,name,egress,destination)=>rules.push({id:name+'-'+c.subjectId,order:(rules.length+1)*10,match:{sources:[c.address],...(destination?{destinations:[destination]}:{})},action:{kind:'route',egress}});
  for(const c of clients){const last=Number(c.address.split('/')[0].split('.').at(-1));
   if(c.kind==='lan'&&last===11)add(c,'domestic-only','direct','203.0.113.10/32');
   else if(c.kind==='lan'&&last===12)add(c,'global-proxy-a','proxy_a');
   else if(c.kind==='wireguard'&&last===11)add(c,'global-proxy-b','proxy_b');
   else if(c.kind==='wireguard'&&last===12)add(c,'global-residential','home');
   else if(c.kind==='lan'&&last===15){add(c,'preserve-native-route','site_existing','203.0.113.20/32');add(c,'preserve-native-default','direct');}
   else{add(c,'domestic','direct','203.0.113.10/32');add(c,'foreign',last===13?'proxy_b':'proxy_a','203.0.113.20/32');if(last===14)add(c,'residential','home','203.0.113.90/32');}
  }
  const intent=stage!=='reserve'&&process.env.SWITCHYARD_PERSONAL_PF_INTENT?JSON.parse(fs.readFileSync(process.env.SWITCHYARD_PERSONAL_PF_INTENT)):{schemaVersion:'switchyard.intent.v1',tenantId:'tenant-a',defaultAction:{kind:'block'},addressGroups:[],rules};
  for(const [name,value]of Object.entries(stage==='reserve'?{model,clients}:{model,intent,clients}))fs.writeFileSync(path.join(output,name+'.json'),JSON.stringify(value),{mode:0o600});
  const intentFile=stage==='reserve'?path.join(output,'temporary-lease-probe.json'):path.join(output,'intent.json');
  if(stage==='reserve')fs.writeFileSync(intentFile,JSON.stringify(intent),{mode:0o600,flag:'wx'});
  let draft;
  try {
    draft=JSON.parse(execFileSync(path.join(lab,'media/switchyard-linux'),['compile-opnsense-policy','--tenant','tenant-a','--model',path.join(output,'model.json'),'--intent',intentFile],{encoding:'utf8',maxBuffer:4<<20}));
  } finally { if(stage==='reserve')fs.unlinkSync(intentFile); }
  const raw=Buffer.from(JSON.stringify(draft.program));
  if(stage==='reserve'){
   await control({action:'upload',path:'/tmp/switchyard-neutral-lease.json',base64:raw.toString('base64')});
   await command('/tmp/switchyard node-opnsense-policy --program /tmp/switchyard-neutral-lease.json --register && rm /tmp/switchyard-neutral-lease.json');
   console.log('Reserved a disabled PF lease; no policy or compiler input was submitted.');
   return;
  }
  fs.writeFileSync(path.join(output,'program.json'),raw,{mode:0o600});fs.writeFileSync(path.join(lab,'media/opnsense-policy-program.json'),raw,{mode:0o600});
  console.log('Compiled company policy:',sources.length,'clients,',exits.length,'exits,',draft.program.rules.length,'native rules.');
 }
 if(stage==='prepare'){
  await command('fetch -q -o /tmp/opnsense-policy-program.json http://10.0.2.2:18080/opnsense-policy-program.json && /tmp/switchyard node-opnsense-policy --program /tmp/opnsense-policy-program.json --register && /tmp/switchyard node-opnsense-policy --program /tmp/opnsense-policy-program.json > /conf/switchyard/personal/opnsense-policy-prepared.json');
  console.log('Native model, syntax, scope and path preparation passed; no client policy activated.');
 }else if(stage!=='build')throw Error('Use build, prepare or reserve');
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
