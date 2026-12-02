'use strict';
// Build policy drafts from accepted client observations and the actual native
// fw4/namespace anchor. No successful installation is simulated by this tool.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net');
const {execFileSync}=require('node:child_process');
const {acceptedReports}=require('./personal_network_register_clients.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const assetPort=Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT||18080);
if(!Number.isInteger(assetPort)||assetPort<1024||assetPort>65535)throw Error('Invalid isolated asset port');
async function command(node,command,timeout=180000){
  const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify({node,command:command.replaceAll('http://10.0.2.2:18080','http://10.0.2.2:'+assetPort),timeout})+'\n');
  let body='';for await(const part of socket)body+=part;const result=JSON.parse(body);if(!result.ok||result.result.code){fs.writeFileSync(path.join(lab,'policy-command-failure.json'),body,{mode:0o600});throw Error(node+': policy preparation failed; inspect the protected transcript');}return result.result;
}
async function main(){
  const output=process.env.SWITCHYARD_PERSONAL_WRT_POLICY_DIRECTORY||path.join(lab,'openwrt-policy');fs.mkdirSync(output,{mode:0o700,recursive:true});
  const observed=await command('openwrt','/tmp/personallab namespace; /tmp/switchyard node-openwrt-inspect --policy-anchor /etc/switchyard/personal/policy/lease.json');
  const device=/"device":([0-9]+)/.exec(observed.output)?.[1],inode=/"inode":([0-9]+)/.exec(observed.output)?.[1];
  const anchor=observed.output.split(/\r?\n/).filter(line=>line.startsWith('{')).map(line=>{try{return JSON.parse(line)}catch{return null}}).find(value=>value?.forward);
  if(!device||!inode||!anchor)throw Error('A real native anchor and namespace are required');
  const native=anchor.forward.native;
  const exits=[['direct','wan','192.0.2.1'],['proxy_a','tun0','172.19.0.2'],['proxy_b','tun1','172.19.0.6'],['home','tun2','172.19.0.10']].map(([id,network,gateway],i)=>{
    const iface=native.interfaces.find(row=>row.interface===network);if(!iface?.up||!iface.l3_device)throw Error('Native egress is not available: '+network);
    return{id,network,gateway,interface:iface.l3_device,leaseId:'policy_'+id,mark:(i+1)*0x01000000,mask:0xff000000,table:10001+i,lookupPriority:80+i*2,terminalPriority:81+i*2,maxPacketBytes:1380};
  });
  const sources=[],subjects=[];
  for(const {observation} of await acceptedReports('openwrt'))for(const candidate of observation.snapshot.clients.clients){
    const identity=observation.snapshot.interfaces.find(row=>row.interfaceId===candidate.interfaceId);
    const iface=native.interfaces.find(row=>row.interface===identity?.nativeName);
    if(!iface?.up||candidate.visibility!=='individual'||candidate.state==='conflict'||candidate.addresses.length!==1)throw Error('The native client identity is ambiguous');
    const subjectId='client-'+candidate.candidateId.slice(0,24);
    sources.push({subjectId,interface:iface.l3_device,source:candidate.addresses[0]});
    subjects.push({subjectId,address:candidate.addresses[0],kind:candidate.kind,network:identity.nativeName,alias:candidate.nativeName||candidate.addresses[0]});
  }
  if(sources.length!==8)throw Error('The real OpenWrt eight-client census is incomplete');
  sources.sort((a,b)=>a.source.localeCompare(b.source));
  const model={nodeId:'dorm-router',namespaceId:'root',ownerTenant:'tenant-a',distribution:native.distribution||'OpenWrt',systemVersion:native.version,target:native.target,
    nftVersion:anchor.nftVersion,lease:{leaseId:'personal_lan',networkInterface:'lan'},forwardingBaseSha256:anchor.forward.activeChainSha256,classifierBaseSha256:anchor.classifierSha256,
    sources,egresses:exits.map(({network,...egress})=>egress),scope:{schemaVersion:"switchyard.linux-block-scope.v1",internetDestinations:["0.0.0.0/0"],internalDestinations:["10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"],managementDestinations:anchor.localDestinations||[]}};
  if(process.argv[2]==='reserve'){
    const leases=[];
    for(const [network,prefix] of [['lan','10.64.10.0/24'],['wg_clients','10.66.10.0/24']]){
      const iface=native.interfaces.find(row=>row.interface===network);
      const subject=subjects.find(row=>row.network===network);
      if(!iface?.up||!iface.l3_device||!subject)throw Error('Missing ingress lease evidence: '+network);
      for(const egress of exits)leases.push({ingressNetwork:network,path:{forward:model.lease,egressNetwork:egress.network,
        ipv4:{lookup:`swy_policy_${egress.id}_lookup`,terminal:`swy_policy_${egress.id}_terminal`,route:`swy_policy_${egress.id}_route`},
        native:{namespaceDevice:0,namespaceInode:0,ingress:iface.l3_device,egress:egress.interface,mark:egress.mark,mask:egress.mask,
          table:egress.table,lookupPriority:egress.lookupPriority,terminalPriority:egress.terminalPriority,
          packets:[{source:subject.address.split('/')[0],destination:'203.0.113.10',gateway:egress.gateway}]},reply:{ipv4:prefix}}});
    }
    for(const [name,value] of Object.entries({model,leases}))fs.writeFileSync(path.join(output,name+'.json'),JSON.stringify(value),{mode:0o600});
    console.log('Read only the reserved OpenWrt ingress and egress leases:',leases.length);
    return;
  }
  const rules=[];
  const add=(client,label,egress,destination)=>rules.push({id:label+'-'+client.subjectId,order:(rules.length+1)*10,match:{sources:[client.address],...(destination?{destinations:[destination]}:{})},action:{kind:'route',egress}});
  for(const client of subjects){
    const last=Number(client.address.split('/')[0].split('.').at(-1));
    if(client.kind==='lan'&&last===11)add(client,'domestic-only','direct','203.0.113.10/32');
    else if(client.kind==='lan'&&last===12)add(client,'global-proxy-a','proxy_a');
    else if(client.kind==='lan'&&last===15||client.kind==='wireguard'&&last===11)add(client,'global-proxy-b','proxy_b');
    else if(client.kind==='wireguard'&&last===13)add(client,'global-residential','home');
    else{
      add(client,'domestic','direct','203.0.113.10/32');add(client,'foreign','proxy_a','203.0.113.20/32');
      if(client.kind==='lan'&&last===14)add(client,'residential','home','203.0.113.90/32');
    }
  }
  const intent=process.env.SWITCHYARD_PERSONAL_WRT_INTENT?JSON.parse(fs.readFileSync(process.env.SWITCHYARD_PERSONAL_WRT_INTENT)):{schemaVersion:'switchyard.intent.v1',tenantId:'tenant-a',defaultAction:{kind:'block'},addressGroups:[],rules};
  for(const [name,value]of Object.entries({model,intent,subjects}))fs.writeFileSync(path.join(output,name+'.json'),JSON.stringify(value),{mode:0o600});
  const raw=execFileSync(path.join(lab,'media/switchyard-linux'),['compile-openwrt-policy','--tenant','tenant-a','--model',path.join(output,'model.json'),'--intent',path.join(output,'intent.json')],{encoding:'utf8',maxBuffer:4<<20});
  const draft=JSON.parse(raw),program=draft.program;
  const paths=program.routing.routes.map(route=>{
    const egress=exits.find(value=>value.id===route.egressId),client=subjects.find(value=>value.subjectId===route.subjectId);
    const packet={source:route.source,destination:route.destination,gateway:route.gateway,...(route.destinationLast?{destinationLast:route.destinationLast}:{})};
    return{ingressNetwork:client.network,path:{forward:program.lease,egressNetwork:egress.network,ipv4:{lookup:'swy_policy_'+egress.id+'_lookup',terminal:'swy_policy_'+egress.id+'_terminal',route:'swy_policy_'+egress.id+'_route'},
      native:{namespaceDevice:1,namespaceInode:1,ingress:route.ingress,egress:route.egress,mark:route.mark,mask:route.mask,table:route.table,lookupPriority:route.lookupPriority,terminalPriority:route.terminalPriority,packets:[packet]},
      reply:{ipv4:client.kind==='wireguard'?'10.66.10.0/24':'10.64.10.0/24'}}};
  });
  const candidate=JSON.stringify({namespaceDevice:1,namespaceInode:1,program,paths}).replaceAll('"namespaceDevice":1',`"namespaceDevice":${device}`).replaceAll('"namespaceInode":1',`"namespaceInode":${inode}`);
  fs.writeFileSync(path.join(output,'draft.json'),raw,{mode:0o600});fs.writeFileSync(path.join(lab,'media/openwrt-policy-candidate.json'),candidate,{mode:0o600});
  fs.writeFileSync(path.join(output,'candidate.json'),candidate,{mode:0o600});
  console.log('Compiled native policy draft:',sources.length,'clients,',exits.length,'egresses,',program.routing.routes.length,'resolved route classes');
  const result=await command('openwrt','wget -q -O /tmp/openwrt-policy-candidate.json http://10.0.2.2:18080/openwrt-policy-candidate.json && /tmp/switchyard node-openwrt-prepare --policy /tmp/openwrt-policy-candidate.json > /etc/switchyard/personal/policy/prepared.json');
  fs.writeFileSync(path.join(output,'preparation-transcript.json'),JSON.stringify(result),{mode:0o600});
  console.log('Real native fw4 and routing preparation passed. No client policy has been installed.');
}
main().catch(error=>{console.error(error.message);process.exitCode=1});
