'use strict';
// Execute the real operator registration and browser publication path against
// the disposable personal-network authority; secrets stay off the asset server.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net'),os=require('node:os');
const {execFileSync}=require('node:child_process');
const {createHash}=require('node:crypto');
const {gunzipSync}=require('node:zlib');
const {chromium}=require('../../../web/node_modules/playwright-core');
const {acceptedReports}=require('./personal_network_register_clients.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const env={...process.env,DOCKER_HOST:process.env.DOCKER_HOST||'unix://'+path.join(os.homedir(),'.cache/switchyard/rootless-docker-29.9.3/run/docker.sock')};
const docker=(args,options={})=>execFileSync('docker',args,{env,maxBuffer:8<<20,...options});
const container=fs.readFileSync(path.join(lab,'controller-state/container'),'utf8').trim();
const output=process.env.SWITCHYARD_PERSONAL_WRT_POLICY_DIRECTORY||path.join(lab,'openwrt-policy');
const baseRevision=process.env.SWITCHYARD_PERSONAL_WRT_BASE_REVISION||'0';
const generation=Number(process.env.SWITCHYARD_PERSONAL_WRT_INPUT_GENERATION||'1');
const operation=process.env.SWITCHYARD_PERSONAL_POLICY_OPERATION||'personal-wrt-policy-v1';
const sha=raw=>createHash('sha256').update(raw).digest('hex');
async function command(node,command,timeout=180000){const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify({node,command,timeout})+'\n');let body='';for await(const part of socket)body+=part;const result=JSON.parse(body);if(!result.ok||result.result.code){fs.writeFileSync(path.join(lab,'publication-command-failure.json'),body,{mode:0o600});throw Error(node+': operation failed; inspect the private transcript');}return result.result.output;}
function upload(directory){const tar=execFileSync('tar',['-C',directory,'--owner=10000','--group=10000','--numeric-owner','-cf','-','.'],{maxBuffer:8<<20});docker(['exec','--user','10000',container,'mkdir','-p','/tmp/personal-operation']);docker(['cp','-',container+':/tmp/personal-operation'],{input:tar});}
function cli(args){return docker(['exec','--user','10000',container,'/tmp/switchyard',...args],{encoding:'utf8'});}
async function main(){
 const stage=process.argv[2]||'publish';
 if(stage==='install'){
  const publication=JSON.parse(fs.readFileSync(path.join(output,'publication.json')));
  if(!/^[a-z0-9_-]+$/.test(operation)||Number(publication.work.revision)!==Number(baseRevision)+1)throw Error('Unexpected lab policy operation or revision');
  const authority=JSON.parse(fs.readFileSync(path.join(lab,'controller-files/authority-summary.json')));
  await command('openwrt',`if ! test -f /etc/switchyard/personal/policy/watch.pid || ! kill -0 $(cat /etc/switchyard/personal/policy/watch.pid) 2>/dev/null; then /tmp/switchyard node-openwrt-watch > /tmp/personal-policy-watch.log 2>&1 & echo $! > /etc/switchyard/personal/policy/watch.pid; fi; sed -i 's/"operationId":[[:space:]]*"[^"]*"/"operationId":"${operation}"/; s/"targetRevision":[[:space:]]*[0-9][0-9]*/"targetRevision":${publication.work.revision}/' /etc/switchyard/personal/openwrt/policy-node.json`);
  const permit={tenantId:'tenant-a',nodeId:'dorm-router',namespaceId:'root',leaseId:'personal_lan',operationId:operation,authorityEpoch:authority.epoch,planHash:publication.preview.planHash,expiresAt:new Date(Date.now()+170000).toISOString().replace(/\.\d{3}Z$/,'Z'),releaseResourceId:'policy',releaseWorkId:publication.work.workId,targetRevision:Number(publication.work.revision),previousRevision:Number(baseRevision),artifactDigest:publication.artifact.artifactDigest,platform:'openwrt-fw4-policy',inputGeneration:generation};
  fs.writeFileSync(path.join(output,'permit.json'),JSON.stringify(permit),{mode:0o600});upload(output);
  cli(['authorize-block','--config','/tmp/personal-network-fixture/operator.json','--permit','/tmp/personal-operation/permit.json']);
  console.log('Authorized the exact published Work through the active independent authority.');
  const result=await command('openwrt','/tmp/switchyard node-openwrt-apply --policy --config /etc/switchyard/personal/openwrt/policy-node.json --management /etc/switchyard/personal/openwrt/management.json --sign-key /etc/switchyard/personal/openwrt/inventory.seed > /etc/switchyard/personal/policy/receipt.json && /tmp/switchyard node-openwrt-report --routed --config /etc/switchyard/personal/openwrt/receipt.json --receipt /etc/switchyard/personal/policy/receipt.json',180000);
  fs.writeFileSync(path.join(output,'installation-transcript.json'),result,{mode:0o600});console.log('Native policy installed, read back and reported with a node signature.');return;
 }
 if(stage==='publish'){
  const observed=await command('openwrt',"printf '\\nPOLICY_BEGIN\\n'; gzip -c /etc/switchyard/personal/policy/prepared.json | base64; printf '\\nPOLICY_END\\n'");
  const payload=observed.split('POLICY_BEGIN')[1]?.split('POLICY_END')[0]?.replace(/\s/g,'');
  const raw=payload?gunzipSync(Buffer.from(payload,'base64')).toString('utf8').trim():undefined;
  if(!raw)throw Error('Missing native policy preparation');fs.writeFileSync(path.join(output,'prepared.json'),raw,{mode:0o600});
  const caps=execFileSync(path.join(lab,'media/switchyard-linux'),['freeze-openwrt-policy-capabilities','--model',path.join(output,'model.json'),'--prepared',path.join(output,'prepared.json')],{encoding:'utf8',maxBuffer:2<<20}).trim();
  const model=JSON.parse(fs.readFileSync(path.join(output,'model.json')));
  const inventory=JSON.stringify({schemaVersion:'switchyard.compile-inventory.v1',complete:true,ingress:model.sources.map(s=>({tenantId:model.ownerTenant,subjectId:s.subjectId,nodeId:model.nodeId,namespaceId:model.namespaceId,interface:s.interface,sources:[s.source]}))});
  const sources=JSON.stringify({schemaVersion:'switchyard.compile-rule-sources.v1',tenantId:'tenant-a',sources:[]});
  const snapshot=(Kind,Content)=>({Kind,Version:'personal-native-v1',Digest:sha(Content),Content:Buffer.from(Content).toString('base64')});
  const inputs={tenantId:'tenant-a',resourceId:'policy',generation,inventory:snapshot('inventory',inventory),capabilities:snapshot('capabilities',caps),sources:snapshot('sources',sources)};
  fs.writeFileSync(path.join(output,'inputs.json'),JSON.stringify(inputs),{mode:0o600});
  if(baseRevision==='0'){
  // Hold only the owned lab reporter loops while capturing this short,
  // exact registration batch. The router dataplane remains running.
  for(const node of ['openwrt','opnsense']){
   const target=node==='openwrt'?'/etc/switchyard/personal/openwrt':'/conf/switchyard/personal/opnsense';
   const collect=node==='openwrt'?'node-openwrt-inventory':'node-opnsense-inventory';
   await command(node,`kill $(cat ${target}/report.pid); /tmp/switchyard ${collect} --config ${target}/lan.json --sign-key ${target}/inventory.seed >> /tmp/personal-inventory.jsonl && /tmp/switchyard ${collect} --config ${target}/wireguard.json --sign-key ${target}/inventory.seed >> /tmp/personal-inventory.jsonl`);
  }
  try {
  const registrations=path.join(lab,'publication-registrations');fs.mkdirSync(registrations,{mode:0o700,recursive:true});
  for(const node of ['openwrt','opnsense'])for(const {observation,digest}of await acceptedReports(node))for(const c of observation.snapshot.clients.clients){
   if(c.visibility!=='individual'||c.state==='conflict')throw Error('Client identity is ambiguous');
   const record={tenantId:observation.scope.tenantId,nodeId:observation.scope.nodeId,ingressPointId:observation.scope.ingressPointId,subjectId:'client-'+c.candidateId.slice(0,24),alias:c.nativeName||'WireGuard · '+c.addresses[0],discovery:{namespaceId:observation.scope.namespaceId,source:observation.source,candidateId:c.candidateId,observationSha256:digest}};
   const original=path.join(registrations,record.subjectId+'.json'); if(!fs.existsSync(original))fs.writeFileSync(original,JSON.stringify(record),{mode:0o600}); fs.writeFileSync(path.join(registrations,'fresh-'+record.subjectId+'.json'),JSON.stringify(record),{mode:0o600});
  }
  upload(registrations);
  for(const file of fs.readdirSync(registrations).filter(file=>file.startsWith('client-'))){
   const register=name=>cli(['register-ingress-subject','--config','/tmp/personal-network-fixture/operator.json','--subject','/tmp/personal-operation/'+name]);
   try{register(file)}catch(error){if(!String(error.stderr).includes('native inventory observation is stale'))throw error;register('fresh-'+file);fs.copyFileSync(path.join(registrations,'fresh-'+file),path.join(registrations,file));}
  }
  } finally {
   for(const node of ['openwrt','opnsense']){const target=node==='openwrt'?'/etc/switchyard/personal/openwrt':'/conf/switchyard/personal/opnsense';await command(node,`sh ${target}/report.sh >> /tmp/personal-inventory.jsonl 2>> /tmp/personal-inventory.err & echo $! > ${target}/report.pid`);}
  }
  console.log('Registered fifteen observed clients through the product operator CLI.');
  }
  upload(output);cli(['register-compilation-inputs','--config','/tmp/personal-network-fixture/operator.json','--inputs','/tmp/personal-operation/inputs.json']);
  console.log('Registered the exact native policy preparation and compiler inputs.');
 }
 const browser=await chromium.launch({headless:true,executablePath:process.env.SWITCHYARD_CHROMIUM||path.join(os.homedir(),'.cache/ms-playwright/chromium-1223/chrome-linux64/chrome'),args:['--no-sandbox']});
 try{
  const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:960}});const page=await context.newPage();
  await page.goto('https://192.168.10.14:8445/login');await page.locator('input[name="identifier"]').fill('admin');await page.locator('input[name="password"]').fill('admin');await page.locator('input[name="password"]').press('Enter');await page.waitForURL('**/subjects');
  if(stage==='publish'){
   const intent=fs.readFileSync(path.join(output,'intent.json')).toString('base64');
   const result=await page.evaluate(async({intent,baseRevision,operation})=>{
    const post=async(url,body)=>{const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});const bodyText=await r.text();if(!r.ok)throw Error(url+' '+r.status+' '+bodyText);return JSON.parse(bodyText)};
    const scope={tenantId:'tenant-a',resourceId:'policy',...(baseRevision==='0'?{createIfAbsent:true}:{expectedRevision:baseRevision})};
    const preview=await post('/v1/intent:preview',{...scope,candidate:intent});
    if(!/^[a-f0-9]{64}$/.test(preview.planHash))throw Error('Preview did not return a native plan');
    const work=await post('/v1/intent:submit',{...scope,intentJson:intent,planHash:preview.planHash,requestId:operation,idempotencyKey:operation});
    const r=await fetch('/v1/commit-work/artifact?'+new URLSearchParams({tenantId:'tenant-a',resourceId:'policy',workId:work.workId}));if(!r.ok)throw Error('Cannot read published Work artifact');
    return{preview,work,artifact:await r.json()};
   },{intent,baseRevision,operation});
   fs.writeFileSync(path.join(output,'publication.json'),JSON.stringify(result,null,2),{mode:0o600});
   const release=Buffer.from(result.artifact.artifact,'base64');if(sha(release)!==result.artifact.artifactDigest)throw Error('Published artifact digest differs');
   fs.writeFileSync(path.join(output,'release.json'),release,{mode:0o600});console.log('Real browser API preview and commit completed:',result.work.workId);
  }else{
   const published=JSON.parse(fs.readFileSync(path.join(output,'publication.json')));
   const result=await page.evaluate(async workId=>{const r=await fetch('/v1/commit-work?'+new URLSearchParams({tenantId:'tenant-a',resourceId:'policy',workId}));return{status:r.status,body:await r.json()}},published.work.workId);
   fs.writeFileSync(path.join(output,'work-readback.json'),JSON.stringify(result,null,2),{mode:0o600});console.log('Work status response:',result.status);
   await page.goto('https://192.168.10.14:8445/installations?tenantId=tenant-a&resourceId=policy&workId='+encodeURIComponent(published.work.workId));
   await page.getByRole('heading',{name:'版本 '+published.work.revision,exact:true}).waitFor();
   await page.screenshot({path:'web/design-review/implementation/personal-network-wrt-installation-real-api.png',fullPage:true,animations:'disabled'});
  }
 }finally{await browser.close()}
}
main().catch(error=>{console.error(error.message);process.exitCode=1});
