'use strict';
// Real operator registration, browser publication and native installation in
// the disposable personal-network lab. Authority material never enters media/.
const fs=require('node:fs'),path=require('node:path'),net=require('node:net'),os=require('node:os');
const {execFileSync}=require('node:child_process'),{createHash}=require('node:crypto'),{gunzipSync}=require('node:zlib');
const {chromium}=require('../../../web/node_modules/playwright-core');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171',output=process.env.SWITCHYARD_PERSONAL_PF_POLICY_DIRECTORY||path.join(lab,'opnsense-policy');
const env={...process.env,DOCKER_HOST:process.env.DOCKER_HOST||'unix://'+path.join(os.homedir(),'.cache/switchyard/rootless-docker-29.9.3/run/docker.sock')};
const container=fs.readFileSync(path.join(lab,'controller-state/container'),'utf8').trim();
const docker=(args,options={})=>execFileSync('docker',args,{env,maxBuffer:16<<20,...options});
const cli=args=>docker(['exec','--user','10000',container,'/tmp/switchyard',...args],{encoding:'utf8'});
const sha=raw=>createHash('sha256').update(raw).digest('hex');
const resource='company-policy',operation=process.env.SWITCHYARD_PERSONAL_PF_OPERATION||'personal-pf-policy-v1';
const generation=Number(process.env.SWITCHYARD_PERSONAL_PF_INPUT_GENERATION||'1');
const baseRevision=process.env.SWITCHYARD_PERSONAL_PF_BASE_REVISION||'0';
const installedRevision=Number(process.env.SWITCHYARD_PERSONAL_PF_INSTALLED_REVISION||'0');
const nodeFence=Number(process.env.SWITCHYARD_PERSONAL_PF_NODE_FENCE||'1');
function save(name,value){fs.writeFileSync(path.join(output,name),typeof value==='string'?value:JSON.stringify(value),{mode:0o600});}
function upload(){const tar=execFileSync('tar',['-C',output,'--owner=10000','--group=10000','--numeric-owner','-cf','-','.'],{maxBuffer:16<<20});docker(['exec','--user','10000',container,'mkdir','-p','/tmp/company-operation']);docker(['cp','-',container+':/tmp/company-operation'],{input:tar});}
async function command(command,timeout=240000){const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify({node:'opnsense',command,timeout})+'\n');let body='';for await(const part of socket)body+=part;const r=JSON.parse(body);save('last-native-command.json',body);if(!r.ok||r.result.code)throw Error('Native company operation failed; inspect private last-native-command.json');return r.result.output;}
async function browserRun(stage){
 const browser=await chromium.launch({headless:true,executablePath:process.env.SWITCHYARD_CHROMIUM||path.join(os.homedir(),'.cache/ms-playwright/chromium-1223/chrome-linux64/chrome'),args:['--no-sandbox']});
 try{const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:960}}),page=await context.newPage();
  await page.goto('https://192.168.10.14:8445/login');await page.locator('input[name="identifier"]').fill('admin');await page.locator('input[name="password"]').fill('admin');await page.locator('input[name="password"]').press('Enter');await page.waitForURL('**/subjects');
  if(stage==='publish'){
   if(fs.existsSync(path.join(output,'publication.json')))throw Error('Publication exists; use verify/install instead of creating another Work');
   const intent=fs.readFileSync(path.join(output,'intent.json')).toString('base64');
   const result=await page.evaluate(async({intent,resource,operation,baseRevision})=>{
    const post=async(url,body)=>{const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}),raw=await r.text();if(!r.ok)throw Error(url+' '+r.status+' '+raw);return JSON.parse(raw)};
    const scope={tenantId:'tenant-a',resourceId:resource,...(baseRevision==='0'?{createIfAbsent:true}:{expectedRevision:baseRevision})};
    const preview=await post('/v1/intent:preview',{...scope,candidate:intent});
    if(!/^[a-f0-9]{64}$/.test(preview.planHash))throw Error('Missing compiled plan');
    const work=await post('/v1/intent:submit',{...scope,intentJson:intent,planHash:preview.planHash,requestId:operation,idempotencyKey:operation});
    const r=await fetch('/v1/commit-work/artifact?'+new URLSearchParams({tenantId:'tenant-a',resourceId:resource,workId:work.workId}));if(!r.ok)throw Error('Published artifact unavailable');return{preview,work,artifact:await r.json()};
   },{intent,resource,operation,baseRevision});
   save('publication.json',result);const release=Buffer.from(result.artifact.artifact,'base64');if(sha(release)!==result.artifact.artifactDigest)throw Error('Artifact digest differs');save('release.json',release.toString());console.log('Real browser preview and submit:',result.work.workId);
  }else{
   const publication=JSON.parse(fs.readFileSync(path.join(output,'publication.json')));
   const result=await page.evaluate(async({resource,workId})=>{const r=await fetch('/v1/commit-work?'+new URLSearchParams({tenantId:'tenant-a',resourceId:resource,workId}));return{status:r.status,body:await r.json()}},{resource,workId:publication.work.workId});save('work-readback.json',result);console.log('Company Work:',JSON.stringify(result));
   await page.goto('https://192.168.10.14:8445/installations?tenantId=tenant-a&resourceId='+resource+'&workId='+encodeURIComponent(publication.work.workId));await page.getByRole('heading',{name:'版本 '+publication.work.revision,exact:true}).waitFor();await page.screenshot({path:'web/design-review/implementation/personal-network-pf-installation-real-api.png',fullPage:true,animations:'disabled'});
  }
 }finally{await browser.close()}
}
async function main(){
 const stage=process.argv[2]||'publish';fs.mkdirSync(output,{recursive:true,mode:0o700});
 if(stage==='register'){
  const observed=await command("printf '\\nPOLICY_BEGIN\\n'; gzip -c /conf/switchyard/personal/opnsense-policy-prepared.json | base64; printf '\\nPOLICY_END\\n'");
  const payload=observed.split('POLICY_BEGIN')[1]?.split('POLICY_END')[0]?.replace(/\s/g,'');if(!payload)throw Error('No native preparation');
  save('prepared.json',gunzipSync(Buffer.from(payload,'base64')).toString('utf8').trim());
  const caps=execFileSync(path.join(lab,'media/switchyard-linux'),['freeze-opnsense-policy-capabilities','--prepared',path.join(output,'prepared.json')],{encoding:'utf8',maxBuffer:4<<20}).trim();
  const model=JSON.parse(fs.readFileSync(path.join(output,'model.json')));
  const inventory=JSON.stringify({schemaVersion:'switchyard.compile-inventory.v1',complete:true,ingress:model.sources.map(s=>({tenantId:model.tenantId,subjectId:s.subjectId,nodeId:model.nodeId,namespaceId:model.namespaceId,interface:s.device,sources:[s.source]}))});
  const sources=JSON.stringify({schemaVersion:'switchyard.compile-rule-sources.v1',tenantId:'tenant-a',sources:[]});
  const snapshot=(Kind,Content)=>({Kind,Version:'personal-pf-native-v1',Digest:sha(Content),Content:Buffer.from(Content).toString('base64')});
  save('inputs.json',{tenantId:'tenant-a',resourceId:resource,generation,inventory:snapshot('inventory',inventory),capabilities:snapshot('capabilities',caps),sources:snapshot('sources',sources)});upload();cli(['register-compilation-inputs','--config','/tmp/personal-network-fixture/operator.json','--inputs','/tmp/company-operation/inputs.json']);console.log('Registered frozen company native inputs:',Buffer.byteLength(caps),'capability bytes');return;
 }
 if(stage==='install'){
  const publication=JSON.parse(fs.readFileSync(path.join(output,'publication.json'))),model=JSON.parse(fs.readFileSync(path.join(output,'model.json')));
  const summary=JSON.parse(fs.readFileSync(path.join(lab,'controller-files/authority-summary.json')));
  save('permit.json',{tenantId:model.tenantId,nodeId:model.nodeId,namespaceId:model.namespaceId,operationId:operation,authorityEpoch:summary.epoch,authorityGeneration:1,nodeFence,releaseResourceId:resource,releaseWorkId:publication.work.workId,targetRevision:Number(publication.work.revision),expectedCurrentRevision:installedRevision,inputGeneration:generation,planHash:publication.preview.planHash,artifactDigest:publication.artifact.artifactDigest,expiresAt:new Date(Date.now()+170000).toISOString().replace(/\.\d{3}Z$/,'Z'),leases:[{uuid:model.lease.anchorUuid,lease:model.lease.id}]});
  // Preserve uint64 authority IDs byte for byte by extracting the original JSON
  // value rather than parsing and serializing it through JavaScript numbers.
  const original=fs.readFileSync(path.join(lab,'controller-files/opnsense/lan.json'),'utf8');
  const rootStart=original.indexOf('"authority"'),start=original.indexOf('{',rootStart);let depth=0,quoted=false,escaped=false,end=-1;
  for(let i=start;i<original.length;i++){const c=original[i];if(quoted){if(escaped)escaped=false;else if(c==='\\')escaped=true;else if(c==='"')quoted=false;continue}if(c==='"')quoted=true;else if(c==='{')depth++;else if(c==='}'&&!--depth){end=i+1;break}}
  if(rootStart<0||start<0||end<0)throw Error('Cannot preserve original node authority');
  const request={tenantId:model.tenantId,nodeId:model.nodeId,namespaceId:model.namespaceId,operationId:operation,nodeFence,expectedCurrentRevision:installedRevision,leases:[{uuid:model.lease.anchorUuid,lease:model.lease.id}]};
  save('policy-node.json','{"authority":'+original.slice(start,end)+',"request":'+JSON.stringify(request)+'}');
  const management=JSON.parse(fs.readFileSync(path.join(lab,'controller-files/openwrt/management.json')));management.device='vtnet0';delete management.networkInterface;save('management.json',management);
  upload();const files=execFileSync('tar',['-C',output,'-czf','-','policy-node.json','management.json'],{maxBuffer:1<<20}).toString('base64');
  const encoded=Buffer.from(`umask 077; printf %s '${files}' | base64 -d | tar -xzf - -C /conf/switchyard/personal/opnsense`).toString('base64');
  await command(`printf %s '${encoded}' | base64 -d | sh`);
  await command('if ! test -f /conf/switchyard/personal/opnsense/watch.pid || ! kill -0 $(cat /conf/switchyard/personal/opnsense/watch.pid) 2>/dev/null; then /tmp/switchyard node-opnsense-watch > /tmp/personal-policy-watch.log 2>&1 & echo $! > /conf/switchyard/personal/opnsense/watch.pid; fi');
  cli(['authorize-opnsense','--config','/tmp/personal-network-fixture/operator.json','--permit','/tmp/company-operation/permit.json']);
  await command('/tmp/switchyard node-opnsense-apply --config /conf/switchyard/personal/opnsense/policy-node.json --management /conf/switchyard/personal/opnsense/management.json --sign-key /conf/switchyard/personal/opnsense/inventory.seed > /conf/switchyard/personal/opnsense/policy-receipt.json && /tmp/switchyard node-opnsense-report --config /conf/switchyard/personal/opnsense/receipt.json --receipt /conf/switchyard/personal/opnsense/policy-receipt.json');
  console.log('Company native policy installed, read back and reported with a node signature.');return;
 }
 if(!['publish','verify'].includes(stage))throw Error('Use register, publish, install or verify');await browserRun(stage);
}
main().catch(error=>{console.error(error.message);process.exitCode=1});
