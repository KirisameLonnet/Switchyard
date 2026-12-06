'use strict';
const { chooseReadyOption, readyDirectory, resourceDirectory, roleDirectory } = require('./acceptance-selection.cjs');
const {waitForLogin,waitForInterfaceDirectory}=require('./official-login.cjs');
const snapshotRouteState=require('./snapshot-route-state.cjs');
const assert = require('node:assert/strict');
const {createHash, X509Certificate}=require('node:crypto');
const fs=require('node:fs'),net=require('node:net'),path=require('node:path');
const {setTimeout:delay}=require('node:timers/promises');
const {chromium}=require(process.env.SWY_PLAYWRIGHT);
const lab=process.env.SWITCHYARD_PERSONAL_LAB,origin='https://192.168.10.14:8445',tenantId='tenant-a';
const recheckOnly=process.env.SWY_RECHECK_HOME_ONLY==='1';
const state={startedAt:new Date().toISOString(),stages:[],paths:[],works:[],packets:[]};
const save=()=>fs.writeFileSync(path.join(lab,recheckOnly?'browser-home-recheck.json':'browser-home.json'),JSON.stringify(state,null,2)+'\n',{mode:0o600});
const roster=JSON.parse(fs.readFileSync(path.join(lab,'browser-progress.json'))).nodes;
function command(node,script){
  return new Promise((resolve,reject)=>{
    const socket=net.createConnection(path.join(lab,'control.sock'));
    let data='';
    socket.on('error',reject);
    socket.on('connect',()=>socket.write(JSON.stringify({node,command:script,timeout:35000})+'\n'));
    socket.on('data',chunk=>data+=chunk);
    socket.on('end',()=>{try{const response=JSON.parse(data);if(!response.ok)throw Error(response.error);resolve(response.result)}catch(err){reject(err)}});
  });
}
async function main() {
  const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
  const spki=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
  const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:[
    '--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--ignore-certificate-errors-spki-list='+spki
  ]});
  let stage='login',page;
  try {
    const context=await browser.newContext({viewport:{width:1440,height:900}});
    await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
    page=await context.newPage();
    page.setDefaultTimeout(22000);
    await waitForLogin(page,origin);
    await page.locator('input[name=identifier]').fill('admin');
    await page.locator('input[name=password]').fill('admin');
    await page.locator('input[name=password]').press('Enter');
    await page.waitForURL('**/subjects');
    await waitForInterfaceDirectory(page,roster);
    const btn=(label,within=page)=>within.getByRole('button',{name:label,exact:true});
    const shot=async(name)=>{
      const dir=process.env.SWY_OFFICIAL_SCREENSHOTS;
      if(!dir)return;
      await page.screenshot({path:path.join(dir,name+'.png'),animations:'disabled'});
      (state.screenshots??=[]).push(name+'.png');save();
    };
    async function reviewImage(name, take){
      try {await take()}
      catch(error){(state.screenshotFailures??=[]).push({name,reason:error.message.split('\n')[0]});save()}
    }
    const response=(uri,timeout=25000)=>page.waitForResponse(r=>new URL(r.url()).pathname===uri&&r.request().method()==='POST',{timeout});
    async function request(uri,payload={},method='GET'){
      const fetchEntry=()=>page.evaluate(async ({uri,payload,method})=>{
        const r=await fetch(method==='GET'?uri+'?'+new URLSearchParams(payload):uri,{
          method,cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(16000),
          ...(method==='POST'?{headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}:{})
        });
        return {status:r.status,body:await r.json().catch(()=>null)};
      },{uri,payload,method});
      let entry=await fetchEntry();
      if(method==='GET'&&entry.status===503&&['AUTHORIZATION_UNAVAILABLE','AUTHENTICATION_UNAVAILABLE'].includes(entry.body?.reason)){
        (state.readOnlyRetries??=[]).push({uri,status:503,reason:entry.body.reason,at:new Date().toISOString()});save();
        await delay(2000);
        entry=await fetchEntry();
        state.readOnlyRetries.at(-1).retriedHTTP=entry.status;save();
      }
      if(entry.status!==200){
        state.lastError={uri,status:entry.status,body:entry.body};save();
        const error=Error(uri+' '+entry.status+' '+JSON.stringify(entry.body));error.status=entry.status;throw error;
      }
      return entry.body;
    }
    const post=(uri,body)=>request(uri,body,'POST');
    const temporary=new Set(['TOPOLOGY_UNAVAILABLE','OUTCOME_UNKNOWN','AUTHENTICATION_UNAVAILABLE','AUTHORIZATION_UNAVAILABLE',
      'INTENT_UNAVAILABLE','PREVIEW_UNAVAILABLE','PREPARATION_UNAVAILABLE']);
    const retried=new Set();
    const unreachableRetries={};
    const preparedQueries=new Map();
    const stale=(http,body)=>http===412&&body?.metadata?.compileCode==='stale-input';
    function noteRetry(label,http,body,action){
      assert(!retried.has(label),'only one recovery in '+label);
      retried.add(label);
      (state.retries??=[]).push({label,at:new Date().toISOString(),http,reason:body?.reason,
        compileCode:body?.metadata?.compileCode,action});save();
    }
    function preparationStarted(label,verifiedUntil,action){
      (state.preparationStarts??=[]).push({label,at:new Date().toISOString(),verifiedUntil,action});save();
    }
    const catalog=(node,kind)=>request('/v1/inventory',{tenantId,nodeId:node.nodeId,kind:'INVENTORY_CATALOG_KIND_'+kind,pageSize:'100'});
    const clients=async node=>(await catalog(node,'CLIENTS')).items.map(x=>x.discoveredClient).filter(Boolean);
    const results=async(node,name)=>(await catalog(node,'INTERFACES')).items.map(x=>x.observedInterface).find(x=>x?.interface.nativeName===name);
    const ref=o=>({nodeId:o.nodeId,namespaceId:o.namespaceId,ingressPointId:o.ingressPointId,sourceKind:o.sourceKind,sourceKey:o.sourceKey});
    async function confirm(node,name){
      const identity=row=>row&&({
        id:row.interface.interfaceId, nativeConfigId:row.interface.nativeConfigId, freshness:row.freshness,
        observation:{bootId:row.observation.bootId,sha256:row.observation.observationSha256,observedAt:row.observation.observedAt,
          nativeVersion:row.observation.nativeVersion},
        identity:row.identityResolution.state, confirmation:row.identityResolution.confirmation&&{
          bootId:row.identityResolution.confirmation.bootId,revision:row.identityResolution.confirmation.revision,
          nativeConfigId:row.identityResolution.confirmation.nativeConfigId,observedAt:row.identityResolution.confirmation.observedAt,
        },
      });
      for(let i=0;i<2;i++){
        const row=await results(node,name);
        assert(row,'Missing interface '+name);
        const before={node:node.alias,interface:name,at:new Date().toISOString(),attempt:i+1,before:identity(row)};
        (state.interfaceConfirmations??=[]).push(before);save();
        if(row.identityResolution.state==='INVENTORY_IDENTITY_STATE_CONFIRMED')return row;
        const expectedRevision=row.identityResolution?.confirmation?.revision||'0';
        before.expectedRevision=expectedRevision;
        try{
          await post('/v1/inventory/interface:confirm',{tenantId,...ref(row.observation),interfaceId:row.interface.interfaceId,
            expectedRevision,observationSha256:row.observation.observationSha256,operationId:crypto.randomUUID()});
          before.result={status:200};
          const after=await results(node,name);
          before.after=identity(after);save();
          return after;
        }catch(e){
          before.result=state.lastError;save();
          before.after=identity(await results(node,name).catch(()=>undefined));save();
          if(e.status!==409||before.result?.body?.reason!=='INVENTORY_CHANGED'||i)throw e;
        }
      }
    }
    const company=roster.find(x=>x.alias==='company-router'),dorm=roster.find(x=>x.alias==='dorm-router');
    for(const [node,names] of [[company,['vtnet2','wg0','wg1']], [dorm,['lan','wg_site','tun2']]]){
      for(const name of names){stage='confirm '+node.alias+'/'+name;await confirm(node,name)}
    }
    const originClient=(await clients(company)).find(x=>x.candidate.addresses.includes('10.66.20.11/32'));
    assert(originClient?.registeredSubject?.subjectId,'WireGuard device registered');
    const subjectId=originClient.registeredSubject.subjectId;
    for(const [node,ip] of [[company,'10.64.20.15/32'],[dorm,'10.64.10.15/32']]){
      stage='signed '+node.alias+' target verification';
      const observed=(await clients(node)).find(x=>x.candidate.addresses.includes(ip));
      assert(observed?.registeredSubject,'registered target representative');
      const subject={tenantId,nodeId:node.nodeId,ingressPointId:observed.observation.ingressPointId,subjectId:observed.registeredSubject.subjectId};
      const opened=await post('/v1/device-policy:open',{subject});
      state.stages.push({stage,opened:{preparationAvailable:opened.preparationAvailable,targetVerificationAvailable:opened.targetVerificationAvailable}});save();
      const importEvidence=path.join(lab,'browser-import.json');
      const prior=fs.existsSync(importEvidence)?JSON.parse(fs.readFileSync(importEvidence,'utf8')):null;
      if(opened.preparationAvailable||prior?.steps?.some(step=>step.stage==='verify signed local target '+node.alias&&['registered','available'].includes(step.result?.state??step.result)))continue;
      const initial=await post('/v1/device-policy/target:verify',{subject,operationId:crypto.randomUUID()});
      let latest=initial;
      for(let i=0;latest.state==='pending'&&i<45;i++){
        await delay(1900);
        latest=await request('/v1/device-policy/target',{tenantId,nodeId:node.nodeId,namespaceId:'root',registrationId:initial.registrationId});
      }
      state.stages.push({stage,result:latest});save();
      assert.equal(latest.state,'registered',node.alias+' '+JSON.stringify(latest));
    }
    stage='register signed residential exit';
    let out=await results(dorm,'tun2');
    for(let i=0;i<16&&!(out?.egressPaths?.some(x=>x.family==='ipv4'&&x.routingTable===22000)&&out?.egressPaths?.some(x=>x.family==='ipv6'&&x.routingTable===22006));i++){
      await delay(2500);
      out=await results(dorm,'tun2');
    }
    state.stages.push({stage,pathCandidates:out.egressPaths});save();
    const ipv4=out.egressPaths?.find(x=>x.family==='ipv4'&&x.routingTable===22000);
    const ipv6=out.egressPaths?.find(x=>x.family==='ipv6'&&x.routingTable===22006);
    assert(ipv4,'observed IPv4 route lease on table 22000');
    const name='宿舍家宽';
    const existingDirectory=await request('/v1/console/resources',{tenantId});
    const previousExit=existingDirectory.resources.find(row=>row.kind==='egress-target'&&row.alias===name&&row.availability==='registered');
    const egress=previousExit??await post('/v1/egress-registrations',{tenantId,name,operationId:crypto.randomUUID(),selection:{
      interface:{...ref(out.observation),interfaceId:out.interface.interfaceId}, observationSha256:out.observation.observationSha256,
      confirmationRevision:out.identityResolution.confirmation.revision,
      pathIds:[ipv4,ipv6].filter(Boolean).map(exit=>exit.observationId),
    }});
    assert(egress.egressId);
    const directory=await request('/v1/console/resources',{tenantId});
    const entry=directory.resources?.find(row=>row.egressId===egress.egressId);
    state.stages.push({stage:'registered egress visible in fresh directory',entry});save();
    assert(entry?.availability==='registered'&&entry.operations.includes('intent.get-current'),'the current directory includes an authorized residential exit');
    const foundLAN=(await clients(company)).find(x=>x.candidate.addresses.includes('10.64.20.13/32'));
    assert(foundLAN?.registeredSubject,'registered LAN client');
    stage='create policy draft';
    const policyName='同轮跨站家宽策略';
    const existingPolicy=directory.resources.find(row=>row.kind==='policy'&&row.alias===policyName);
    if(existingPolicy) assert.equal(existingPolicy.revision,'0','the same cross-site draft is still unpublished');
    const policy=existingPolicy??await post('/v1/policy-packages',{tenantId,name:policyName,operationId:crypto.randomUUID()});
    const policyScope={tenantId,resourceId:policy.resourceId};
    state.policyScope=policyScope;save();
    let revision='0';
    const currentDraft=()=>resourceDirectory(page,{resourceId:policy.resourceId,kind:'policy'});
    const homeExit=()=>resourceDirectory(page,{egressId:egress.egressId,kind:'egress-target',alias:name,availability:'registered'});
    const companyNode=()=>resourceDirectory(page,{resourceId:company.nodeId,kind:'node'});
    const currentDNSGroup=async()=>{
      const {matched}=await resourceDirectory(page,{kind:'object-library',alias:'跨站域名验收库'});
      return readyDirectory(page,'/v1/object-library/domain-groups',{libraryId:matched.libraryId}, body=>
        body?.items?.find(row=>row.name==='走家宽的测试域名'&&row.reference?.revision==='1'));
    };
    const select=(field,label,check,prefix=false)=>chooseReadyOption(page,field,label,{check,prefix,step:stage});
    async function editRule(client,destination,{edit=false,dns=false,prepared}={}){
      await page.goto(origin+'/policies?'+new URLSearchParams(prepared?{...policyScope,preparedPath:prepared}:policyScope));
      if(edit){
        const row=page.locator('.sy-table').getByRole('row').filter({has:page.getByRole('cell',{name:/10\.66\.20\.11/})}).first();
        await btn('编辑',row).click();
      }else await btn('添加规则').click();
      const editor=page.getByRole('dialog',{name:edit?'编辑规则':'添加规则'});
      if(!edit){
        await select(editor.getByRole('combobox',{name:'设备所在节点',exact:true}),company.alias,companyNode);
        await select(editor.getByRole('combobox',{name:'来源设备',exact:true}),client.registeredSubject.alias,()=>roleDirectory(page,company.nodeId,client.registeredSubject.alias));
        await editor.locator('#destinations').fill(destination+(destination.includes(':')?'/128':'/32'));
        await editor.getByText('指定出口',{exact:true}).click();
        await select(editor.locator('#egress'),name,homeExit,true);
        await editor.getByText('更多匹配条件',{exact:true}).click();
        await select(editor.locator('#protocols'),'TCP',currentDraft);
        await editor.locator('#ports').fill('80');
      }
      if(dns) await select(editor.getByRole('combobox',{name:'目的域名组',exact:true}),'走家宽的测试域名 · 跨站域名验收库 · 版本 1',currentDNSGroup);
      await btn('下一步',editor).click();
      await btn('保存到草稿',editor).click();
      const saved=response('/v1/policy-package:update');
      await btn('保存草稿').click();
      assert.equal((await saved).status(),200);
    }
    async function writeReviewedPublication(action,button,budgetLabel=action){
      const send=async control=>{
        const [received]=await Promise.all([response('/v1/intent:submit'),control.click()]);
        const sent=received.request().postDataBuffer();
        assert(sent?.length,'submitted publication request');
        const body=await received.json();
        const attempt={action,http:received.status(),reason:body.reason,requestSha256:createHash('sha256').update(sent).digest('hex')};
        (state.submissionAttempts??=[]).push(attempt);save();
        return {received,attempt};
      };
      const first=await send(button);
      if(first.attempt.http!==503||!temporary.has(first.attempt.reason)||retried.has(budgetLabel))return first.received;
      noteRetry(budgetLabel,503,{reason:first.attempt.reason},'resubmit the exact reviewed request through the console');
      const repeated=await send(btn('重试本次提交'));
      assert.equal(repeated.attempt.requestSha256,first.attempt.requestSha256,'retry keeps the exact original request and idempotency key');
      return repeated.received;
    }
    const scheduledSnapshots=new Set();
    async function captureFirstStageFailure(action,readback){
      for(const item of readback.routedInstallation?.stages||[]){
        if(!['unknown','failed','conflict'].includes(item.state))continue;
        const node=item.nodeId===company.nodeId?'opnsense':item.nodeId===dorm.nodeId?'openwrt':null;
        if(!node)continue;
        const label=[action,node,item.stage].join('-').replace(/[^A-Za-z0-9.-]/g,'-');
        if(scheduledSnapshots.has(label))continue;
        scheduledSnapshots.add(label);
        const evidence={action,node,stage:item.stage,state:item.state,recordedAt:new Date().toISOString()};
        (state.firstFailures??=[]).push(evidence);save();
        try { evidence.routeSnapshot=await snapshotRouteState(lab,label,[node]); }
        catch(error) { evidence.snapshotError=error.message; }
        save();
      }
    }
    async function waitWork(action,result){
      const work=await result.json();
      assert.equal(result.status(),200,JSON.stringify(work));
      const installation={action,work,temporaryReadErrors:[]};state.works.push(installation);save();
      const deadline=Date.now()+(action==='home-v1'?20*60*1000:4*60*1000);
      while(Date.now()<deadline){
        await delay(2500);
        try {
          installation.readback=await request('/v1/commit-work',{...policyScope,workId:work.workId});
        } catch(error) {
          if(error.status!==503||state.lastError?.body?.reason!=='WORK_UNAVAILABLE')throw error;
          installation.temporaryReadErrors.push({at:new Date().toISOString(),...state.lastError});save();
          continue;
        }
        save();
        await captureFirstStageFailure(action,installation.readback);
        if(installation.readback.routedInstallation?.phase==='ROUTED_INSTALLATION_PHASE_CONFIRMED')break;
      }
      assert.equal(installation.readback.routedInstallation?.phase,'ROUTED_INSTALLATION_PHASE_CONFIRMED',action);
      revision=work.revision;
    }
    async function recheckPathInConsole(label, exact){
      stage=label+' recheck path in the console';
      const scope={tenantId,nodeId:company.nodeId,view:'links',subjectId:exact.subjectId,source:exact.source,policyId:policy.resourceId};
      await page.goto(origin+'/nodes?'+new URLSearchParams(scope),{waitUntil:'domcontentloaded'});
      const form=page.locator('#device-exit-path');
      await select(form.locator('#path-check-exit'),name,homeExit);
      await form.locator('#path-check-destination').fill(exact.destination);
      await form.locator('#path-check-port').fill(String(exact.destinationPort));
      const [checked]=await Promise.all([page.waitForResponse(r=>{
        const url=new URL(r.url());
        return url.pathname==='/v1/topology-path'&&r.request().method()==='GET'&&url.searchParams.get('subjectId')===exact.subjectId;
      }),btn('核对路径',form).click()]);
      const checkBody=await checked.json();
      state.paths.push({label:label+' observed again',at:new Date().toISOString(),http:checked.status(),output:{path:checkBody}});save();
      assert.equal(checked.status(),200,JSON.stringify(checkBody));
      assert(['observed','proposed','preparable'].includes(checkBody.state),JSON.stringify(checkBody));
      await btn('为策略准备路径',form).click();
      const drawer=page.getByRole('dialog',{name:'为策略准备路径',exact:true});
      await btn('下一步',drawer).click();
      let last;
      let chain=Promise.resolve();
      const capture=r=>{
        const url=new URL(r.url());
        if(url.pathname!=='/v1/topology-path:prepare'||r.request().method()!=='POST')return;
        const sent=r.request().postDataJSON();
        if(sent?.path?.subjectId!==exact.subjectId||sent.resourceId!==policyScope.resourceId)return;
        chain=chain.then(async()=>{
          const output=await r.json().catch(()=>null);
          last={label:label+' console prepare',at:new Date().toISOString(),http:r.status(),output};
          state.paths.push(last);save();
        });
      };
      page.on('response',capture);
      try {
        preparationStarted(label,checkBody.verifiedUntil,'prepare after checking the path again');
        await btn('准备预览',drawer).click();
        const ready=drawer.getByRole('link',{name:'打开策略预览',exact:true});
        const retry=drawer.getByRole('button',{name:/^(返回重新核对路径|重新核对|重试核对)$/});
        await Promise.race([ready.waitFor({timeout:125000}),retry.waitFor({timeout:125000})]);
        await chain;
        assert(await ready.isVisible(),'interactive path recheck did not complete: '+JSON.stringify(last));
        const href=await ready.getAttribute('href');
        const generation=new URL(href,origin).searchParams.get('preparedPath');
        assert(generation,'the console linked the prepared generation');
        return generation;
      } finally {
        page.off('response',capture);
        await chain;
      }
    }
    async function preparePath(label,client,source,destination,{expectForwardingMissing=false}={}){
      stage=label+' prepare signed PF and OpenWrt path';
      const exact={tenantId,subjectId:client.registeredSubject.subjectId,egressId:egress.egressId,
        source,destination,protocol:6,destinationPort:80,packetLength:1280};
      const proposal={path:exact,resourceId:policy.resourceId,expectedRevision:revision,operationId:crypto.randomUUID()};
      let output;
      try {
        const observed=await request('/v1/topology-path',exact);
        state.paths.push({label:label+' checked',at:new Date().toISOString(),http:200,output:{path:observed}});save();
        assert(['observed','proposed','preparable'].includes(observed.state),JSON.stringify(observed));
        preparationStarted(label,observed.verifiedUntil,'initial preparation');
        for(let i=0;i<58;i++){
          const requestedAt=new Date().toISOString();
          output=await post('/v1/topology-path:prepare',proposal);
          state.paths.push({label,requestedAt,at:new Date().toISOString(),http:200,output});save();
          if(output.path?.state!=='preparing')break;
          await delay(1800);
        }
      } catch(error) {
        const rejection=state.lastError;
        if(!expectForwardingMissing&&!retried.has(label)&&(error.status===409||
          stale(error.status,rejection?.body)||(error.status===503&&temporary.has(rejection?.body?.reason)))){
          state.paths.push({label,at:new Date().toISOString(),http:error.status,output:rejection.body});save();
          noteRetry(label,error.status,rejection.body,'return to the path check and prepare again');
          const resource=await request('/v1/policy-package',policyScope);
          assert.equal(resource.publishedRevision??'0',revision,'publication revision has not changed');
          const generation=await recheckPathInConsole(label,exact);
          preparedQueries.set(generation,{label,exact});
          return generation;
        }
        if(!expectForwardingMissing&&error.status===412&&rejection?.body?.reason==='TOPOLOGY_PREPARATION_UNAVAILABLE'&&
          rejection?.body?.metadata?.compileCode==='unreachable-path'&&
          (unreachableRetries[label]??0)<4){
          unreachableRetries[label]=(unreachableRetries[label]??0)+1;
          state.paths.push({label,at:new Date().toISOString(),http:412,output:rejection.body});save();
          await delay(60000);
          return preparePath(label,client,source,destination,{expectForwardingMissing});
        }
        if(!expectForwardingMissing)throw error;
        const rejected=state.lastError;
        assert.equal(rejected?.status,412,JSON.stringify(rejected));
        assert.equal(rejected.body?.metadata?.compileCode,'resolver-forwarding-missing',JSON.stringify(rejected));
        assert(rejected.body.metadata.missingSuffixes.split(',').includes('route.example.net'),JSON.stringify(rejected));
        state.dns.negative=rejected;save();
        return;
      }
      assert(!expectForwardingMissing,'missing native forwarding must reject the preflight');
      assert(output.inputGeneration,JSON.stringify(output));
      preparedQueries.set(output.inputGeneration,{label,exact});
      return output.inputGeneration;
    }
    async function publish(label,prepared){
      const context=preparedQueries.get(prepared);
      assert(context,'publication has a checked path and exact expected revision');
      const reviewAndSubmit=async generation=>{
        stage=label+' review and publish from browser';
        await page.goto(origin+'/policies?'+new URLSearchParams({...policyScope,preparedPath:generation}));
        const [preview]=await Promise.all([response('/v1/intent:preview'),
          btn(revision==='0'?'预览首个版本':'预览变更').click()]);
        if(!preview.ok())return preview;
        await btn('确认并下发').waitFor({timeout:60000});
        return writeReviewedPublication(label,btn('确认并下发'),context.label);
      };
      let written=await reviewAndSubmit(prepared);
      if(!written.ok()){
        const body=await written.json();
        if(!retried.has(context.label)&&(stale(written.status(),body)||
          (written.status()===503&&temporary.has(body.reason)&&new URL(written.url()).pathname==='/v1/intent:preview'))){
          noteRetry(context.label,written.status(),body,'return to the path check before reviewing the same draft again');
          const resource=await request('/v1/policy-package',policyScope);
          assert.equal(resource.publishedRevision??'0',revision,'publication revision has not changed');
          written=await reviewAndSubmit(await recheckPathInConsole(context.label,context.exact));
        }
      }
      stage=label+' signed Work readback';
      await waitWork(label,written);
    }
    const address='203.0.113.90';
    if(recheckOnly){
      assert(existingPolicy&&previousExit,'reuse the same uncommitted draft and the same exit');
      const generation=await recheckPathInConsole('home-v1',{
        tenantId,subjectId:foundLAN.registeredSubject.subjectId,egressId:egress.egressId,source:'10.64.20.13',
        destination:address,protocol:6,destinationPort:80,packetLength:1280,
      });
      state.recheck={result:'prepared',inputGeneration:generation,at:new Date().toISOString()};save();
      return;
    }
    await reviewImage('cross-site-path-candidate',async()=>{
      await page.goto(origin+'/nodes?'+new URLSearchParams({tenantId,nodeId:company.nodeId,view:'links'}));
      const form=page.locator('#device-exit-path');
      await form.waitFor();
      await shot('nodes-links');
      await select(form.locator('.ant-select-selector').nth(0),company.alias,companyNode);
      await select(form.locator('.ant-select-selector').nth(1),foundLAN.registeredSubject.alias,
        ()=>roleDirectory(page,company.nodeId,foundLAN.registeredSubject.alias));
      await select(form.locator('.ant-select-selector').nth(3),name,homeExit);
      await form.locator('#path-check-destination').fill(address);
      await form.locator('#path-check-port').fill('80');
      await form.getByRole('button',{name:'核对路径',exact:true}).click();
      await form.getByRole('button',{name:'为策略准备路径',exact:true}).waitFor();
      await shot('cross-site-path-candidate');
    });
    async function probe(device,label,expectHome){
      const nonce='/1188-'+label+'-'+Date.now();
      const result=await command(device,'wget -T 7 -S -O - http://'+address+nonce+' 2>&1');
      const site=await command('restricted-site',"grep -F '"+nonce+"' /tmp/site-access.jsonl");
      const expected=expectHome?200:403;
      const src=site.output.match(/"source":"([^"]+)"/)?.[1];
      const status=Number(result.output.match(/HTTP\/1\.1 (\d+)/)?.[1]||0);
      state.packets.push({device,label,status,src,expected,site});save();
      assert.equal(status,expected,label+' HTTP '+status);
      assert.equal(src==='198.18.1.30',expectHome,label+' exit '+src);
    }
    stage='cross-site residential baseline for LAN and WireGuard';
    await probe('lan-pf-3','lan-baseline',false);
    await probe('wg-pf-1','wg-baseline',false);
    stage='edit cross-site version 1';
    const first=await preparePath('home-v1',foundLAN,'10.64.20.13',address);
    await editRule(foundLAN,address,{prepared:first});
    await publish('home-v1',first);
    await probe('lan-pf-3','lan-v1',true);
    await probe('wg-pf-1','wg-v1',false);
    stage='edit cross-site version 2';
    const second=await preparePath('home-v2',originClient,'10.66.20.11',address);
    await editRule(originClient,address,{prepared:second});
    await publish('home-v2',second);
    await probe('lan-pf-3','lan-v2',true);
    await probe('wg-pf-1','wg-v2',true);
    stage='withdraw only the LAN device from the same cross-site policy';
    const workbench=page.getByRole('dialog',{name:'设置上网策略'});
    const openWithdrawWorkbench=async()=>{
      await page.goto(origin+'/subjects?'+new URLSearchParams({tenantId,nodeId:company.nodeId}));
      await page.getByRole('row').filter({hasText:'10.64.20.13'}).getByRole('button',{name:'设置上网策略',exact:true}).click();
      await btn('恢复直连（撤下策略）',workbench).waitFor({timeout:30000});
    };
    await openWithdrawWorkbench();
    await reviewImage('subjects-device-policy',async()=>{
      await shot('subjects-device-policy');
      try {
        await page.setViewportSize({width:390,height:844});
        await shot('subjects-device-policy-mobile');
      } finally {
        await page.setViewportSize({width:1440,height:900});
      }
    });
    const withdraw=btn('确认恢复直连',workbench);
    let withdrawReady=false;
    for(let attempt=0;attempt<3&&!withdrawReady;attempt++){
      await btn('恢复直连（撤下策略）',workbench).click();
      await workbench.getByRole('button',{name:/预览变更/}).click();
      try {
        await withdraw.waitFor({timeout:100000});
        withdrawReady=true;
      } catch(error) {
        if(attempt===2)throw error;
        await openWithdrawWorkbench();
      }
    }
    await waitWork('home-withdraw-lan',await writeReviewedPublication('home-withdraw-lan',withdraw));
    await probe('lan-pf-3','lan-withdrawn',false);
    await probe('wg-pf-1','wg-retained',true);
    state.homeVerified=true;save();
    await reviewImage('installations-cross-site-detail',async()=>{
      const {work}=state.works.find(item=>item.action==='home-v2');
      await page.goto(origin+'/installations?'+new URLSearchParams({...policyScope,workId:work.workId,revision:work.revision,planHash:work.planHash}));
      await page.getByRole('heading',{name:'安装记录'}).waitFor();
      await page.getByText('分阶段安装',{exact:true}).waitFor();
      await shot('installations-cross-site-detail');
    });
    state.dns={packets:[]};save();
    stage='verified dual stack address and terminal lease';
    assert(ipv6&&originClient.candidate.addresses.includes('fd00:66:20::11/128'),'dual-stack WireGuard peer and OpenWrt terminal route were observed');
    stage='create native DNS group in browser';
    await page.goto(origin+'/objects?'+new URLSearchParams({tenantId}));
    await btn('新建对象库').first().click();
    const library=page.getByRole('dialog',{name:'新建对象库'});
    await library.locator('input').fill('跨站域名验收库');
    await btn('下一步',library).click();
    await btn('创建对象库',library).click();
    await library.waitFor({state:'hidden'});
    await page.getByRole('tab',{name:'域名组',exact:true}).click();
    await btn('新建域名组').click();
    const group=page.getByRole('dialog',{name:'新建域名组'});
    await group.getByLabel('域名组名称',{exact:true}).fill('走家宽的测试域名');
    await group.getByLabel('域名',{exact:true}).fill('*.route.example.net');
    await btn('下一步',group).click();
    const groupSaved=response('/v1/object-library/domain-groups:save');
    await btn('保存新版本',group).click();
    const groupReply=await groupSaved;
    assert.equal(groupReply.status(),200);
    state.dns.group=await groupReply.json();save();
    await group.waitFor({state:'hidden'});
    stage='verify the isolated Dnsmasq listener';
    const listener=await command('opnsense','grep -Fx port=5353 /usr/local/etc/dnsmasq.conf >/dev/null && sockstat -46l -p 5353 | grep dnsmasq');
    if(listener.code!==0){
      const resume=await command('opnsense','set -e; fetch -q -o /tmp/pt-dns.conf http://10.0.2.2:18117/pf-dns-masq.conf && install -o root -g wheel -m 0644 /tmp/pt-dns.conf /usr/local/etc/dnsmasq.conf && /usr/local/etc/rc.d/dnsmasq restart && sockstat -46l -p 5353 | grep dnsmasq');
      state.dns.fixtureListener=resume;save();
      assert.equal(resume.code,0,resume.output);
    }
    stage='append DNS group to the established WireGuard path';
    await editRule(originClient,address,{edit:true,dns:true});
    const forward='fetch -q -o /tmp/pf-unbound-forward.php http://10.0.2.2:18117/pf-unbound-forward.php && php /tmp/pf-unbound-forward.php ';
    const readForward='/usr/local/sbin/unbound-control -c /var/unbound/unbound.conf list_forwards';
    const removed=await command('opnsense',forward+'remove && configctl unbound restart && '+readForward);
    assert.equal(removed.code,0,removed.output);
    assert(!/^route\.example\.net\./m.test(removed.output),removed.output);
    state.dns.unboundWithout=removed;save();
    try {
      await preparePath('DNS without forwarding',originClient,'10.66.20.11',address,{expectForwardingMissing:true});
    } finally {
      const nativeSnapshot=`grep -A 3 -F 'name: "route.example.net"' /var/unbound/etc/dot.conf`;
      const restored=await command('opnsense',forward+'add && configctl unbound restart && '+readForward+' && '+nativeSnapshot+' && sockstat -46l -p 53,5353');
      assert.equal(restored.code,0,restored.output);
      assert.match(restored.output,/route\.example\.net\. IN forward .*10\.66\.20\.1/);
      assert.match(restored.output,/forward-addr: 10\.66\.20\.1@5353/);
      state.dns.unboundWith=restored;save();
    }
    const dns4=await preparePath('DNS IPv4',originClient,'10.66.20.11',address);
    await publish('DNS IPv4',dns4);
    await editRule(originClient,'2001:db8:90::90',{dns:true});
    const dns6=await preparePath('DNS IPv6',originClient,'fd00:66:20::11','2001:db8:90::90');
    await publish('DNS IPv6',dns6);
    stage='capture PF membership before gateway port 53 queries';
    const readTables='for table in $(/sbin/pfctl -sT | grep "^sy_dns_"); do printf "ALIAS %s\\n" "$table"; /sbin/pfctl -t "$table" -T show; done';
    const beforeDNS=await command('opnsense',readTables);
    assert.equal(beforeDNS.code,0,beforeDNS.output);
    assert.match(beforeDNS.output,/ALIAS sy_dns_[0-9a-f]{24}/);
    assert(!/^\s*203\.0\.113\.90\s*$/m.test(beforeDNS.output));
    assert(!/^\s*2001:db8:90::90\s*$/m.test(beforeDNS.output));
    state.dns.beforeAlias=beforeDNS;save();
    stage='client queries Unbound on its normal UDP and TCP port 53';
    const witness=await command('wg-pf-1','wget -q -O /tmp/swy-dns-witness http://10.0.2.2:18117/dns-witness && chmod 700 /tmp/swy-dns-witness');
    assert.equal(witness.code,0,witness.output);
    for(const protocol of ['udp','tcp']){
      const answer=await command('wg-pf-1','/tmp/swy-dns-witness query 10.66.20.1:53 '+protocol+' '+protocol+'-check.route.example.net');
      assert.equal(answer.code,0,answer.output);
      assert.match(answer.output,/DNS_RESULT 10\.66\.20\.1:53 .* TypeA 203\.0\.113\.90/);
      assert.match(answer.output,/DNS_RESULT 10\.66\.20\.1:53 .* TypeAAAA 2001:db8:90::90/);
      state.dns.packets.push({protocol,answer});save();
    }
    const afterDNS=await command('opnsense',readTables);
    assert.match(afterDNS.output,/^\s*203\.0\.113\.90\s*$/m);
    assert.match(afterDNS.output,/^\s*2001:db8:90::90\s*$/m);
    state.dns.afterAlias=afterDNS;save();
    stage='dual-stack routed HTTP exits with current PF DNS membership';
    for(const [destination,source] of [[address,'198.18.1.30'],['[2001:db8:90::90]','2001:db8:181::30']]){
      const nonce='/dns-53-'+Date.now();
      const result=await command('wg-pf-1','wget -T 7 -S -O - http://'+destination+nonce+' 2>&1');
      const recognized=await command('restricted-site',"grep -F '"+nonce+"' /tmp/site-access.jsonl");
      state.dns.packets.push({destination,result,recognized});save();
      assert.match(result.output,/HTTP\/1.1 200/);
      assert(recognized.output.includes(source),recognized.output);
    }
    state.dns.result='passed';save();

    state.finishedAt=new Date().toISOString();save();
  } catch(error) {
    state.failure={stage,reason:error.message.split('\n')[0]};save();
    throw error;
  } finally {await browser.close()}
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
