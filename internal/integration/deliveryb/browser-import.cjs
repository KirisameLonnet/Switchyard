'use strict';
const { chooseReadyOption, resourceDirectory } = require('./acceptance-selection.cjs');
const assert = require('node:assert/strict');
const {createHash, X509Certificate}=require('node:crypto');
const fs=require('node:fs'),net=require('node:net'),path=require('node:path');
const {setTimeout:delay}=require('node:timers/promises');
const {chromium}=require(process.env.SWY_PLAYWRIGHT);
const { waitForLogin, waitForInterfaceDirectory } = require('./official-login.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB,origin='https://192.168.10.14:8445',tenantId='tenant-a';
const resume = process.env.SWY_RESUME_NATIVE_IMPORT === '1';
const recoverExistingBoot = process.env.SWY_RESUME_NATIVE_RECOVERY === '1';
const recoverAfterHome = process.env.SWY_NATIVE_RECOVERY_AFTER_HOME === '1';
const installOnly = process.env.SWY_NATIVE_IMPORT_INSTALL_ONLY === '1';
const pfOnly = process.env.SWY_NATIVE_IMPORT_PF_ONLY === '1';
const birdDraftOnly = process.env.SWY_NATIVE_IMPORT_BIRD_DRAFT_ONLY === '1';
const report = resume || recoverExistingBoot
  ? JSON.parse(fs.readFileSync(path.join(lab, 'browser-import-first-attempt.json'), 'utf8'))
  : recoverAfterHome ? JSON.parse(fs.readFileSync(path.join(lab,'browser-import.json'),'utf8'))
  : {startedAt:new Date().toISOString(),steps:[],http:{},works:[]};
if(recoverAfterHome) {
  assert.equal(report.works.length,3,'reboot only after all three imports have real installed work');
  assert(report.importsInstalledAt&&!report.failure,'restore the three signed imports from this run');
}
if (recoverExistingBoot) {
  assert.equal(report.works.length,3,'all three imported bindings must already be installed');
  assert(report.recovery?.bootBefore&&report.failure?.stage?.startsWith('observe new boot'),'restore the captured reboot, without another reboot');
  report.recovery.resumedAt=new Date().toISOString();
  delete report.failure;
  delete report.errorResponse;
} else if (resume) {
  assert.equal(report.failure?.stage, 'read original rules opnsense-filter.v1');
  assert.equal(report.works.length, 1, 'only the completed UCI operation may be carried forward');
  delete report.failure;
  delete report.errorResponse;
  report.resumedAt = new Date().toISOString();
}
const save=()=>fs.writeFileSync(path.join(lab,birdDraftOnly?'browser-import-bird-attachment.json':'browser-import.json'),JSON.stringify(report,null,2)+'\n',{mode:0o600});
const roster=JSON.parse(fs.readFileSync(path.join(lab,'browser-progress.json'))).nodes;
const scenarios=[
  {alias:'dorm-router',device:'lan-wrt-5',address:'10.64.10.15',format:'uci-network.v1',nativeExit:'tun0',destination:'203.0.113.20'},
  {alias:'company-router',device:'lan-pf-5',address:'10.64.20.15',format:'opnsense-filter.v1',nativeExit:'vtnet1',destination:'203.0.113.20'},
  {alias:'dorm-router',device:'lan-wrt-3',address:'10.64.10.13',format:'bird-static.v1',nativeExit:'tun0',destination:'203.0.113.10'},
].filter(scenario => (!pfOnly || scenario.format === 'opnsense-filter.v1') &&
  (!birdDraftOnly || scenario.format === 'bird-static.v1'));
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const confirmed='ROUTED_INSTALLATION_PHASE_CONFIRMED';
function command(node,script,{reconnect=false}={}){
  return new Promise((resolve,reject)=>{
    const socket=net.createConnection(path.join(lab,'control.sock'));
    let data='';
    socket.on('error',reject);
    socket.on('connect',()=>socket.write(JSON.stringify(reconnect?{node,action:'reconnect'}:{node,command:script,timeout:25000})+'\n'));
    socket.on('data',chunk=>data+=chunk);
    socket.on('end',()=>{try{const response=JSON.parse(data);if(!response.ok)throw Error(response.error);resolve(response.result)}catch(err){reject(err)}});
  });
}
async function http(scenario,phase){
  const request='/native-import-'+scenario.format+'-'+phase+'-'+Date.now();
  const traffic=await command(scenario.device,`wget -S -T 7 -O - http://${scenario.destination}${request} 2>&1; rc=$?; echo IMPORT_HTTP_EXIT=$rc`);
  const eventLog=await command('restricted-site',`grep -F '${request}' /tmp/site-access.jsonl`);
  const site=eventLog.output.split(/\r?\n/).flatMap(line=>{try{return [JSON.parse(line)]}catch{return []}}).find(row=>row.request===request);
  const response=traffic.output.split(/\r?\n/).flatMap(line=>{try{return [JSON.parse(line)]}catch{return []}}).find(row=>row.request===request);
  return {http:Number(traffic.output.match(/HTTP\/1\.[01] (\d+)/)?.[1])||null,site:site||response,raw:traffic.output};
}
async function originalDeclarationDigest(scenario){
  const checks={
    'uci-network.v1':['openwrt','sha256sum /etc/config/network'],
    'bird-static.v1':['openwrt','sha256sum /etc/bird.conf'],
    // Match the native external declaration check. The test reservation is
    // Switchyard-owned and its installation legitimately changes config.xml.
    'opnsense-filter.v1':['opnsense',`php -r '
      $config = simplexml_load_file("/conf/config.xml", SimpleXMLElement::class, LIBXML_NOBLANKS);
      if ($config === false) exit(1);
      foreach ($config->xpath("./OPNsense/Firewall/Filter/rules/rule") as $rule) {
        if (str_starts_with((string)$rule->description, "switchyard:reverse_lab:")) unset($rule[0]);
      }
      $sections = [];
      foreach (["./interfaces", "./OPNsense/Firewall/Filter", "./filter", "./nat", "./OPNsense/Gateways", "./staticroutes"] as $xpath) {
        $sections[$xpath] = array_map(fn($section) => dom_import_simplexml($section)->C14N(), $config->xpath($xpath));
      }
      echo hash("sha256", json_encode($sections, JSON_THROW_ON_ERROR)), "\\n";
    '`],
  };
  const [node,readDigest]=checks[scenario.format];
  const proof=await command(node,'set -e; value=$('+readDigest+'); printf "\nSY_NATIVE_DIGEST %s\n" "${value%% *}"');
  assert.equal(proof.code,0,'read native digest for '+scenario.format);
  const digest=proof.output.match(/SY_NATIVE_DIGEST ([0-9a-f]{64})(?:\s|$)/)?.[1];
  assert(digest,'native digest for '+scenario.format);
  return digest;
}
async function main(){
  const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
  const spki=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
  const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:[
    '--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--ignore-certificate-errors-spki-list='+spki
  ]});
  let stage='login',page;
  try{
    const context=await browser.newContext({viewport:{width:1440,height:900}});
    await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
    page=await context.newPage();
    page.setDefaultTimeout(18000);
    await waitForLogin(page,origin);
    await page.locator('input[name=identifier]').fill('admin');
    await page.locator('input[name=password]').fill('admin');
    await page.locator('input[name=password]').press('Enter');
    await page.waitForURL('**/subjects');
    await waitForInterfaceDirectory(page,roster);
    async function request(url,queryOrBody={},method='GET'){
      const result=await page.evaluate(async ({url,payload,method})=>{
        const reply=await fetch(method==='GET'?url+'?'+new URLSearchParams(payload):url,{method,cache:'no-store',credentials:'same-origin',
          ...(method==='POST'?{headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}:{})});
        return {status:reply.status,body:await reply.json().catch(()=>null)};
      },{url,payload:queryOrBody,method});
      if (result.status>=400) {
        report.errorResponse={url,status:result.status,body:result.body};save();
        const error=Error(url+' '+result.status+' '+JSON.stringify(result.body));
        error.status=result.status;
        error.reason=result.body?.reason;
        throw error;
      }
      return result.body;
    }
    const post=(url,body)=>request(url,body,'POST');
    const shot=async name=>{
      const file=path.join('screenshots',name+'.png');
      fs.mkdirSync(path.join(lab,'screenshots'),{recursive:true});
      await page.screenshot({path:path.join(lab,file),animations:'disabled'});
      (report.screenshots??=[]).push(file);
      save();
    };
    const observeTarget=subject=>post('/v1/device-policy:open',{subject});
    for(const scenario of scenarios){
      stage='read signed local target '+scenario.alias+' '+scenario.device;
      const node=roster.find(row=>row.alias===scenario.alias);
      assert(node?.nodeId,scenario.alias);
      const nodeScope={tenantId,nodeId:node.nodeId};
      if(recoverExistingBoot||recoverAfterHome){
        const installed=report.works.find(work=>work.format===scenario.format);
        assert(installed?.subject?.tenantId===tenantId&&installed.subject.nodeId===node.nodeId&&
          installed.scope.nodeId===node.nodeId&&installed.scope.namespaceId,'reuse the exact installed role scope');
        const current=await observeTarget(installed.subject);
        assert.equal(current.namespaceId,installed.scope.namespaceId);
        assert(current.binding?.managed&&current.binding.policy?.resourceId===installed.policy.resourceId&&
          current.binding.policy.revision===installed.publishedPolicyRevision,'the same imported binding survived the reboot');
        const declared=current.binding.management?.interface;
        assert(declared?.interfaceId&&declared.sourceKey,'the installed role has an explicit interface');
        const inventory=await request('/v1/inventory',{...installed.scope,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
        const savedInterface=inventory.items.map(row=>row.observedInterface).find(row=>row?.interface?.interfaceId===declared.interfaceId&&
          row.observation?.sourceKind===declared.sourceKind&&row.observation?.sourceKey===declared.sourceKey);
        assert(savedInterface?.interface?.nativeName,'read the registered interface using the installed binding');
        Object.assign(scenario,{scope:installed.scope,subject:installed.subject,interface:savedInterface.interface.nativeName});
        report.steps.push({stage,result:{state:'registered',reused:true,fromInstalledBinding:true,nodeRevision:current.nodeRevision}});save();
        continue;
      }
      const inventory=await request('/v1/inventory',{...nodeScope,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'});
      const matched=inventory.items.map(row=>row.discoveredClient).find(row=>row?.candidate?.addresses?.includes(scenario.address+'/32'));
      assert(matched?.registeredSubject,scenario.address);
      const subject={tenantId,nodeId:node.nodeId,ingressPointId:matched.observation.ingressPointId,subjectId:matched.registeredSubject.subjectId};
      let workbench=await observeTarget(subject);
      const scope={...nodeScope,namespaceId:workbench.namespaceId};
      assert(scope.namespaceId,'observed target namespace');
      Object.assign(scenario,{scope,subject,interface:matched.interface.nativeName});
      assert(!workbench.meshManaged,'source already has cross-site policy; run native imports before cross-site publication');
      if(workbench.preparationAvailable){
        report.steps.push({stage,result:{state:'registered',reused:true,nodeRevision:workbench.nodeRevision}});save();
      } else {
        assert(workbench.targetVerificationAvailable,'signed target unavailable and browser cannot verify this node');
        stage='verify and register signed local target '+scenario.alias;
        try{
          const target=await post('/v1/device-policy/target:verify',{subject,operationId:crypto.randomUUID()});
          let current=target;
          for(let attempt=0;current.state==='pending'&&attempt<49;attempt++){
            await delay(1500);
            current=await request('/v1/device-policy/target',{...scope,registrationId:target.registrationId});
          }
          report.steps.push({stage,result:current});save();
          assert.equal(current.state,'registered',JSON.stringify(current));
        } catch(error){
          if(error.status!==409||error.reason!=='DEVICE_POLICY_TARGET_OCCUPIED')throw error;
          workbench=await observeTarget(subject);
          if(!workbench.preparationAvailable)throw error;
          report.steps.push({stage,result:{state:'registered',reused:true,verifiedByReadAfter:409,nodeRevision:workbench.nodeRevision}});
          delete report.errorResponse;
        }
        workbench=await observeTarget(subject);
        assert(workbench.preparationAvailable,'newly registered signed target is not usable by this device');
        save();
      }
      stage='confirm observed interfaces '+scenario.alias;
      const ifaceCatalog=await request('/v1/inventory',{...nodeScope,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
      const relevant=ifaceCatalog.items.map(row=>row.observedInterface).filter(row=>row&&(row.interface.interfaceId===matched.interface.interfaceId||
        (scenario.alias==='dorm-router' && ['tun0','tun1','tun2','wan'].includes(row.interface.nativeName))||
        (scenario.alias==='company-router' && ['wg0','vtnet1'].includes(row.interface.nativeName))));
      report.steps.push({stage,interfaces:relevant.map(row=>({
        native:row.interface.nativeName,nativeConfig:row.interface.nativeConfigId,paths:row.egressPaths,
        state:row.identityResolution?.state,
      }))});save();
      for (const expected of relevant) {
        for (let attempt = 0; attempt < 2; attempt++) {
          const fresh = await request('/v1/inventory',{...nodeScope,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
          const iface = fresh.items.map(row => row.observedInterface)
            .find(row => row?.interface.interfaceId === expected.interface.interfaceId);
          assert(iface?.observation && iface.interface.nativeConfigId === expected.interface.nativeConfigId &&
            iface.interface.nativeName === expected.interface.nativeName, 'the same native interface must still be present');
          if (iface.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED') break;
          const observation = iface.observation;
          try {
            await post('/v1/inventory/interface:confirm',{tenantId,nodeId:node.nodeId,namespaceId:observation.namespaceId,
              ingressPointId:observation.ingressPointId,sourceKind:observation.sourceKind,sourceKey:observation.sourceKey,
              interfaceId:iface.interface.interfaceId,expectedRevision:iface.identityResolution?.confirmation?.revision||'0',
              observationSha256:observation.observationSha256,operationId:crypto.randomUUID()});
            break;
          } catch (error) {
            if (attempt !== 0 || error.status !== 409 || error.reason !== 'INVENTORY_CHANGED') throw error;
            delete report.errorResponse;
          }
        }
      }
    }
    if (!pfOnly) {
      stage='wait for confirmed reported OpenWrt tunnel outlets';
      const dorm=roster.find(row=>row.alias==='dorm-router');
      const currentTunnel=row=>row.identityResolution?.state==='INVENTORY_IDENTITY_STATE_CONFIRMED'&&
        row.observation?.bootId&&row.identityResolution.confirmation?.bootId===row.observation.bootId&&
        row.identityResolution.confirmation.nativeConfigId===row.interface.nativeConfigId&&row.egressPaths?.some(p=>p.family==='ipv4');
      let tunnels=[];
      for(let attempt=0;attempt<24;attempt++){
        const inventory=await request('/v1/inventory',{tenantId,nodeId:dorm.nodeId,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
        tunnels=inventory.items.map(row=>row.observedInterface).filter(row=>row&&['tun0','tun1'].includes(row.interface.nativeName));
        if(tunnels.length===2&&tunnels.every(currentTunnel))break;
        await delay(2500);
      }
      report.steps.push({stage,tunnels:tunnels.map(row=>({name:row.interface.nativeName,identity:row.identityResolution?.state,egressPaths:row.egressPaths}))});save();
      assert(tunnels.length===2&&tunnels.every(currentTunnel),'both OpenWrt tunnels must report IPv4 egress from the confirmed boot and interface');
    }
    async function pollJob(initial){
      let value=initial;
      for(let i=0;value.state==='queued'&&i<45;i++){
        await delay(1500);
        value=await request('/v1/native-import/job',{tenantId,jobId:initial.jobId});
      }
      return value;
    }
    async function readPFSourceFromNode(scenario,source){
      // A nodeId query opens the Interfaces tab. The original configuration
      // action belongs to the node row on the default Nodes tab.
      await page.goto(origin+'/nodes?'+new URLSearchParams({tenantId}),{waitUntil:'domcontentloaded'});
      const row=page.getByRole('row').filter({has:page.getByText(scenario.alias,{exact:true})});
      await row.getByRole('button',{name:'更多',exact:true}).click();
      await page.getByRole('menuitem',{name:'原有配置',exact:true}).click();
      const drawer=page.getByRole('dialog',{name:'原有配置',exact:true});
      // The only native source for this node is selected when the inventory
      // response arrives. Wait for the rendered selection before reading it.
      await drawer.getByText('OPNsense · PF', {exact:true}).waitFor({timeout:30000});
      const start=page.waitForResponse(response=>{
        const url=new URL(response.url());
        if(url.origin!==origin||url.pathname!=='/v1/native-import/jobs'||response.request().method()!=='POST')return false;
        const sent=response.request().postDataJSON();
        return sent.nodeId===source.nodeId&&sent.sourceId===source.sourceId&&sent.sourceOnly===true;
      });
      await drawer.getByRole('button',{name:'读取原有规则',exact:true}).click();
      const created=await start;
      const initial=await created.json();
      assert.equal(created.status(),200,JSON.stringify(initial));
      // The drawer polls the same job, so its actual rendered table is the
      // evidence gate and the job can be reused for the copy request below.
      let result=initial;
      if(initial.state==='queued'){
        const finished=await page.waitForResponse(async response=>{
          const url=new URL(response.url());
          if(url.origin!==origin||url.pathname!=='/v1/native-import/job'||url.searchParams.get('jobId')!==initial.jobId||
            response.request().method()!=='GET')return false;
          const view=await response.json().catch(()=>undefined);
          return view?.jobId===initial.jobId&&view.state!=='queued';
        },{timeout:70000});
        assert.equal(finished.status(),200);
        result=await finished.json();
      }
      assert.equal(result.state,'ready',JSON.stringify(result));
      await drawer.getByRole('table').waitFor();
      await shot('nodes-native-configuration');
      await drawer.getByRole('button',{name:'关闭',exact:true}).last().click();
      await drawer.waitFor({state:'hidden'});
      return result;
    }
    async function waitInstallation(record, scope){
      const work=record.work;
      assert(work.resourceId&&work.workId&&work.revision&&work.planHash,'installation receipt identifies the applied Work');
      for(let tick=0;tick<43;tick++){
        record.readback=await request('/v1/commit-work',{tenantId,resourceId:work.resourceId,workId:work.workId});
        const checked=record.readback.work||record.readback;
        const installation=checked.routedInstallation;
        save();
        if(installation?.phase===confirmed){
          assert.equal(checked.planHash,work.planHash,'the confirmation is for the submitted plan');
          assert.equal(checked.revision,work.revision,'the confirmation is for the submitted revision');
          assert(installation.nodes?.some(node=>node.nodeId===scope.nodeId&&node.namespaceId===scope.namespaceId&&
            node.phase===confirmed&&node.confirmedRevision===work.revision&&/^[a-f0-9]{64}$/.test(node.observedDigest||'')),
            'target node signed confirmation and observed digest');
          return;
        }
        await delay(2500);
      }
      throw Error('native Work did not reach the confirmed phase '+work.workId);
    }
    async function verifyAttachedInterface(scenario, previousView) {
      const {scope, subject, interface: expectedName}=scenario;
      let current;
      for(let sample=0;sample<10;sample++){
        const [clients, interfaces]=await Promise.all([
          request('/v1/inventory',{tenantId,nodeId:scope.nodeId,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'}),
          request('/v1/inventory',{...scope,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'}),
        ]);
        const client=clients.items.map(row=>row.discoveredClient).find(row=>row?.registeredSubject?.subjectId===subject.subjectId);
        current=interfaces.items.map(row=>row.observedInterface).find(row=>row?.interface?.interfaceId===client?.candidate?.interfaceId&&
          row?.observation?.ingressPointId===subject.ingressPointId&&row?.observation?.sourceKey===client?.observation?.sourceKey);
        const evidence={stage,read:'binding interface',sample,interface:current?.interface?.nativeName,
          clientFreshness:client?.freshness,interfaceFreshness:current?.freshness,confirmation:current?.identityResolution?.state,
          observedAt:current?.observation?.observedAt,bootId:current?.observation?.bootId,
          confirmedBootId:current?.identityResolution?.confirmation?.bootId};
        report.steps.push(evidence);save();
        if(!current||client?.freshness!=='INVENTORY_FRESHNESS_FRESH'||current.freshness!=='INVENTORY_FRESHNESS_FRESH'){
          await delay(2500);
          continue;
        }
        assert.equal(current.interface.nativeName,expectedName,'the selected device attachment interface');
        if(current.identityResolution?.state==='INVENTORY_IDENTITY_STATE_CONFIRMED') return;
        const interfacePage=origin+'/nodes?'+new URLSearchParams({tenantId,nodeId:scope.nodeId});
        if(previousView) await previousView.getByRole('link',{name:'去确认接口',exact:true}).click();
        else await page.goto(interfacePage,{waitUntil:'domcontentloaded'});
        await page.getByRole('button',{name:'查看接口 '+expectedName,exact:true}).click();
        const detail=page.getByRole('dialog',{name:'接口详情'});
        await detail.getByRole('button',{name:'确认此接口',exact:true}).click();
        const confirmation=page.getByRole('dialog',{name:'确认接口对应关系'});
        const [received]=await Promise.all([
          page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/inventory/interface:confirm'&&r.request().method()==='POST'),
          confirmation.getByRole('button',{name:'确认并保存',exact:true}).click(),
        ]);
        assert.equal(received.status(),200,'native interface confirmation');
        await confirmation.waitFor({state:'hidden'});
      }
      throw Error('the device attachment has no fresh confirmed interface observation');
    }
    async function changeBinding(scenario, policyName, policyIdentity){
      const open=async()=>{
        await page.goto(origin+'/subjects?'+new URLSearchParams({tenantId,nodeId:scenario.scope.nodeId}));
        await page.getByRole('row').filter({hasText:scenario.address}).getByRole('button',{name:'设置上网策略',exact:true}).click();
      };
      const currentPolicy = () => resourceDirectory(page,{kind:'policy',resourceId:policyIdentity.resourceId,
        alias:policyName,revision:policyIdentity.publishedRevision,availability:'ready'});
      if(policyName){ await verifyAttachedInterface(scenario); await currentPolicy(); }
      await open();
      const drawer=page.getByRole('dialog',{name:'设置上网策略',exact:true});
      if(policyName){
        const policyField=drawer.getByRole('combobox').first();
        const policySelect=policyField.locator('xpath=ancestor::div[contains(concat(" ", normalize-space(@class), " "), " ant-select ")][1]');
        const preview=drawer.getByRole('button',{name:/预览变更/});
        await policySelect.locator('.ant-select-selection-item').waitFor();
        const selected=await policySelect.locator('.ant-select-selection-item').getAttribute('title');
        if(selected!==policyName){
          await chooseReadyOption(page,policySelect,policyName,{check:currentPolicy,step:stage});
        }
        assert.equal(await policySelect.locator('.ant-select-selection-item').getAttribute('title'),policyName,'the published import is selected');
        await preview.waitFor();
        const attachment=drawer.getByText(scenario.interface+' · 已确认',{exact:true});
        if(!await attachment.isVisible()){
          const recheck=drawer.getByRole('link',{name:'去确认接口',exact:true});
          await Promise.race([attachment.waitFor(),recheck.waitFor()]);
          if(!await attachment.isVisible()){
            await verifyAttachedInterface(scenario,drawer);
            // An already confirmed interface can become fresh after this
            // drawer took its snapshot. Reopening reads that exact attachment.
            await open();
            await policySelect.locator('.ant-select-selection-item').waitFor();
            if(await policySelect.locator('.ant-select-selection-item').getAttribute('title')!==policyName){
              await chooseReadyOption(page,policySelect,policyName,{check:currentPolicy,step:stage});
            }
          }
        }
        await attachment.waitFor();
      } else {
        await drawer.getByText('恢复直连（解绑策略）',{exact:true}).click();
      }
      const evidence = {stage, openedAt:new Date().toISOString(), bindingPreparation: []};
      const failures = new AbortController();
      const failedPreparation = page.waitForResponse(async response => {
        const endpoint = new URL(response.url()).pathname;
        if (!['/v1/device-policy:prepare', '/v1/device-policy/preview'].includes(endpoint)) return false;
        const body = await response.json().catch(() => ({}));
        return response.status() >= 400 || ['failed','expired'].includes(body.state);
      }, {timeout:125000});
      const observe = async response => {
        if (failures.signal.aborted) return;
        const pathname = new URL(response.url()).pathname;
        if (!['/v1/current-intent', '/v1/device-policy:prepare', '/v1/device-policy/preview'].includes(pathname)) return;
        const data = await response.json().catch(() => ({}));
        if (failures.signal.aborted) return;
        evidence.bindingPreparation.push({at:new Date().toISOString(), endpoint:pathname, http:response.status(), state:data.state,
          reason:data.reason, nativeFailure:data.failureCode, metadata:data.metadata,
          preparationId:data.preparationId, ready:!!data.planHash});
        save();
      };
      report.steps.push(evidence);
      page.on('response', observe);
      const confirm=drawer.getByRole('button',{name:policyName?'确认并下发':'确认恢复直连',exact:true});
      try {
        const previewButton = drawer.getByRole('button', { name: /预览变更/ });
        await Promise.race([
          (async () => {
            await previewButton.click();
            await confirm.waitFor({timeout:125000});
          })(),
          failedPreparation.then(async response => {
            const body = await response.json().catch(() => ({}));
            await drawer.getByRole('button', {name:/预览变更/}).first().waitFor({timeout:5000}).catch(() => {});
            throw Error(JSON.stringify({endpoint:new URL(response.url()).pathname, http:response.status(),
              reason:body.reason, state:body.state, failureCode:body.failureCode, metadata:body.metadata}));
          }),
        ]);
        evidence.dialog = await drawer.innerText();
        await shot('import-binding-confirmation-' + scenario.format);
        save();
      } catch (error) {
        evidence.dialog = await drawer.innerText().catch(() => '');
        evidence.actions = await drawer.getByRole('button').allTextContents().catch(() => []);
        await shot('import-binding-confirmation-unavailable-' + scenario.format);
        save();
        throw error;
      } finally {
        failures.abort();
        page.off('response', observe);
      }
      if (pfOnly || birdDraftOnly) return undefined;
      const written=page.waitForResponse(res=>new URL(res.url()).pathname==='/v1/device-policy:submit'&&res.request().method()==='POST');
      await confirm.click();
      const response=await written;
      const output=await response.json();
      assert.equal(response.status(),200,JSON.stringify(output));
      return output.work||output;
    }
    if(birdDraftOnly){
      const scenario=scenarios[0];
      const earlier=JSON.parse(fs.readFileSync(path.join(lab,'browser-import.json'),'utf8'));
      const publishedResource=earlier.steps.findLast(row=>row.stage==='read actual binding and draft base bird-static.v1')?.policy?.resourceId;
      const policy=await request('/v1/policy-package',{tenantId,resourceId:publishedResource});
      const draft=Buffer.from(policy.draftJson||'','base64');
      assert.equal(policy.publishedRevision,'1','use the earlier published import');
      assert.equal(hash(draft),policy.draftSha256,'the existing import draft is intact');
      assert(JSON.parse(draft).nativeImports.some(item=>item.format===scenario.format),'the existing import has BIRD provenance');
      stage='review existing BIRD import on the verified attachment';
      await changeBinding(scenario,policy.name,policy);
      report.targetedBIRD={result:'preview-ready',resourceId:publishedResource,revision:policy.publishedRevision};
      report.finishedAt=new Date().toISOString();save();
      return;
    }
    for(const scenario of scenarios){
      stage='read original rules '+scenario.format;
      const {scope,subject,format}=scenario;
      const completed = (resume || recoverExistingBoot || recoverAfterHome) && report.works.find(row => row.format === format);
      if (completed) {
        assert.deepEqual(completed.subject, subject, 'resume the same registered client');
        const active = await observeTarget(subject);
        assert.equal(active.binding?.policy?.resourceId, completed.policy.resourceId);
        assert.equal(active.binding?.policy?.revision, completed.publishedPolicyRevision);
        assert.equal(completed.afterDeclarationSha256, completed.originalDeclarationSha256);
        if(!recoverExistingBoot&&!recoverAfterHome){
          assert.equal(await originalDeclarationDigest(scenario), completed.originalDeclarationSha256);
          assert.equal((await http(scenario,'on-resume')).site?.source, report.http[format].after.site.source);
          await waitInstallation(completed, scope);
        }
        continue;
      }
      report.http[format]={before:await http(scenario,'before')};save();
      stage='read actual binding and draft base '+format;
      const state=await observeTarget(subject);
      assert(state.preparationAvailable&&!state.meshManaged,'usable independent device target');
      const attached=state.binding?.managed===true?state.binding.policy?.resourceId:undefined;
      assert(state.binding?.managed!==true||attached,'existing managed binding is missing its policy package');
      const existingPFDraft = path.join(lab,'pf-targeted-existing-draft.json');
      const unfinished = (resume && report.steps.findLast(row => row.stage === 'read actual binding and draft base '+format)?.policy)
        || (pfOnly && fs.existsSync(existingPFDraft) ? JSON.parse(fs.readFileSync(existingPFDraft,'utf8')) : undefined);
      const creation = attached || unfinished ? undefined
        : await post('/v1/policy-packages',{tenantId,name:'复制导入 '+format,operationId:crypto.randomUUID()});
      const policyScope={tenantId,resourceId:attached||unfinished?.resourceId||creation?.resourceId};
      assert(policyScope.resourceId,'policy package for copy');
      const policy=await request('/v1/policy-package',policyScope);
      if (unfinished) {
        assert.equal(policy.revision, unfinished.baseRevision, 'resume the recorded draft revision');
        assert.equal(policy.draftSha256, unfinished.baseSha256, 'resume the recorded draft digest');
      }
      const baseRevision=policy.revision||'0';
      const originalBytes=Buffer.from(policy.draftJson||'','base64');
      assert(!policy.archived&&policy.name&&originalBytes.length&&hash(originalBytes)===policy.draftSha256,'actual current draft and digest');
      const originalBody=JSON.parse(originalBytes);
      report.steps.push({stage,policy:{...policyScope,baseRevision,baseSha256:policy.draftSha256,
        publishedRevision:policy.publishedRevision||'0',reused:!!attached,previousBinding:state.binding}});save();
      stage='read original rules '+format;
      const originalDeclarationSha256=await originalDeclarationDigest(scenario);
      const original=await request('/v1/native-import/sources',scope);
      const selection=original.sources.find(source=>source.format===format);
      assert(selection?.sourceId,JSON.stringify(original));
      const source={...scope,sourceId:selection.sourceId};
      const catalog=format==='opnsense-filter.v1'?await readPFSourceFromNode(scenario,source):
        await pollJob(await post('/v1/native-import/jobs',{...source,sourceOnly:true}));
      report.steps.push({stage,result:catalog});save();
      assert.equal(catalog.state,'ready',JSON.stringify(catalog));
      const row=catalog.rows.find(row=>row.copyable&&row.rules.some(rule=>format==='bird-static.v1'?
        rule.destinations?.includes(scenario.destination+'/32'):rule.sources?.includes(scenario.address+'/32')));
      assert(row,format+' has a corresponding copyable native rule');
      stage='map native sources and destinations '+format;
      const fingerprints=row.rules.map(rule=>rule.outletFingerprint).filter(Boolean);
      let outlets, originalIDs, exit;
      for(let tick=0;tick<12;tick++){
        outlets=(await request('/v1/native-import/egresses',scope)).egresses||[];
        originalIDs=outlets.filter(egress=>egress.outletFingerprints?.some(value=>fingerprints.includes(value))).map(egress=>egress.id);
        exit=outlets.find(egress=>egress.nativeInterface===scenario.nativeExit);
        if(originalIDs.length&&exit)break;
        await delay(3000);
      }
      const fresh=(await request('/v1/inventory',{tenantId,nodeId:scope.nodeId,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'})).items
        .map(item=>item.observedInterface).filter(item=>item&&['wan','vtnet1','tun0','tun1','tun2','wg0'].includes(item.interface.nativeName))
        .map(item=>({name:item.interface.nativeName,config:item.interface.nativeConfigId,link:item.interface.link,observationBootID:item.observation?.bootId,
          confirmationBootID:item.identityResolution?.confirmation?.bootId,confirmationID:item.identityResolution?.confirmation?.nativeConfigId,
          identity:item.identityResolution?.state,egressPaths:item.egressPaths}));
      report.steps.push({stage,observation:{outlets,originalIDs,exit,fresh}});save();
      assert(originalIDs.length,format+' current outlet mapping');
      assert(exit,format+' new native outlet');
      stage='copy selected rule through authenticated browser '+format;
      const currentDraft=await request('/v1/policy-package',policyScope);
      assert.equal(currentDraft.revision||'0',baseRevision,'draft revision remains pinned from before the source scan');
      assert.equal(currentDraft.draftSha256,policy.draftSha256,'draft digest remains pinned from before the source scan');
      const copied=await pollJob(await post('/v1/native-import/jobs',{...source,policyResourceId:policy.resourceId,
        sourceCatalogJobId:catalog.jobId,catalogSha256:catalog.catalogSha256,selectionIds:[row.selectionId],
        baseRevision,baseSha256:policy.draftSha256,egressIds:originalIDs,subjectRefs:[subject]}));
      report.steps.push({stage,jobId:copied.jobId,state:copied.state,sourceCatalogJobId:catalog.jobId,
        baseRevision,baseSha256:policy.draftSha256,candidateSha256:copied.candidateSha256});save();
      assert.equal(copied.state,'ready',JSON.stringify(copied));
      assert.equal(copied.baseRevision||'0',baseRevision,'copy pins exactly the observed draft revision');
      const copiedBytes=Buffer.from(copied.candidateJson,'base64');
      assert.equal(hash(copiedBytes),copied.candidateSha256);
      const edited=JSON.parse(copiedBytes);
      const provenance=edited.nativeImports?.at(-1);
      assert.equal(edited.nativeImports?.length,(originalBody.nativeImports||[]).length+1,'copy adds one provenance record');
      assert(provenance?.format===format&&provenance.nodeId===scope.nodeId&&provenance.selections?.includes(row.selectionId),'copy provenance matches selected native scope');
      const imported=edited.rules.filter(rule=>provenance.ruleIds?.includes(rule.id));
      assert(imported.length===1&&imported[0].action.kind==='route'&&imported[0].match.sources?.length===1&&
        imported[0].match.sources[0]===scenario.address+'/32','one imported route scoped to the selected device');
      const previous=imported[0].action.egress;
      assert(originalIDs.includes(previous),'the copied rule preserves its native mapped outlet');
      assert.notEqual(previous,exit.id,'actual outlet change');
      stage='save copied native rule to the policy draft '+format;
      const savedCopy=await post('/v1/policy-package:update',{...policyScope,expectedRevision:baseRevision,
        expectedDraftSha256:policy.draftSha256,draftJson:copied.candidateJson});
      assert.equal(savedCopy.draftSha256,copied.candidateSha256,'saved copy digest');
      assert(BigInt(savedCopy.revision)>BigInt(baseRevision),'copy advanced the actual draft revision');
      stage='edit only the copied rule outlet '+format;
      imported[0].action.egress=exit.id;
      // Give the imported exact-source rule precedence without removing or
      // changing the relative evaluation order of any existing rule.
      const retained=edited.rules.filter(rule=>rule!==imported[0]).sort((left,right)=>left.order-right.order);
      edited.rules=[imported[0],...retained];
      edited.rules.forEach((rule,index)=>{rule.order=(index+1)*10});
      const editedBytes=Buffer.from(JSON.stringify(edited));
      const savedEdit=await post('/v1/policy-package:update',{...policyScope,expectedRevision:savedCopy.revision,
        expectedDraftSha256:savedCopy.draftSha256,draftJson:editedBytes.toString('base64')});
      assert.equal(savedEdit.draftSha256,hash(editedBytes),'saved edited draft digest');
      stage='publish imported draft from console '+format;
      await page.goto(origin+'/policies?'+new URLSearchParams(policyScope),{waitUntil:'domcontentloaded'});
      await page.getByRole('button',{name:(policy.publishedRevision||'0')==='0'?'预览首个版本':'预览变更',exact:true}).click();
      const plan=page.getByRole('dialog').last();
      await shot('import-preview-'+format);
      const published=page.waitForResponse(res=>new URL(res.url()).pathname==='/v1/intent:submit'&&res.request().method()==='POST');
      await plan.getByRole('button',{name:'发布版本',exact:true}).click();
      const publication=await published;
      const publicationResponse=await publication.json();
      assert.equal(publication.status(),200,JSON.stringify(publicationResponse));
      await plan.waitFor({state:'hidden'});
      const current=await request('/v1/policy-package',policyScope);
      assert(BigInt(current.publishedRevision)>BigInt(policy.publishedRevision||'0'),'published policy revision advanced');
      stage='apply imported policy to device '+format;
      const binding=await changeBinding(scenario,current.name,current);
      if (pfOnly) {
        report.targetedPF = {result:'preview-ready', resourceId:policy.resourceId, revision:current.publishedRevision};
        report.finishedAt = new Date().toISOString();save();
        return;
      }
      const record={format,scope,sourceId:source.sourceId,sourceSha256:catalog.catalogSha256,nativeDeclarationSha256:provenance.sourceSha256,
        originalDeclarationSha256,
        jobId:catalog.jobId,copyJobId:copied.jobId,policy:policyScope,work:binding,publication:publicationResponse,
        reusedPolicy:!!attached,baseRevision,baseSha256:policy.draftSha256,copyRevision:savedCopy.revision,copySha256:savedCopy.draftSha256,
        editedDraftRevision:savedEdit.revision,editedDraftSha256:savedEdit.draftSha256,publishedPolicyRevision:current.publishedRevision,
        importedRuleId:imported[0].id,nativeSource:previous,target:exit.id,subject};
      report.works.push(record);save();
      stage='signed installation '+format;
      await waitInstallation(record,scope);
      const active=await observeTarget(subject);
      assert.equal(active.binding?.policy?.resourceId,policyScope.resourceId,'installed role points to the copied policy');
      assert.equal(active.binding.policy.revision,current.publishedRevision,'installed role references the edited published version');
      const after=await http(scenario,'after');
      report.http[format].after=after;save();
      assert.equal(after.http,200);
      assert(after.site?.source,'actual site request');
      const before=report.http[format].before;
      assert(before.site?.source?before.site.source!==after.site.source:before.http!==after.http,format+' changed HTTP result or source outlet');
      stage='compare original declarations after install '+format;
      record.afterDeclarationSha256=await originalDeclarationDigest(scenario);save();
      assert.equal(record.afterDeclarationSha256,record.originalDeclarationSha256,format+' original declarations preserved after install');
    }
    if(installOnly){
      assert.equal(report.works.length,3,'all three native imports must have installed');
      report.importsInstalledAt=new Date().toISOString();save();
      return;
    }
    const houseAfter=path.join(lab,'browser-home.json');
    const house=recoverAfterHome&&fs.existsSync(houseAfter)?JSON.parse(fs.readFileSync(houseAfter,'utf8')):null;
    const combined=house?.works?.findLast(record=>record.readback?.routedInstallation?.phase===confirmed);
    stage='capture boot identities before native recovery';
    const boot=async scenario=>{
      const inventory=await request('/v1/inventory',{tenantId,nodeId:scenario.scope.nodeId,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
      const iface=inventory.items.map(row=>row.observedInterface).find(row=>row?.interface?.nativeName===scenario.interface);
      return iface?.observation?.bootId;
    };
    const originalBoot=recoverExistingBoot?report.recovery.bootBefore:{};
    if(!recoverExistingBoot){
      for(const scenario of scenarios) originalBoot[scenario.alias]=await boot(scenario);
      assert(Object.values(originalBoot).every(Boolean),'observed pre-reboot identity');
      stage='restart both enrolled test gateways';
      const installFixture=await command('openwrt','umask 077; cp /tmp/personallab /sbin/swy-lab-transport && cp /tmp/enrollment-transport /sbin/swy-lab-enrollment-transport && wget -q -O /etc/init.d/swy-lab-underlay http://10.0.2.2:18117/wrt-underlay-boot.sh && chmod 700 /etc/init.d/swy-lab-underlay && /etc/init.d/swy-lab-underlay enable');
      assert.equal(installFixture.code,0,'persistent test tunnel service');
      const installPFTransport=await command('opnsense','umask 077; cp /tmp/enrollment-transport /conf/swy-lab-enrollment-transport && fetch -q -o /usr/local/etc/rc.d/swy_lab_transport http://10.0.2.2:18117/pf-underlay-boot && chmod 700 /usr/local/etc/rc.d/swy_lab_transport && sysrc swy_lab_transport_enable=YES');
      assert.equal(installPFTransport.code,0,'persistent PF fixture transport');

      const requests=await Promise.all(['opnsense','openwrt'].map(node=>command(node,'sync; (sleep 3; reboot) </dev/null >/tmp/swy-lab-reboot.out 2>&1 &')));
      assert(requests.every(row=>row.code===0),'reboot requested for both routers');
      report.recovery={bootBefore:originalBoot,bootAfter:{},confirmed:{}};
      save();
    }
    const readyShells=new Set();
    async function confirmRebootedPFInterface(scenario,bootId){
      const query={...scenario.scope,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'};
      const lookup=async()=>(await request('/v1/inventory',query)).items.map(row=>row.observedInterface)
        .find(row=>row?.interface?.nativeName==='wg1');
      for(let attempt=0;attempt<2;attempt++){
        const row=await lookup();
        assert(row?.observation?.bootId===bootId&&row.freshness==='INVENTORY_FRESHNESS_FRESH',
          'wg1 must be reported with the new boot identity before confirmation');
        const old=row.identityResolution.confirmation;
        const trace={at:new Date().toISOString(),scope:scenario.scope,interface:'wg1',attempt:attempt+1,
          observedBootId:bootId,previousConfirmationBootId:old?.bootId,expectedRevision:old?.revision||'0'};
        (report.recovery.interfaceConfirmation??=[]).push(trace);save();
        if(row.identityResolution.state==='INVENTORY_IDENTITY_STATE_CONFIRMED'){
          assert.equal(old.bootId,bootId);
          trace.state='already confirmed for the new boot';save();return;
        }
        const proof=row.observation;
        try{
          await post('/v1/inventory/interface:confirm',{...scenario.scope,ingressPointId:proof.ingressPointId,
            sourceKind:proof.sourceKind,sourceKey:proof.sourceKey,interfaceId:row.interface.interfaceId,
            expectedRevision:trace.expectedRevision,observationSha256:proof.observationSha256,operationId:crypto.randomUUID()});
        }catch(error){
          trace.result=report.errorResponse;save();
          if(error.status!==409||error.reason!=='INVENTORY_CHANGED'||attempt!==0)throw error;
          delete report.errorResponse;
          continue;
        }
        const confirmed=await lookup();
        assert.equal(confirmed?.identityResolution?.state,'INVENTORY_IDENTITY_STATE_CONFIRMED');
        assert.equal(confirmed.identityResolution.confirmation.bootId,bootId);
        assert(BigInt(confirmed.identityResolution.confirmation.revision)>BigInt(trace.expectedRevision));
        trace.result={http:200,bootId,revision:confirmed.identityResolution.confirmation.revision};save();return;
      }
    }
    for(const scenario of scenarios){
      stage='observe new boot and restored traffic '+scenario.format;
      let id;
      for(let tick=0;tick<76;tick++){
        await delay(2400);
        id=await boot(scenario);
        if(id&&id!==originalBoot[scenario.alias])break;
      }
      assert(id&&id!==originalBoot[scenario.alias],'fresh node boot identity');
      report.recovery.bootAfter[scenario.alias]=id;
      const gateway=scenario.alias==='dorm-router'?'openwrt':'opnsense';
      if(!readyShells.has(gateway)){
        const reconnected=await command(gateway,undefined,{reconnect:true});
        assert.equal(reconnected.code,0,'reattach the authenticated test console after the signed new boot observation');
        (report.recovery.consoleReconnects??=[]).push({gateway,at:new Date().toISOString(),pass:true});save();
        readyShells.add(gateway);
        if(gateway==='opnsense')await confirmRebootedPFInterface(scenario,id);
      }
      const restored=await http(scenario,'rebooted');
      report.http[scenario.format].rebooted=restored;save();
      assert.equal(restored.http,200);
      assert.equal(restored.site?.source,report.http[scenario.format].after.site.source);
      const prior=report.works.find(row=>row.format===scenario.format);
      const restoredDeclarationSha256=await originalDeclarationDigest(scenario);
      assert.equal(restoredDeclarationSha256,prior.originalDeclarationSha256,'original native declarations preserved through reboot');
      const prepared=await pollJob(await post('/v1/native-import/jobs',{...scenario.scope,sourceId:prior.sourceId,sourceOnly:true}));
      assert.equal(prepared.state,'ready');
      const originalCatalog=report.steps.find(row=>row.stage==='read original rules '+scenario.format).result;
      if(scenario.format==='opnsense-filter.v1'){
        // The catalogue fingerprints the whole XML document. The source proof
        // comes from the unchanged external declaration digest above.
        const semanticRows=rows=>rows.filter(row=>row.copyable).map(row=>row.rules);
        assert.deepEqual(semanticRows(prepared.rows),semanticRows(originalCatalog.rows),'original copyable PF declarations preserved');
      } else {
        assert.equal(prepared.catalogSha256,prior.sourceSha256,'original native source digest preserved');
      }
      const recoveredNodeWork=report.works.findLast(row=>row.scope.nodeId===scenario.scope.nodeId);
      const currentIncludesNode=combined?.readback.routedInstallation.nodes?.some(node=>node.nodeId===scenario.scope.nodeId&&
        node.namespaceId===scenario.scope.namespaceId);
      const work=currentIncludesNode?{...combined.work,planHash:combined.work.planHash||combined.readback.planHash,resourceId:house.policyScope.resourceId}:recoveredNodeWork.work;
      const recoveryRecord={work};
      await waitInstallation(recoveryRecord,scenario.scope);
      report.recovery.confirmed[scenario.format]={bootId:id,sourceSha256:prepared.catalogSha256,
        originalDeclarationSha256:restoredDeclarationSha256,workId:prior.work.workId,recoveryInstallation:recoveryRecord};save();
    }
    if(recoverAfterHome){
      stage='archive an unused policy after recovery';
      const name='验收归档策略';
      const created=await post('/v1/policy-packages',{tenantId,name,operationId:crypto.randomUUID()});
      const scope={tenantId,resourceId:created.resourceId};
      const draft=await request('/v1/policy-package',scope);
      assert.equal(draft.name,name);
      const archived=await post('/v1/policy-package:update',{...scope,expectedRevision:draft.revision,archived:true});
      assert.equal(archived.archived,true);
      report.governance={archived:[archived.resourceId],retainedActiveImports:report.works.map(row=>row.policy.resourceId)};save();
      report.finishedAt=new Date().toISOString();save();
      return;
    }
    report.governance={unbound:[],archived:[],retainedExisting:[]};
    for(const scenario of scenarios){
      stage='unbind imported device '+scenario.device;
      const governed=report.works.find(row=>row.format===scenario.format);
      const active=await observeTarget(scenario.subject);
      assert(active.binding?.managed&&active.binding.policy?.resourceId===governed.policy.resourceId,'only remove the binding applied by this rehearsal');
      const record={format:scenario.format,subject:scenario.subject,work:await changeBinding(scenario)};
      report.governance.unbound.push(record);save();
      await waitInstallation(record,scenario.scope);
      const released=await observeTarget(scenario.subject);
      assert.equal(released.binding?.managed,false,'confirmed release leaves the imported device unmanaged');
      const original=await http(scenario,'unbound');
      report.http[scenario.format].unbound=original;save();
      const published=report.http[scenario.format].after;
      assert(original.site?.source!==published.site.source||original.http!==published.http,'unbind changes the applied route');
      if(!governed.reusedPolicy){
        const baseline=report.http[scenario.format].before;
        assert.equal(original.http,baseline.http,'unbound device returns to original HTTP behavior');
        assert.equal(original.site?.source,baseline.site?.source,'unbound device returns to original egress');
      }
      assert.equal(await originalDeclarationDigest(scenario),governed.originalDeclarationSha256,'original declarations preserved after unbind');
    }
    for(const {policy,reusedPolicy} of report.works){
      if(reusedPolicy){
        if(!report.governance.retainedExisting.includes(policy.resourceId))report.governance.retainedExisting.push(policy.resourceId);
        continue;
      }
      stage='archive rehearsal-created policy '+policy.resourceId;
      const settings=await request('/v1/policy-package',policy);
      const archived=await post('/v1/policy-package:update',{...policy,expectedRevision:settings.revision,archived:true});
      assert.equal(archived.archived,true,'only the draft created for this rehearsal is archived');
      report.governance.archived.push(archived.resourceId);save();
    }
    report.finishedAt=new Date().toISOString();save();
  } catch(error) {
    report.failure={stage,reason:error.message.split('\n')[0],callLog:error.message.split('\n').slice(1,10).join('\n')};save();
    throw error;
  } finally {await browser.close()}
}
main().catch(error=>{console.error(error.message.split('\n')[0]);process.exitCode=1});
