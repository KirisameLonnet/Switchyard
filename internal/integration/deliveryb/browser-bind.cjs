'use strict';
const { chooseReadyOption, resourceDirectory } = require('./acceptance-selection.cjs');
const {waitForLogin,waitForInterfaceDirectory}=require('./official-login.cjs');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict'),net=require('node:net');
const {createHash,X509Certificate}=require('node:crypto');
const {chromium}=require(process.env.SWY_PLAYWRIGHT),{setTimeout:delay}=require('node:timers/promises');
const lab=process.env.SWITCHYARD_PERSONAL_LAB,origin='https://192.168.10.14:8445',tenantId='tenant-a';
const roster=JSON.parse(fs.readFileSync(path.join(lab,'browser-devices.json'))).nodes;
const actions=[['company-router','10.64.20.12','bind'],['company-router','10.64.20.12','unbind'],['company-router','10.64.20.11','bind']];
const file=path.join(lab,'browser-local-policies.json');
const result=fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):{startedAt:new Date().toISOString(),works:[],http:[],screenshots:[]};
const save=()=>fs.writeFileSync(file,JSON.stringify(result,null,2)+'\n',{mode:0o600});
async function run(){
 const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
 const spki=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
 const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:['--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--ignore-certificate-errors-spki-list='+spki]});
 let stage='login', page;
 try {
  const context=await browser.newContext({viewport:{width:1440,height:900}});
  await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
  page=await context.newPage();page.setDefaultTimeout(15000);
  result.requests=[];
  page.on('response',async response=>{
    const url=new URL(response.url());
    if(!/\/v1\/device-policy(?::|\/)/.test(url.pathname))return;
    let body=await response.json().catch(()=>null);
    if(response.ok()&&body){body={state:body.state,status:body.status,preparationAvailable:body.preparationAvailable,targetVerificationAvailable:body.targetVerificationAvailable,meshManaged:body.meshManaged,nodeRevision:body.nodeRevision};}
    result.requests.push({method:response.request().method(),path:url.pathname,status:response.status(),body});save();
  });
  const req=async (endpoint, query)=>page.evaluate(async ({endpoint,query})=>{
    const r=await fetch(endpoint+'?'+new URLSearchParams(query),{credentials:'same-origin',cache:'no-store'});
    return {status:r.status,body:await r.json().catch(()=>null)};
  },{endpoint,query});
  const shot=async(name)=>{
    const dir=process.env.SWY_OFFICIAL_SCREENSHOTS;
    if(!dir)return;
    await page.screenshot({path:path.join(dir,name+'.png'),animations:'disabled'});
    result.screenshots.push(name+'.png');save();
  };
  await waitForLogin(page,origin);
  await page.locator('input[name="identifier"]').fill('admin');
  await page.locator('input[name="password"]').fill('admin');
  await page.locator('input[name="password"]').press('Enter');
  await page.waitForURL('**/subjects');
    await waitForInterfaceDirectory(page,roster);
  const directory=await req('/v1/console/resources',{tenantId});
  assert(directory.body?.resources?.some(r=>r.kind==='policy'&&r.revision!=='0'&&r.alias==='验收阻断策略'),'published policy exists');
  const waitWork=async work=>{
    const keys={tenantId,resourceId:work.resourceId,workId:work.workId};
    for(let i=0;i<40;i++){
      const read=await req('/v1/commit-work',keys);
      work.readback=read;
      const phase=read.body?.work?.routedInstallation?.phase||read.body?.routedInstallation?.phase;
      if(phase==='ROUTED_INSTALLATION_PHASE_CONFIRMED'){work.confirmed=true;save();return}
      if(read.status>=400)throw Error('readback status '+read.status);
      if(i%5===0)save();
      await delay(3000);
    }
    throw Error('native Work did not confirm: '+work.workId);
  };
  const probe=(node,token)=>new Promise((resolve,reject)=>{
    const socket=net.createConnection(path.join(lab,'control.sock'));
    let raw='';
    socket.on('error',reject);
    socket.on('connect',()=>socket.write(JSON.stringify({node,timeout:20000,command:'wget -S -T 6 -O - http://203.0.113.10/local-'+token+' 2>&1'})+'\n'));
    socket.on('data',x=>raw+=x);
    socket.on('end',()=>{try{
      const view=JSON.parse(raw);
      if(!view.ok)throw Error(view.error);
      resolve({code:view.result.code,http200:/HTTP\/1.1 200/.test(view.result.output),output:view.result.output});
    }catch(error){reject(error)}});
  });
  for(const [alias,address,action] of actions){
    if(result.works.some(w=>w.alias===alias&&w.address===address&&w.action===action&&w.confirmed))continue;
    const site=alias==='company-router'?'pf':'wrt', device='lan-'+site+'-'+(Number(address.split('.').at(-1))-10);
    stage='baseline traffic '+alias+' '+address+' '+action;
    const before=await probe(device,'before-'+Date.now());
    assert.equal(before.http200,action==='bind',before.output);
    stage='interface '+alias+' '+address;
    const node=roster.find(n=>n.alias===alias),nodeId=node.nodeId;
    const inventory=await req('/v1/inventory',{tenantId,nodeId,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'});
    const client=inventory.body?.items?.map(x=>x.discoveredClient).find(x=>x.candidate?.addresses?.includes(address+'/32'));
    assert(client?.interface?.nativeName,'client and interface '+address);
    const iface=client.interface.nativeName;
    const attachment=()=>req('/v1/inventory',{tenantId,nodeId,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'});
    const picked=reply=>reply.body?.items?.map(x=>x.observedInterface).find(row=>
      row?.interface?.interfaceId===client.candidate.interfaceId && row.observation?.sourceKey===client.observation.sourceKey &&
      row.observation?.ingressPointId===client.observation.ingressPointId);
    const active='INVENTORY_FRESHNESS_FRESH', confirmed='INVENTORY_IDENTITY_STATE_CONFIRMED';
    let interfaceRef;
    for(let attempt=0;attempt<20;attempt++){
      const catalog=await attachment();
      if(catalog.status===200){
        interfaceRef=picked(catalog);
        if(interfaceRef?.freshness===active)break;
      }
      await delay(2000);
    }
    assert.equal(interfaceRef?.freshness,active,'wait for the exact observed ingress');
    if(interfaceRef.identityResolution?.state!==confirmed){
      let reply=null;
      for(let confirmAttempt=0;confirmAttempt<3;confirmAttempt++){
        await page.goto(origin+'/nodes?'+new URLSearchParams({tenantId,nodeId}),{waitUntil:'domcontentloaded'});
        await page.getByRole('button',{name:'查看接口 '+iface,exact:true}).first().click();
        const drawer=page.getByRole('dialog',{name:'接口详情',exact:true});
        await drawer.getByRole('button',{name:'确认此接口',exact:true}).click({timeout:40000});
        const saveConfirmation=page.getByRole('button',{name:'确认并保存',exact:true});
        const [response]=await Promise.all([
          page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/inventory/interface:confirm'&&r.request().method()==='POST'),
          saveConfirmation.click()
        ]);
        reply=response;
        if(reply.status()===200){await saveConfirmation.waitFor({state:'hidden'});break;}
        assert(reply.status()===409,'browser ingress confirmation attempt '+(confirmAttempt+1));
      }
      assert.equal(reply.status(),200,'browser ingress confirmation');
      interfaceRef=picked(await attachment());
      assert.equal(interfaceRef?.identityResolution?.state,confirmed,'authoritative ingress confirmation');
      (result.interfaceConfirmations??=[]).push({alias,address,interfaceName:iface,status:reply.status(),
        revision:interfaceRef.identityResolution.confirmation?.revision});save();
    }
    stage='locate the registered device by IP '+alias+' '+address+' '+action;
    await page.goto(origin+'/subjects?'+new URLSearchParams({tenantId,nodeId}),{waitUntil:'domcontentloaded'});
    const [searched]=await Promise.all([
      page.waitForResponse(r=>{
        const url=new URL(r.url());
        return url.pathname==='/v1/inventory'&&url.searchParams.get('nodeId')===nodeId&&url.searchParams.get('search')===address;
      }),
      page.getByRole('textbox',{name:'搜索设备名称或 IP',exact:true}).fill(address),
    ]);
    const catalog=await searched.json();
    const subject=catalog.items?.find(row=>row.subject?.subjectId===client.registeredSubject.subjectId);
    (result.searches??=[]).push({alias,address,action,http:searched.status(),found:!!subject});save();
    assert.equal(searched.status(),200,'filtered registered-device list');
    assert(subject?.subject?.registeredClient,'the scoped search includes the same registered device');
    stage='open the searched device workbench '+alias+' '+address+' '+action;
    await page.getByRole('row').filter({hasText:address}).getByRole('button',{name:'设置上网策略',exact:true}).click();
    const drawer=page.getByRole('dialog',{name:'设置上网策略',exact:true});
    const verify=drawer.getByRole('button',{name:/^(核对节点配置|重新核对)$/});
    const preview=drawer.getByRole('button',{name:/预览变更/});
    const decision=await Promise.race([
       verify.waitFor({state:'visible',timeout:50000}).then(()=> 'verify'),
       drawer.locator('.ant-select-selector').first().waitFor({state:'visible',timeout:50000}).then(()=> 'select'),
       drawer.getByText('恢复直连（解绑策略）',{exact:true}).waitFor({state:'visible',timeout:50000}).then(()=> 'select'),
    ]);
    if(decision==='verify') {
      const target=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/device-policy/target:verify'&&r.request().method()==='POST');
      await verify.click();
      const reply=await target;
      result.target={status:reply.status(),body:await reply.json()};save();
      assert.equal(result.target.status,200,JSON.stringify(result.target.body));
    }
    if(action==='unbind'){
      await drawer.getByText('恢复直连（解绑策略）',{exact:true}).click({timeout:70000});
    }else{
      const pick=drawer.locator('.ant-select-selector').first();
      await chooseReadyOption(page,pick,'验收阻断策略',{step:stage,check:()=>resourceDirectory(page,
        {kind:'policy',alias:'验收阻断策略',availability:'ready'})});
    }
    stage='preview the scoped device change '+alias+' '+address+' '+action;
    await preview.waitFor({state:'visible',timeout:50000});
    const [preparation]=await Promise.all([
      page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/device-policy:prepare'&&r.request().method()==='POST',{timeout:60000}),
      preview.click({timeout:50000})
    ]);
    assert.equal(preparation.status(),200,await preparation.text());

    const submit=drawer.getByRole('button',{name:action==='unbind'?'确认恢复直连':'确认并下发',exact:true});
    await submit.waitFor({timeout:35000});
    await shot(alias+'-'+address.replaceAll('.','-')+'-'+action+'-preview');
    const posted=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/device-policy:submit');
    await submit.click();
    const reply=await posted,body=await reply.json();
    assert.equal(reply.status(),200,JSON.stringify(body));
    const work=body.work||body;
    const nodeResource=work.resourceId||body.resourceId;
    const record={alias,address,action,resourceId:nodeResource,workId:work.workId,revision:work.revision,submitStatus:reply.status()};
    assert(record.resourceId&&record.workId,'work identity from '+JSON.stringify(Object.keys(body)));
    result.works.push(record);save(); await waitWork(record);
    stage='live traffic after signed '+action+' '+address;
    const after=await probe(device,'after-'+Date.now());
    result.http.push({alias,address,action,before,after});save();
    assert.equal(after.http200,action==='unbind',after.output);
    await shot(alias+'-'+address.replaceAll('.','-')+'-'+action+'-confirmed');

  }
  delete result.failure;result.finishedAt=new Date().toISOString();save();
 }catch(e){
    result.failure={stage,reason:e.message.split('\n')[0],callLog:e.message.split('\n').slice(1,10).join('\n')};
    if(page){result.failure.visible=await page.getByRole('dialog').last().innerText({timeout:1500}).catch(()=>undefined);
    }save();throw e
 }finally{await browser.close()}
}
run().catch(e=>{console.error(e.message.split('\n')[0]);process.exitCode=1});
