'use strict';
const {waitForLogin}=require('./official-login.cjs');
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const {createHash,X509Certificate}=require('node:crypto');
const {chromium}=require(process.env.SWY_PLAYWRIGHT);
const {setTimeout:delay}=require('node:timers/promises');
const lab=process.env.SWITCHYARD_PERSONAL_LAB,origin='https://192.168.10.14:8445',tenantId='tenant-a';
const roster=JSON.parse(fs.readFileSync(path.join(lab,'browser-progress.json'))).nodes;
const store=(value)=>fs.writeFileSync(path.join(lab,'browser-devices.json'),JSON.stringify(value,null,2)+'\n',{mode:0o600});
async function run(){
 const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
 const spki=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
 const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:['--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--ignore-certificate-errors-spki-list='+spki]});
 const result={startedAt:new Date().toISOString(),nodes:[],requests:[],screenshots:[]};
 let stage='login';
 try {
  const context=await browser.newContext({viewport:{width:1440,height:1000}});
  await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
  const page=await context.newPage();page.setDefaultTimeout(14000);
  await waitForLogin(page,origin);
  await page.locator('input[name="identifier"]').fill('admin');
  await page.locator('input[name="password"]').fill('admin');
  await page.locator('input[name="password"]').press('Enter');
  await page.waitForURL('**/subjects');
  const shot=async()=>{};
  page.on('response',r=>{
   const u=new URL(r.url());
   if(['POST','PUT'].includes(r.request().method())&&u.pathname.startsWith('/v1/'))result.requests.push({path:u.pathname,status:r.status()});
  });
  const req=async (endpoint, query)=>page.evaluate(async ({endpoint,query})=>{
    const r=await fetch(endpoint+'?'+new URLSearchParams(query),{credentials:'same-origin',cache:'no-store'});
    return {status:r.status,body:await r.json().catch(()=>null)};
  },{endpoint,query});
  for(const node of roster.filter(n=>n.platform!=="Linux")){
   stage='discovery '+node.alias;
   const target=node.nodeId;
   const company=node.platform==='OPNsense';
   const side=company?'pf':'wrt', zone=company?'20':'10';
   const aliases=new Map([
     ...Array.from({length:5},(_,i)=>['10.64.'+zone+'.'+(11+i)+'/32','lan-'+side+'-'+(i+1)]),
     ...Array.from({length:company?2:3},(_,i)=>['10.66.'+zone+'.'+(11+i)+'/32','wg-'+side+'-'+(i+1)]),
   ]);
   const selectedClients=process.env.SWITCHYARD_PERSONAL_ACTIVE_CLIENTS?.split(/\s+/).filter(Boolean);
   if(selectedClients) for(const [address,alias] of aliases) {
     if(!selectedClients.includes(alias)) aliases.delete(address);
   }
   if(!aliases.size) continue;
   const addresses=[...aliases.keys()];
   const total=addresses.length;
   let records=[];
   for(let attempt=0;attempt<9;attempt++){
    const data=await req('/v1/inventory',{tenantId,nodeId:target,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'});
    records=(data.body?.items||[]).map(x=>x.discoveredClient).filter(x=>x?.candidate?.addresses?.some(a=>addresses.includes(a)));
    if(data.status===200&&records.length===total)break;
    await delay(4000);
   }
   result.nodes.push({nodeId:target,alias:node.alias,discovered:records.map(x=>({address:x.candidate?.addresses?.[0],kind:x.candidate?.kind,alias:x.candidate?.nativeName,registered:!!x.registeredSubject,visibility:x.candidate?.visibility,freshness:x.freshness}))});
   store(result);
   assert.equal(records.length,total,node.alias+' expected device census');
   stage='register from current signed observation '+node.alias;
   for(const address of addresses){
     const result=await page.evaluate(async ({tenantId,nodeId,address,alias})=>{
       for(let attempt=0;attempt<2;attempt++){
         const catalog=await fetch('/v1/inventory?'+new URLSearchParams({tenantId,nodeId,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'}),{cache:'no-store'});
         const item=(await catalog.json()).items?.map(x=>x.discoveredClient).find(x=>x?.candidate?.addresses?.includes(address));
         if(!item)return {status:catalog.status,condition:'missing observation'};
         if(item.registeredSubject)return {status:200,condition:'already registered'};
         const o=item.observation;
         const res=await fetch('/v1/inventory/client:register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
           tenantId,nodeId,namespaceId:o.namespaceId,ingressPointId:o.ingressPointId,sourceKind:o.sourceKind,sourceKey:o.sourceKey,
           observationSha256:o.observationSha256,candidateId:item.candidate.candidateId,alias,operationId:crypto.randomUUID()
         })});
         const body=await res.json();
         if(attempt===1||res.status!==409)return {status:res.status,reason:body.reason};
       }
     },{tenantId,nodeId:target,address,alias:aliases.get(address)});
     assert.equal(result.status,200,JSON.stringify(result));
   }
   const verified=await req('/v1/inventory',{tenantId,nodeId:target,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'});
   assert.equal(verified.body?.items?.filter(x=>x.discoveredClient?.registeredSubject && x.discoveredClient.candidate?.addresses?.some(a=>addresses.includes(a))).length,total,'registered client readback');
   result.nodes.at(-1).registered=verified.body.items.map(x=>x.discoveredClient.registeredSubject);
   store(result);
  }
  if(process.env.SWITCHYARD_SKIP_LOCAL_POLICY_FIXTURE==='1'){
    result.finishedAt=new Date().toISOString();store(result);return;
  }
  stage='local policy create';
  await page.goto(origin+'/policies',{waitUntil:'domcontentloaded'});
  await page.getByRole('button',{name:'新建策略包',exact:true}).first().click();
  const creation=page.getByRole('dialog',{name:'新建策略包'});
  await creation.locator('input').fill('验收阻断策略');
  await creation.getByRole('button',{name:'下一步'}).click();
  await creation.getByRole('button',{name:'保存',exact:true}).click();
  await creation.waitFor({state:'hidden'});
  stage='local policy publish';
  await page.getByRole('button',{name:'预览首个版本',exact:true}).click();
  const preview=page.getByRole('dialog').last();
  await preview.getByRole('button',{name:'发布版本',exact:true}).click();
  await preview.waitFor({state:'hidden'});
  await shot('local-policy-published');
  result.finishedAt=new Date().toISOString();store(result);
 }catch(error){result.failure={stage,reason:error.message.split('\n')[0]};store(result);throw error}finally{await browser.close()}
}
run().catch(e=>{console.error(e.message.split('\n')[0]);process.exitCode=1});
