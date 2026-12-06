'use strict';
// Re-verify the signed device-policy targets of company-router and dorm-router
// after the dual-underlay fixture fix (dnsmasq-pf.json idleTimeoutSeconds
// 60 -> 3600). The binding-stage verification seeded the controller's stored
// model with the old value; a fresh target:verify registration makes the node
// re-derive its policy profile from the fixed declaration and report it.
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert');
const crypto=require('node:crypto');
const {X509Certificate}=crypto;
const {setTimeout:delay}=require('node:timers/promises');
const {chromium}=require(process.env.SWY_PLAYWRIGHT);
const {waitForLogin,waitForInterfaceDirectory}=require('./official-login.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB,origin='https://192.168.10.14:8445',tenantId='tenant-a';
const state={startedAt:new Date().toISOString(),targets:[]};
const save=()=>fs.writeFileSync(path.join(lab,'verify-signed-targets.json'),JSON.stringify(state,null,2)+'\n',{mode:0o600});
const roster=JSON.parse(fs.readFileSync(path.join(lab,'browser-progress.json'))).nodes;
async function main() {
  const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
  const spki=crypto.createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
  const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:[
    '--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--ignore-certificate-errors-spki-list='+spki
  ]});
  try {
    const context=await browser.newContext({viewport:{width:1440,height:900}});
    await context.route('**/*',r=>new URL(r.request().url()).origin===origin?r.continue():r.abort());
    const page=await context.newPage();
    page.setDefaultTimeout(22000);
    await waitForLogin(page,origin);
    await page.locator('input[name=identifier]').fill('admin');
    await page.locator('input[name=password]').fill('admin');
    await page.locator('input[name=password]').press('Enter');
    await page.waitForURL('**/subjects');
    await waitForInterfaceDirectory(page,roster);
    async function request(uri,payload={},method='GET'){
      const entry=await page.evaluate(async ({uri,payload,method})=>{
        const r=await fetch(method==='GET'?uri+'?'+new URLSearchParams(payload):uri,{
          method,cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(16000),
          ...(method==='POST'?{headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)}:{})
        });
        return {status:r.status,body:await r.json().catch(()=>null)};
      },{uri,payload,method});
      if(entry.status!==200){
        const error=Error(uri+' '+entry.status+' '+JSON.stringify(entry.body));
        error.status=entry.status;error.body=entry.body;throw error;
      }
      return entry.body;
    }
    const post=(uri,body)=>request(uri,body,'POST');
    const clients=async node=>(await request('/v1/inventory',{tenantId,nodeId:node.nodeId,kind:'INVENTORY_CATALOG_KIND_CLIENTS',pageSize:'100'})).items.map(x=>x.discoveredClient).filter(Boolean);
    for(const [alias,ip] of [['company-router','10.64.20.15/32'],['dorm-router','10.64.10.15/32']]){
      const node=roster.find(x=>x.alias===alias);
      assert(node,'roster has '+alias);
      const observed=(await clients(node)).find(x=>x.candidate.addresses.includes(ip));
      assert(observed?.registeredSubject,alias+' registered client '+ip);
      const subject={tenantId,nodeId:node.nodeId,ingressPointId:observed.observation.ingressPointId,subjectId:observed.registeredSubject.subjectId};
      const initial=await post('/v1/device-policy/target:verify',{subject,operationId:crypto.randomUUID()});
      let latest=initial;
      for(let i=0;latest.state==='pending'&&i<60;i++){
        await delay(1900);
        latest=await request('/v1/device-policy/target',{tenantId,nodeId:node.nodeId,namespaceId:'root',registrationId:initial.registrationId});
      }
      state.targets.push({alias,ip,registrationId:initial.registrationId,final:latest});save();
      assert.equal(latest.state,'registered',alias+' '+JSON.stringify(latest));
      console.log(JSON.stringify({at:new Date().toISOString(),alias,registrationId:initial.registrationId,state:latest.state}));
    }
  } finally {
    await browser.close().catch(()=>{});
  }
}
main().catch(error=>{console.error(error);process.exitCode=1;});