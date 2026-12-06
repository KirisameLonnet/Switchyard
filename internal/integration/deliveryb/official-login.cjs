'use strict';

async function waitForLogin(page, origin) {
  const flow = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === origin && response.request().method() === 'GET' && response.status() === 200 &&
      ['/self-service/login/browser', '/self-service/login/flows'].includes(url.pathname);
  }, { timeout: 60000 });
  const navigation = page.goto(origin + '/login', { waitUntil: 'domcontentloaded', timeout: 60000 });
  await Promise.all([flow, navigation]);
  await page.locator('input[name="identifier"]').waitFor({ state: 'visible', timeout: 30000 });
}

async function waitForInterfaceDirectory(page, nodes) {
  for(const node of nodes){
    const scope={tenantId:'tenant-a',nodeId:node.nodeId,kind:'INVENTORY_CATALOG_KIND_INTERFACES',pageSize:'100'};
    for(let attempt=1;attempt<=12;attempt++){
      const view=await page.evaluate(async values=>{
        const reply=await fetch('/v1/inventory?'+new URLSearchParams(values),{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(10000)});
        const body=await reply.json();
        return {http:reply.status,reason:body.reason,count:body.items?.length};
      },scope);
      console.log(JSON.stringify({at:new Date().toISOString(),gate:'interfaces',node:node.alias,attempt,...view}));
      if(view.http===200&&view.count>0) break;
      if((view.http!==503&&view.http!==200)||attempt===12) throw Error('interface directory verification failed for '+node.alias+' with HTTP '+view.http);
      await new Promise(resolve=>setTimeout(resolve,2500));
    }
  }
}

module.exports = { waitForLogin, waitForInterfaceDirectory };
