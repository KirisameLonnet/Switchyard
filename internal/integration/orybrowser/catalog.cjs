// Real Ory, authorization, source catalogs and persisted configuration writes.
const assert = require('node:assert/strict');
module.exports = async (page, mode, stage) => {
 const objects = mode === 'serve-object-library', route = objects ? 'objects' : 'egresses';
 const endpoint = objects ? 'object-library' : 'egress-target';
 const origin = new URL(page.url()).origin;
 stage(`${route}: authorized directory and configuration`);
 await page.goto(`${origin}/${route}?tenantId=tenant-a`);
 const action = objects ? '配置对象库' : '编辑稳定出口';
 await page.getByRole('button',{name:action,exact:true}).click();
 const drawer=page.getByRole('dialog');
 if(objects) {
  await drawer.getByRole('button',{name:/添加地址组/}).click();
  await drawer.getByLabel('地址组名称',{exact:true}).fill('office');
  await drawer.getByLabel('地址范围或组名称',{exact:true}).fill('203.0.113.0/24');
  await drawer.getByLabel('外部地址源',{exact:true}).click();
  await page.locator('.ant-select-item-option').filter({hasText:'import-a'}).click();
  await page.keyboard.press('Escape');
 } else {
  await drawer.getByLabel('出口名称',{exact:true}).fill('常用出口');
  await page.waitForFunction(()=>!document.querySelector('.ant-drawer-footer button.ant-btn-primary')?.disabled);
 }
 await page.screenshot({path:`web/design-review/implementation/${route}-configure-real-api.png`,fullPage: true, animations: 'disabled'});
 stage(`${route}: preview, lost real write acknowledgement and original retry`);
 await page.getByRole('button',{name:'预览变更 →',exact:true}).click();
 await page.getByRole('button',{name:'确认保存',exact:true}).waitFor();
 assert.doesNotMatch(await drawer.innerText(),/PlanHash|幂等键|sourceGeneration/);
 await page.screenshot({path:`web/design-review/implementation/${route}-preview-real-api.png`,fullPage: true, animations: 'disabled'});
 const requests=[];let drop=true, persisted;
 await page.context().route(`**/v1/${endpoint}:submit`,async request=>{
  requests.push(JSON.parse(request.request().postData()));
  if(drop){drop=false; const actual=await request.fetch({headers:{...await request.request().allHeaders(),'sec-fetch-site':'same-origin'}});assert.equal(actual.status(),200);persisted=await actual.json();await request.abort('failed');}else await request.continue();
 });
 await page.getByRole('button',{name:'确认保存',exact:true}).click();
 await drawer.getByText('未收到服务器确认',{exact:true}).waitFor();
 await page.screenshot({path:`web/design-review/implementation/${route}-ack-unknown-real-api.png`,fullPage: true, animations: 'disabled'});
 await page.getByRole('button',{name:'重试本次提交',exact:true}).click();
 await drawer.getByText('已保存',{exact:true}).waitFor();
 assert.equal(requests.length,2);assert.deepEqual(requests[0],requests[1]);assert.equal(persisted.revision,objects?'1':'2');
 await page.screenshot({path:`web/design-review/implementation/${route}-saved-real-api.png`,fullPage: true, animations: 'disabled'});
 await page.locator('.ant-drawer-footer').getByRole('button',{name:'关闭',exact:true}).click();
 await page.getByRole('button',{name:objects?'编辑对象库':'编辑稳定出口',exact:true}).waitFor();
 await page.screenshot({path:`web/design-review/implementation/${route}-data-real-api.png`,fullPage: true, animations: 'disabled'});
 if(objects) {
  stage('audit: actual saved configuration and related installation');
  await page.goto(`${origin}/audit?tenantId=tenant-a`);
  await page.getByRole('cell',{name:'更新对象库',exact:true}).first().waitFor();
  await page.screenshot({path:'web/design-review/implementation/audit-data-real-api.png',fullPage: true, animations: 'disabled'});
  await page.getByRole('cell',{name:'更新对象库',exact:true}).first().click();
  await page.getByRole('dialog').getByText('版本 1',{exact:true}).waitFor();
  await page.screenshot({path:'web/design-review/implementation/audit-detail-real-api.png',fullPage: true, animations: 'disabled'});
  await page.getByRole('link',{name:'查看安装记录',exact:true}).click();
  await page.getByRole('region',{name:'提交记录',exact:true}).waitFor();
  await page.getByRole('button',{name:'查看关联审计',exact:true}).click();
  await page.getByRole('dialog').getByText('版本 1',{exact:true}).waitFor();
  await page.screenshot({path:'web/design-review/implementation/installation-audit-real-api.png',fullPage: true, animations: 'disabled'});
  await page.goto(`${origin}/settings?tenantId=tenant-a`);
  await page.getByRole('button',{name:'local-admin'}).waitFor();
  await page.screenshot({path:'web/design-review/implementation/settings-data-real-api.png',fullPage: true, animations: 'disabled'});
  stage('objects: publish and reread a named TCP/UDP service');
  await page.goto(`${origin}/objects?tenantId=tenant-a`);
  await page.getByRole('tab',{name:'服务组',exact:true}).click();
  await page.getByRole('button',{name:'编辑服务组',exact:true}).click();
  await drawer.getByRole('button',{name:/添加服务组/}).click();
  await drawer.getByLabel('服务名称',{exact:true}).fill('HTTPS');
  await drawer.getByLabel('协议',{exact:true}).click();
  for (const protocol of ['TCP','UDP']) {
   await page.locator('.ant-select-item-option-content').getByText(protocol,{exact:true}).click();
  }
  await page.keyboard.press('Escape');
  await drawer.getByLabel('目标端口',{exact:true}).fill('443');
  await page.screenshot({path:'web/design-review/implementation/services-configure-real-api.png',fullPage:true,animations:'disabled'});
  await drawer.getByRole('button',{name:'预览变更 →',exact:true}).click();
  await drawer.getByRole('cell',{name:'HTTPS',exact:true}).waitFor();
  await drawer.getByRole('cell',{name:/TCP \/ UDP/}).getByText('443',{exact:true}).waitFor();
  await page.screenshot({path:'web/design-review/implementation/services-preview-real-api.png',fullPage:true,animations:'disabled'});
  await drawer.getByRole('button',{name:'确认保存',exact:true}).click();
  await drawer.getByText('已保存',{exact:true}).waitFor();
  await page.reload();
  await page.getByRole('tab',{name:'服务组',exact:true}).click();
  await page.getByRole('button',{name:'编辑服务组',exact:true}).click();
  assert.equal(await drawer.getByLabel('服务名称',{exact:true}).inputValue(),'HTTPS');
  assert.equal(await drawer.getByLabel('目标端口',{exact:true}).inputValue(),'443');
 }
 console.log(`PASS ${route} real browser: directory, exact registered sources, preview, persisted write with lost ACK, original-request retry and authoritative reread.`);
};
