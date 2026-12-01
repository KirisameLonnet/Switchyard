// Real binding workflow. The only route interception forwards a real write
// and drops its ACK; it never manufactures successful API responses.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');
module.exports = async function verifyBinding(page, stage) {
 const origin = new URL(page.url()).origin;
 const stages = process.env.TEST_STAGE_DIRECTORY;
 const data = JSON.parse(await fs.readFile(path.join(stages,'inventory-console-data.json'),'utf8'));
 const scope = data.first;
 const subjectsURL = `${origin}/subjects?${new URLSearchParams({tenantId:scope.tenantId,nodeId:scope.nodeId})}`;
 const firstAlias='终端 A', secondAlias='终端 A（另一入口）';
 const row = alias => page.getByRole('row').filter({has:page.getByText(alias,{exact:true})});
 const footerActions = ['预览变更 →','确认并下发','查看安装结果','重试本次提交','← 返回修改'];
 const button = (root,name) => (footerActions.includes(name) ? page.locator('.ant-drawer-footer') : root).getByRole(name === '查看安装结果' ? 'link' : 'button',{name,exact:true});
 const requests=[];
 page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/v1/role-binding'))requests.push([r.method(),new URL(r.url()).pathname]);});
 async function openOptions(root,label) {
  const input=root.getByLabel(label,{exact:true});
  await page.waitForFunction(id=>{const input=document.getElementById(id);return input && !input.disabled;},await input.getAttribute('id'));
  await input.press('ArrowDown');
  const listId=await input.getAttribute('aria-controls');
  const popup=page.locator('.ant-select-dropdown').filter({has:page.locator(`[id="${listId}"]`)});
  await popup.waitFor({state:'visible'});
  return popup;
 }
 async function choosePolicy(root) {
  const popup=await openOptions(root,'策略包');
  await popup.locator('.ant-select-item-option').filter({hasText:'policy · 版本 1'}).click();
 }
 async function chooseInterface(root) {
  for(let attempt=0;attempt<3;attempt++) {
   const popup=await openOptions(root,'接入接口');
   const more=popup.getByRole('button',{name:'加载更多接口',exact:true});
   if(await more.count()) {
    await Promise.all([
     page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/inventory' && r.request().method()==='GET'),
     more.click(),
    ]);
    assert.equal(await popup.isVisible(),true);
   }
   const options=popup.locator('.ant-select-item-option:not(.ant-select-item-option-disabled)');
   if(await options.count()) {await options.first().click();await popup.waitFor({state:'hidden'});return;}
   await root.getByLabel('接入接口',{exact:true}).press('Escape');
  }
  throw Error('No confirmed interface was selectable');
 }
 async function configure(root) {
  await choosePolicy(root); await chooseInterface(root);
  await button(root,'预览变更 →').click();
  await root.getByText('现有连接和新连接都会按新策略处理。',{exact:true}).waitFor();
 }
 stage('role summary reads one batch and preserves unbound role scope');
 await page.goto(subjectsURL);
 await page.getByText('未绑定',{exact:true}).first().waitFor();
 assert.equal(await page.getByText('未绑定',{exact:true}).count(),2);
 assert.equal(requests.filter(r=>r[1]==='/v1/role-binding').length,0);
 assert.equal(requests.filter(r=>r[1]==='/v1/role-bindings:batchGet').length,1);
 const resourceDirectory = await page.request.get(`${origin}/v1/console/resources?tenantId=${encodeURIComponent(scope.tenantId)}`);
 assert.equal(resourceDirectory.status(),200);
 const roleResources=(await resourceDirectory.json()).resources.filter(r=>r.kind==='role-binding');
 assert.equal(roleResources.length,2);
 assert.deepEqual(roleResources.map(r=>r.alias).sort(),[firstAlias,secondAlias].sort());
 assert.ok(roleResources.every(r=>r.roleSubject.tenantId===scope.tenantId && r.roleSubject.nodeId===scope.nodeId));
 for(const resource of roleResources) {
  const emptyHistory=await page.request.get(`${origin}/v1/commit-works?${new URLSearchParams({tenantId:scope.tenantId,resourceId:resource.resourceId,pageSize:'4'})}`);
  assert.equal(emptyHistory.status(),200);
  assert.equal((await emptyHistory.json()).items?.length??0,0);
 }
 await page.goto(`${origin}/installations?${new URLSearchParams({tenantId:scope.tenantId,resourceId:roleResources[0].resourceId})}`);
 await page.getByText('这个对象还没有提交过变更',{exact:true}).waitFor();
 assert.equal(await page.locator('.sy-banner').count(),0);
 await page.screenshot({path:'web/design-review/implementation/installations-empty-real-api.png',fullPage: true, animations: 'disabled'});
 await page.goto(subjectsURL);
 await row(firstAlias).getByText('未绑定',{exact:true}).waitFor();
 await page.screenshot({path:'web/design-review/implementation/binding-data-real-api.png',fullPage: true, animations: 'disabled'});
 stage('single role binding preview and actual publication');
 await button(row(firstAlias),'绑定策略').click();
 let drawer=page.getByRole('dialog');
 await choosePolicy(drawer); await chooseInterface(drawer);
 assert.equal(await drawer.getByRole('button',{name:'加载更多接口',exact:true}).count(),0);
 await drawer.getByText('流量范围',{exact:true}).waitFor();
 const scopeBox=await drawer.locator('.sy-binding-scope').boundingBox();
 const selectBox=await drawer.locator('.ant-select').first().boundingBox();
 const detailsBox=await drawer.locator('.sy-binding-details:visible').boundingBox();
 assert.equal(scopeBox.x,selectBox.x);assert.equal(detailsBox.x,selectBox.x);
 assert.equal(detailsBox.y-(scopeBox.y+scopeBox.height),16);
 await page.screenshot({path:'web/design-review/implementation/binding-configure-real-api.png',fullPage: true, animations: 'disabled'});
 assert.equal(await page.locator('.ant-drawer-footer button:visible').count(),2);
 await button(drawer,'预览变更 →').click();
 await drawer.getByText('现有连接和新连接都会按新策略处理。',{exact:true}).waitFor();
 assert.doesNotMatch(await drawer.innerText(),/PlanHash|幂等|输入代次|SHA-256|修订 0/);
 await drawer.locator('.sy-binding-details:visible').getByText('技术详情',{exact:true}).waitFor();
 await page.screenshot({path:'web/design-review/implementation/binding-preview-real-api.png',fullPage: true, animations: 'disabled'});
 // Returning to configuration preserves the draft; editing expires the preview.
 await button(drawer,'← 返回修改').click();
 await button(drawer,'修改范围').click();
 await drawer.getByLabel('排除内网',{exact:true}).fill('198.51.100.10/32\n2001:db8:2::10/128\n203.0.113.10/32');
 assert.equal(await button(drawer,'确认并下发').count(),0);
 await button(drawer,'预览变更 →').click();
 await button(drawer,'确认并下发').click();
 await button(drawer,'查看安装结果').waitFor();
 stage('binding installation jump verifies exact scope revision and PlanHash');
 await button(drawer,'查看安装结果').click();
 assert.equal(new URL(page.url()).searchParams.get('revision'),'1');
 assert.match(new URL(page.url()).searchParams.get('planHash'),/^[a-f0-9]{64}$/);
 await page.getByRole('region',{name:'安装详情'}).getByRole('heading',{name:'版本 1',exact:true}).waitFor();
 assert.equal(await page.getByLabel('工作 ID',{exact:true}).count(),0);
 await page.screenshot({path:'web/design-review/implementation/installations-real-api.png',fullPage: true, animations: 'disabled'});
 stage('bulk drawer retains separate candidates and original-key retry');
 await page.goto(subjectsURL);
 await row(secondAlias).getByText('未绑定',{exact:true}).waitFor();
 assert.equal(await row(firstAlias).getByText('未绑定',{exact:true}).count(),0);
 await row(firstAlias).getByRole('checkbox').check();
 await row(secondAlias).getByRole('checkbox').check();
 await button(page.getByRole('region',{name:'批量操作'}),'绑定策略').click();
 drawer=page.getByRole('dialog');
 let active=drawer.locator('.ant-tabs-tabpane-active');
 await active.locator('.ant-segmented-item').filter({hasText:'解绑策略'}).click();
 await button(active,'预览变更 →').click();
 await active.getByText('解绑后，现有连接和新连接都将使用设备原有规则。',{exact:true}).waitFor();
 await button(active,'确认并下发').click();
 await button(active,'查看安装结果').waitFor();
 await drawer.getByRole('tab').filter({hasText:secondAlias}).click();
 active=drawer.locator('.ant-tabs-tabpane-active');
 await configure(active);
 const attempts=[],outcomes=[];let drop=true;
 await page.context().route('**/v1/role-binding:submit', async route=>{
  attempts.push(JSON.parse(route.request().postData()));
  if(drop){drop=false;const actual=await route.fetch({headers:{...await route.request().allHeaders(),'sec-fetch-site':'same-origin'},timeout:10000});assert.equal(actual.status(),200);outcomes.push(await actual.json());await route.abort('failed');}
  else await route.continue();
 });
 await button(active,'确认并下发').click();
 await drawer.getByText('未收到服务器确认',{exact:true}).waitFor();
 assert.equal(await page.locator('.ant-drawer-footer button:visible').count(),2);
 assert.doesNotMatch(await drawer.innerText(),/PlanHash|幂等|输入代次|SHA-256|修订 0/);
 await page.screenshot({path:'web/design-review/implementation/binding-ack-unknown-real-api.png',fullPage: true, animations: 'disabled'});
 assert.equal(await active.getByLabel('目的地址范围',{exact:true}).isDisabled(),true);
 assert.equal(await drawer.getByRole('button',{name:'Close',exact:true}).count(),0);
 await button(active,'重试本次提交').click();
 await button(active,'查看安装结果').waitFor();
 assert.equal(attempts.length,2);assert.deepEqual(attempts[1],attempts[0]);
 assert.equal(outcomes[0].revision,'1');
 await page.context().unroute('**/v1/role-binding:submit');
 await button(active,'查看安装结果').click();
 await page.getByRole('region',{name:'安装详情'}).getByRole('heading',{name:'版本 1',exact:true}).waitFor();
 assert.equal(new URL(page.url()).searchParams.get('revision'),'1');
 stage('real permission revocation clears editor and role list');
 async function revoke(request,ack) {
  await fs.writeFile(path.join(stages,request),'requested\n');const end=Date.now()+10000;
  for(;;){try {await fs.access(path.join(stages,ack));return;}catch{} if(Date.now()>end)throw Error('revocation did not finish');await setTimeout(80);}
 }
 await revoke('request-inventory-revoke','inventory-revoked');
 await page.goto(subjectsURL);
 await button(row(firstAlias),'绑定策略').click();
 await page.getByText('当前账户没有此范围的查询或确认权限。',{exact:true}).waitFor();
 assert.equal(await page.getByRole('dialog').count(),0);assert.equal(await page.getByRole('table').count(),0);
 await revoke('request-inventory-confirm-revoke','inventory-confirm-revoked');
 console.log('PASS real role binding browser: one batch per list, independent role revisions, fixed preview, edit invalidation, actual bind/unbind, exact installation jump, per-role bulk state, original-key retry after a real persisted write loses ACK, and actual permission-loss clearing. No native installation claimed.');
};
