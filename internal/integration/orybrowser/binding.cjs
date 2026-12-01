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
 const firstAlias='设备别名 access-point/α', secondAlias='设备别名 independent-point/β';
 const row = alias => page.getByRole('row').filter({has:page.getByText(alias,{exact:true})});
 const footerActions = ['生成影响预览','确认提交','查看安装结果','按原幂等键重试'];
 const button = (root,name) => (footerActions.includes(name) ? page.locator('.ant-drawer-footer') : root).getByRole(name === '查看安装结果' ? 'link' : 'button',{name,exact:true});
 const requests=[];
 page.on('request',r=>{if(new URL(r.url()).pathname.startsWith('/v1/role-binding'))requests.push([r.method(),new URL(r.url()).pathname]);});
 async function openOptions(root,label) {
  const input=root.getByLabel(label,{exact:true});
  await input.press('ArrowDown');
  const listId=await input.getAttribute('aria-controls');
  const popup=page.locator('.ant-select-dropdown').filter({has:page.locator(`[id="${listId}"]`)});
  await popup.waitFor({state:'visible'});
  return popup;
 }
 async function choosePolicy(root) {
  const popup=await openOptions(root,'策略包');
  await popup.locator('.ant-select-item-option').filter({hasText:'policy · r1'}).click();
  await root.getByText('选中版本',{exact:true}).waitFor();
 }
 async function chooseInterface(root) {
  for(let attempt=0;attempt<3;attempt++) {
   const popup=await openOptions(root,'接入接口');
   const options=popup.locator('.ant-select-item-option:not(.ant-select-item-option-disabled)');
   if(await options.count()) {await options.first().click();return;}
   await root.getByLabel('接入接口',{exact:true}).press('Escape');
   await Promise.all([
    page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/inventory' && r.request().method()==='GET'),
    button(root,'加载更多接口').click(),
   ]);
  }
  throw Error('No confirmed interface was selectable');
 }
 async function configure(root) {
  await choosePolicy(root); await chooseInterface(root);
  await root.getByLabel('Internet 范围',{exact:true}).fill('0.0.0.0/0\n::/0');
  await button(root,'生成影响预览').click();
  await root.getByText('已有连接和新连接都将受新规则影响',{exact:true}).waitFor();
 }
 stage('role summary reads one batch and preserves unbound role scope');
 await page.goto(subjectsURL);
 await page.getByText('未绑定 · 修订 0',{exact:true}).first().waitFor();
 assert.equal(await page.getByText('未绑定 · 修订 0',{exact:true}).count(),2);
 assert.equal(requests.filter(r=>r[1]==='/v1/role-binding').length,0);
 assert.equal(requests.filter(r=>r[1]==='/v1/role-bindings:batchGet').length,1);
 await page.screenshot({path:'web/design-review/implementation/binding-data-real-api.png',fullPage:true});
 stage('single role binding preview and actual publication');
 await button(row(firstAlias),'工作台').click();
 let drawer=page.getByRole('dialog');
 await configure(drawer);
 await page.screenshot({path:'web/design-review/implementation/binding-preview-real-api.png',fullPage:true});
 // Editing expires the preview, so there is no stale submit button.
 await drawer.getByLabel('排除内网',{exact:true}).fill('198.51.100.10/32\n2001:db8:2::10/128\n203.0.113.10/32');
 assert.equal(await button(drawer,'确认提交').count(),0);
 await button(drawer,'生成影响预览').click();
 await button(drawer,'确认提交').click();
 await button(drawer,'查看安装结果').waitFor();
 stage('binding installation jump verifies exact scope revision and PlanHash');
 await button(drawer,'查看安装结果').click();
 assert.equal(new URL(page.url()).searchParams.get('revision'),'1');
 assert.match(new URL(page.url()).searchParams.get('planHash'),/^[a-f0-9]{64}$/);
 await page.getByText('意图提交已核对',{exact:true}).waitFor();
 stage('bulk drawer retains separate candidates and original-key retry');
 await page.goto(subjectsURL);
 await row(secondAlias).getByText('未绑定 · 修订 0',{exact:true}).waitFor();
 assert.equal(await row(firstAlias).getByText('未绑定 · 修订 0',{exact:true}).count(),0);
 await row(firstAlias).getByRole('checkbox').check();
 await row(secondAlias).getByRole('checkbox').check();
 await button(page.getByRole('region',{name:'批量操作'}),'绑定策略').click();
 drawer=page.getByRole('dialog');
 let active=drawer.locator('.ant-tabs-tabpane-active');
 await active.getByLabel('解除托管',{exact:true}).check();
 await button(active,'生成影响预览').click();
 await active.getByText('原托管范围恢复使用设备自身规则',{exact:true}).waitFor();
 await button(active,'确认提交').click();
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
 await button(active,'确认提交').click();
 await drawer.getByText('提交结果暂未确认',{exact:true}).waitFor();
 await page.screenshot({path:'web/design-review/implementation/binding-ack-unknown-real-api.png',fullPage:true});
 assert.equal(await active.getByLabel('Internet 范围',{exact:true}).isDisabled(),true);
 assert.equal(await drawer.getByRole('button',{name:'Close',exact:true}).count(),0);
 await button(active,'按原幂等键重试').click();
 await button(active,'查看安装结果').waitFor();
 assert.equal(attempts.length,2);assert.deepEqual(attempts[1],attempts[0]);
 assert.equal(outcomes[0].revision,'1');
 await page.context().unroute('**/v1/role-binding:submit');
 await button(active,'查看安装结果').click();
 await page.getByText('意图提交已核对',{exact:true}).waitFor();
 assert.equal(new URL(page.url()).searchParams.get('revision'),'1');
 stage('real permission revocation clears editor and role list');
 async function revoke(request,ack) {
  await fs.writeFile(path.join(stages,request),'requested\n');const end=Date.now()+10000;
  for(;;){try {await fs.access(path.join(stages,ack));return;}catch{} if(Date.now()>end)throw Error('revocation did not finish');await setTimeout(80);}
 }
 await revoke('request-inventory-revoke','inventory-revoked');
 await page.goto(subjectsURL);
 await button(row(firstAlias),'工作台').click();
 await page.getByText('当前账户没有此范围的查询或确认权限。',{exact:true}).waitFor();
 assert.equal(await page.getByRole('dialog').count(),0);assert.equal(await page.getByRole('table').count(),0);
 await revoke('request-inventory-confirm-revoke','inventory-confirm-revoked');
 console.log('PASS real role binding browser: one batch per list, independent role revisions, fixed preview, edit invalidation, actual bind/unbind, exact installation jump, per-role bulk state, original-key retry after a real persisted write loses ACK, and actual permission-loss clearing. No native installation claimed.');
};
