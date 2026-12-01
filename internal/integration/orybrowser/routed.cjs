const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');

async function readWorkIDs(stage, timeout = 18000) {
  const source = path.join(process.env.TEST_STAGE_DIRECTORY, `entries-${stage}.json`);
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    try {
      const ids = JSON.parse(await fs.readFile(source, 'utf8'));
      assert.ok(ids.length > 0 && ids.every(id => /^work-[a-f0-9]{64}$/.test(id)));
      return ids;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await setTimeout(80);
    }
  }
  throw new Error(`the fixture did not publish ${stage}`);
}

function acknowledge(stage) {
  return fs.writeFile(path.join(process.env.TEST_STAGE_DIRECTORY, `verified-${stage}`), 'verified\n');
}

function controls(page) {
  const origin=new URL(page.url()).origin;
  return {
    refresh:()=>page.getByRole('button',{name:'刷新状态',exact:true}).click(),
    lookup:(workId,tenantId='tenant-a')=>page.goto(`${origin}/installations?${new URLSearchParams({tenantId,resourceId:'policy',workId})}`),
    node:namespace=>page.getByRole('row').filter({has:page.getByRole('cell',{name:namespace,exact:true})}),
  };
}
async function assertNode(row,status,revision) {
  await row.locator(`.sy-status[data-status="${status}"]`).waitFor();
  const rev=row.locator('.sy-chip[data-kind="rev"]');
  if(revision) await row.getByLabel(`历史确认版本：${revision}`,{exact:true}).waitFor();
  else assert.equal(await rev.count(),0);
}
async function verifyInstallations(page,setStage) {
  const ui=controls(page),first=ui.node('test-router'),second=ui.node('test-router-second');
  setStage('compiled policy diagnostic');
  await page.goto(`${new URL(page.url()).origin}/policies?tenantId=tenant-a&resourceId=policy`);
  await page.getByTestId('intent-revision').waitFor();
  await page.getByRole('button',{name:'添加规则',exact:true}).click();
  const editor=page.getByRole('dialog',{name:'添加规则'}),source='192.0.2.2/32';
  await editor.getByLabel('来源地址',{exact:true}).fill(source);await editor.getByRole('button',{name:'确认规则 →',exact:true}).click();await editor.getByRole('button',{name:'保存到草稿',exact:true}).click();
  const move=page.getByRole('row').filter({has:page.getByRole('cell',{name:source,exact:true})}).getByRole('button',{name:'上移'});
  for(let index=0;index<5 && await move.isEnabled();index++)await move.click();
  assert.equal(await move.isEnabled(),false);await page.getByRole('button',{name:'预览变更'}).click();
  await page.getByRole('status').getByText('缺少完整的转发或回程证明。（inventory.witnesses）').waitFor();
  assert.equal(await page.getByRole('dialog',{name:'确认变更'}).count(),0);
  assert.equal((await page.getByTestId('intent-revision').textContent()).trim(),'1');
  setStage('routed Work awaiting actual confirmations');
  const [initialID]=await readWorkIDs('awaiting');await ui.lookup(initialID);
  await assertNode(first,'pending');await assertNode(second,'pending');await acknowledge('awaiting');
  setStage('one real node confirmed, other remains pending');
  await readWorkIDs('partial');await ui.refresh();await assertNode(first,'confirmed','1');await assertNode(second,'pending');
  await page.getByText('1/2 个节点已确认',{exact:true}).waitFor();
  assert.equal(await page.locator('[data-status="partial_failed"]').count(),0);
  await page.screenshot({path:'web/design-review/implementation/installation-partial-real-api.png',fullPage: true, animations: 'disabled'});await acknowledge('partial');
  setStage('two actual confirmations and offline refresh');
  await readWorkIDs('confirmed');await ui.refresh();await assertNode(first,'confirmed','1');await assertNode(second,'confirmed','1');
  await page.context().setOffline(true);await ui.refresh();await page.getByText('刷新失败，显示上次查询结果',{exact:true}).waitFor();
  await assertNode(first,'confirmed','1');await page.context().setOffline(false);await ui.refresh();await assertNode(first,'confirmed','1');await acknowledge('confirmed');
  setStage('target advances without erasing old confirmations');
  const [oldID,nextID]=await readWorkIDs('superseded');assert.equal(oldID,initialID);await ui.refresh();
  await page.getByText('目标已推进 +1',{exact:true}).waitFor();await assertNode(first,'confirmed','1');
  await ui.lookup(nextID);await assertNode(first,'pending','1');await assertNode(second,'pending','1');await acknowledge('superseded');
  setStage('unknown proof, scoped denial and actual session revocation');
  await readWorkIDs('unknown');await ui.refresh();await assertNode(second,'unknown');await assertNode(first,'pending','1');
  await page.setViewportSize({width:390,height:820});await page.waitForFunction(()=>document.documentElement.scrollWidth<=innerWidth);
  await page.screenshot({path:'web/design-review/implementation/installation-mobile-real-api.png',fullPage: true, animations: 'disabled'});await page.setViewportSize({width:1280,height:800});
  await ui.lookup(nextID,'tenant-b');await page.getByText('当前账户没有访问此资源的权限。',{exact:true}).waitFor();assert.equal(await first.count(),0);
  await ui.lookup(nextID);await assertNode(second,'unknown');assert.equal(await page.evaluate(async()=>(await fetch('/self-service/logout',{method:'POST'})).status),204);
  await ui.refresh();await page.waitForURL(url=>url.pathname==='/login');assert.equal(await first.count(),0);await acknowledge('unknown');
  console.log('PASS real native installation browser: awaiting, partial without false failure, two receipts, offline retention, advancing target with historic confirmations, missing proof, mobile containment, tenant denial and revoked session.');
}
module.exports=verifyInstallations;
module.exports.verifyConflict=async function(page,setStage) {
  const ui=controls(page),downstream=ui.node('test-router-second');
  setStage('actual signed downstream conflict');const [work]=await readWorkIDs('conflicted',32000);await ui.lookup(work);
  await assertNode(downstream,'conflict','1');await downstream.getByText('nftables 受管链已变化',{exact:true}).waitFor();
  await downstream.locator('.ant-table-row-expand-icon').click();
  await page.getByText('期望配置',{exact:true}).waitFor();await page.getByText('只读核查命令',{exact:true}).click();
  await page.getByText('nft -j list ruleset',{exact:false}).waitFor();
  await page.setViewportSize({width:1440,height:1400});await page.evaluate(()=>window.scrollTo(0,0));
  await page.screenshot({path:'web/design-review/implementation/installation-conflict-real-api.png',animations:'disabled'});await page.setViewportSize({width:1280,height:800});await acknowledge('conflicted');
  setStage('fresh confirmation after explicit native repair');const [recovered]=await readWorkIDs('recovered',38000);assert.equal(recovered,work);
  await ui.refresh();await assertNode(downstream,'confirmed','1');assert.equal(await page.locator('[data-status="conflict"]').count(),0);await acknowledge('recovered');
  console.log('PASS real native conflict browser: signed conflict, historic confirmation, read-only commands, and fresh confirmation after explicit repair.');
};
module.exports.verifyMixedConflict=async function(page,setStage) {
  const ui=controls(page),linux=ui.node('n1'),pf=ui.node('n2');
  setStage('mixed native confirmation');const [work]=await readWorkIDs('mixed-confirmed',38000);await ui.lookup(work);
  await assertNode(linux,'confirmed','1');await assertNode(pf,'confirmed','1');await acknowledge('mixed-confirmed');
  setStage('mixed PF signed conflict and offline retention');assert.deepEqual(await readWorkIDs('mixed-conflicted'),[work]);await ui.refresh();
  await assertNode(pf,'conflict','1');await assertNode(linux,'confirmed','1');
  await page.setViewportSize({width:390,height:820});await page.waitForFunction(()=>document.documentElement.scrollWidth<=innerWidth);await page.setViewportSize({width:1280,height:800});
  await page.context().setOffline(true);await ui.refresh();await page.getByText('刷新失败，显示上次查询结果',{exact:true}).waitFor();await assertNode(pf,'conflict','1');
  await page.context().setOffline(false);await ui.refresh();await assertNode(pf,'conflict','1');await acknowledge('mixed-conflicted');
  setStage('mixed fresh native observation recovery');assert.deepEqual(await readWorkIDs('mixed-recovered'),[work]);await ui.refresh();await assertNode(pf,'confirmed','1');await acknowledge('mixed-recovered');
  setStage('mixed unknown proof and actual access loss');assert.deepEqual(await readWorkIDs('mixed-unknown'),[work]);await ui.refresh();await assertNode(pf,'unknown');await assertNode(linux,'confirmed','1');
  await ui.lookup(work,'tenant-b');await page.getByText('当前账户没有访问此资源的权限。',{exact:true}).waitFor();assert.equal(await pf.count(),0);
  await ui.lookup(work);await assertNode(pf,'unknown');assert.equal(await page.evaluate(async()=>(await fetch('/self-service/logout',{method:'POST'})).status),204);
  await ui.refresh();await page.waitForURL(url=>url.pathname==='/login');await acknowledge('mixed-unknown');
  console.log('PASS real mixed installation browser: PF conflict, preserved confirmations, mobile/offline behavior, unknown proof and actual access loss.');
};

module.exports.verifyFinalTopology = async function (page, setStage) {
  const origin = new URL(page.url()).origin;
  setStage('GNS3 Linux and OPNsense: current installation from normal navigation');
  await page.getByRole('link', { name: '安装记录', exact: true }).click();
  const object = page.getByRole('combobox', { name: '对象', exact: true });
  const record = page.getByRole('region', { name: '安装详情', exact: true });
  const node = id => record.getByRole('row').filter({ has: page.getByRole('cell', { name: id, exact: true }) });
  async function choose(name) {
    await object.press('ArrowDown');
    await page.locator('.ant-select-item-option').getByText(name, { exact: true }).click();
  }
  await choose('policy');
  await record.getByRole('heading', { name: '版本 1', exact: true }).waitFor();
  await assertNode(node('n1'), 'confirmed', '1');
  await assertNode(node('n2'), 'confirmed', '1');

  setStage('GNS3 OpenWrt: current and historical installation from the same browser');
  await choose('openwrt-policy');
  await record.getByRole('heading', { name: '版本 2', exact: true }).waitFor();
  await assertNode(node('node-1'), 'confirmed', '2');
  assert.equal(await node('n1').count(), 0);
  assert.equal(await node('n2').count(), 0);
  await page.getByRole('button', { name: '查看版本 1 的安装记录', exact: true }).click();
  await record.getByRole('heading', { name: '版本 1', exact: true }).waitFor();
  await page.getByRole('button', { name: '查看版本 2 的安装记录', exact: true }).click();
  await assertNode(node('node-1'), 'confirmed', '2');

  setStage('GNS3 console: unauthorized tenant clears the installation');
  const denied = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.pathname === '/v1/console/resources' && url.searchParams.get('tenantId') === 'tenant-b';
  });
  await page.goto(`${origin}/installations?tenantId=tenant-b&resourceId=openwrt-policy`);
  assert.equal((await denied).status(), 403);
  await page.getByText('当前账户没有访问此资源的权限。', { exact: true }).waitFor();
  assert.equal(await record.count(), 0);
  console.log('PASS GNS3 three-platform browser: selected both resources without Work IDs, read actual Linux/PF/OpenWrt confirmations, browsed an older version and verified isolation.');
};
