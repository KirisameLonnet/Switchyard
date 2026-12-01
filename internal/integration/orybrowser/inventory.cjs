// Real HTTPS/Ory/dual-etcd acceptance. Routes only drop a real write's ACK;
// all successful reads and writes are served by the actual application.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');

module.exports = async function verifyInventory(page, stage) {
  const directory = process.env.TEST_STAGE_DIRECTORY;
  const data = JSON.parse(await fs.readFile(path.join(directory, 'inventory-console-data.json'), 'utf8'));
  const first = data.first, second = data.second;
  const button = name => page.getByRole('button', { name: name === '刷新' ? /刷新$/ : name, exact: name !== '刷新' });
  const query = async () => {
    try { await button('刷新').click(); }
    catch (error) { console.error('inventory query page', page.url(), await page.locator('main').innerText()); await page.screenshot({path:'/tmp/switchyard-inventory-failure.png'}); throw error; }
  };
  const table = () => page.getByRole('table');
  async function fill(scope) {
    const current = new URL(page.url());
    const interfaces = current.pathname === '/nodes' && await page.getByRole('tab', { name: '接口', exact: true }).getAttribute('aria-selected') === 'true';
    const params = new URLSearchParams({ tenantId: scope.tenantId });
    if (current.pathname === '/subjects' || interfaces) params.set('nodeId', scope.nodeId);
    await page.goto(`${current.origin}${current.pathname}?${params}`);
    await button('刷新').waitFor();
  }

  stage('real node list and point-local subjects');
  await page.getByRole('link', { name: '节点与接口', exact: true }).click();
  await fill(first); await query();
  await table().getByRole('cell', { name: first.namespaceId, exact: true }).waitFor();
  assert.equal(await button('刷新').count(), 1);
  assert.equal(await page.getByRole('navigation', { name: '分页' }).count(), 0);
  await page.screenshot({ path: 'web/design-review/implementation/nodes-real-api.png', fullPage: true, animations: 'disabled' });
  await page.getByRole('link', { name: '查看角色', exact: true }).click();
  await page.locator('.ant-select-selection-item').filter({ hasText: first.nodeId }).waitFor();
  await query();
  await table().getByText('设备别名 access-point/α', { exact: true }).waitFor();
  await table().getByText('设备别名 independent-point/β', { exact: true }).waitFor();
  await table().getByText('无绑定读取权限', { exact: true }).first().waitFor();
  assert.equal(await table().getByText('无绑定读取权限', { exact: true }).count(), 2);

  stage('scope edit clears old protected rows before any request');
  await page.getByRole('button', { name: `当前租户 ${first.tenantId}` }).click();
  await page.getByRole('menuitem').filter({ hasText: second.tenantId }).click();
  await page.getByText('second fleet access-point/α', { exact: true }).waitFor();
  assert.equal(await page.getByText('设备别名 access-point/α', { exact: true }).count(), 0);
  // A forged cross-tenant deep link still must fail on the real API.
  await page.goto(`${new URL(page.url()).origin}/subjects?${new URLSearchParams({ tenantId: second.tenantId, nodeId: first.nodeId })}`);
  await page.getByText('当前账户没有此范围的查询或确认权限。', { exact: true }).waitFor();
  assert.equal(await table().count(), 0);
  await fill(second); await query();
  await table().getByText('second fleet access-point/α', { exact: true }).waitFor();

  stage('independently named node/interface scopes and stable pagination');
  await page.getByRole('link', { name: '节点与接口', exact: true }).click();
  await fill(second); await query();
  await table().getByRole('cell', { name: second.namespaceId, exact: true }).waitFor();
  await page.getByRole('button', { name: '查看接口', exact: true }).click();
  await query();
  await page.getByText('本页 8 条', { exact: true }).waitFor();
  await page.screenshot({ path: 'web/design-review/implementation/interfaces-real-api.png', fullPage: true, animations: 'disabled' });
  const firstPageNames = await table().locator('tbody tr td:first-child').allTextContents();
  assert.equal(firstPageNames.length, 8);
  assert(firstPageNames.every(name => name.startsWith('vlan-')));
  await button('下一页').click();
  await page.getByText('本页 1 条', { exact: true }).waitFor();
  const lastName = await table().locator('tbody tr td:first-child').textContent();
  assert(!firstPageNames.includes(lastName));
  await button('上一页').click();
  await page.getByText('本页 8 条', { exact: true }).waitFor();
  assert.deepEqual(await table().locator('tbody tr td:first-child').allTextContents(), firstPageNames);

  stage('confirm exact interface after a real persisted write loses its ACK');
  await page.getByRole('button', { name: /^查看接口 / }).first().click();
  const drawer = page.getByRole('dialog', { name: '接口详情', exact: true });
  await drawer.getByText('技术详情', { exact: true }).click();
  await drawer.getByText('fixture-linux-v1', { exact: true }).waitFor();
  await drawer.getByText('链路未知', { exact: true }).waitFor();
  await drawer.getByText('待确认', { exact: true }).waitFor();
  const attempts = [], outcomes = [];
  let drop = true;
  let forwardFailure;
  await page.context().route('**/v1/inventory/interface:confirm', async route => {
    attempts.push(JSON.parse(route.request().postData()));
    if (drop) {
      drop = false;
      try {
        const actual = await route.fetch({ headers: { ...await route.request().allHeaders(), 'sec-fetch-site': 'same-origin' }, timeout: 10000 });
        if (actual.status() !== 200) forwardFailure = `HTTP ${actual.status()}`;
        else outcomes.push(await actual.json());
      } catch (error) { forwardFailure = error.name; }
      await route.abort('failed');
    } else { await route.continue(); }
  });
  await drawer.getByRole('button', { name: '确认此接口', exact: true }).click();
  const modal = page.getByRole('dialog', { name: '确认接口对应关系', exact: true });
  await modal.getByText(/不会绑定策略或修改设备配置/).waitFor();
  await modal.getByRole('button', { name: '确认并保存' }).click();
  await modal.getByText('网络可能中断，本次确认也许已经生效。重试会沿用原请求，不会重复确认。', { exact: true }).waitFor();
  assert.equal(forwardFailure, undefined, 'the real confirmation must persist before dropping its ACK');
  await modal.getByRole('button', { name: '重试本次确认' }).click();
  await modal.waitFor({ state: 'hidden' });
  await page.getByText('已保存接口确认', { exact: true }).waitFor();
  await table().getByText('已确认', { exact: true }).waitFor();
  assert.equal(attempts.length, 2);
  assert.deepEqual(attempts[0], attempts[1]);
  assert.equal(outcomes[0].confirmation.revision, '1');
  assert.equal(attempts[0].tenantId, second.tenantId);
  assert.equal(attempts[0].nodeId, second.nodeId);

  stage('offline refresh marks the last page stale and disables confirmation');
  await page.context().setOffline(true);
  await button('刷新').click();
  await page.getByText('清单已过期，以下为上次查询结果；已停用接口确认。', { exact: true }).waitFor();
  await page.getByRole('button', { name: /^查看接口 / }).first().click();
  await drawer.waitFor();
  assert.equal(await drawer.getByRole('button', { name: '确认此接口', exact: true }).isDisabled(), true);
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'hidden' });
  await page.context().setOffline(false);
  await button('刷新').click();
  await table().getByText('已确认', { exact: true }).waitFor();

  stage('actual grant revocation clears protected rows and preserves other tenant');
  await fill(first); await query();
  await page.getByText('本页 8 条', { exact: true }).waitFor();
  assert((await table().locator('tbody tr td:first-child').allTextContents()).every(name => name.startsWith('uplink-')));
  await fs.writeFile(path.join(directory, 'request-inventory-revoke'), 'requested\n');
  const deadline = Date.now() + 15000;
  while (true) {
    try { await fs.stat(path.join(directory, 'inventory-revoked')); break; }
    catch (error) { if (error.code !== 'ENOENT' || Date.now() >= deadline) throw error; await setTimeout(80); }
  }
  await button('刷新').click();
  await page.getByText('当前账户没有此范围的查询或确认权限。', { exact: true }).waitFor();
  assert.equal(await table().count(), 0);
  await fill(second); await query();
  await table().getByText('已确认', { exact: true }).waitFor();

  stage('mobile table stays within the page');
  await page.setViewportSize({ width: 390, height: 820 });
  await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth);
  await page.setViewportSize({ width: 1280, height: 800 });

  stage('separate confirmation revocation removes the draft and protected detail');
  await fs.writeFile(path.join(directory, 'request-inventory-confirm-revoke'), 'requested\n');
  const confirmDeadline = Date.now() + 15000;
  while (true) {
    try { await fs.stat(path.join(directory, 'inventory-confirm-revoked')); break; }
    catch (error) { if (error.code !== 'ENOENT' || Date.now() >= confirmDeadline) throw error; await setTimeout(80); }
  }
  await page.getByRole('button', { name: /^查看接口 / }).nth(1).click();
  await drawer.getByRole('button', { name: '确认此接口', exact: true }).click();
  await modal.getByRole('button', { name: '确认并保存' }).click();
  await modal.waitFor({ state: 'hidden' });
  await drawer.waitFor({ state: 'hidden' });
  await page.getByText('当前账户没有此范围的查询或确认权限。', { exact: true }).waitFor();
  assert.equal(await table().count(), 0);
  await query(); // Losing mutation permission does not grant or revoke reads.
  await table().getByText('已确认', { exact: true }).waitFor();
  console.log('PASS real inventory browser: nodes and point-local roles, two differently named tenants, interface pages, exact confirmation after real ACK loss, unknown link, offline stale data, actual revocation and independent tenant access. Signed synthetic observations; no native network modification.');
};
