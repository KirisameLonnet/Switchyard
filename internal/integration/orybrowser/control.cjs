// Browser acceptance against the delivered HTTPS server with real identity
// and intent stores. The network namespace only reaches the fixture bridge.
const fs = require('node:fs');
const fsAsync = require('node:fs/promises');
const assert = require('node:assert/strict');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');
const { chromium } = require('../../../web/node_modules/playwright-core');
const verifyInstallations = require('./routed.cjs');

const origin = 'https://127.0.0.1:8443';
const password = fs.readFileSync(process.env.TEST_PASSWORD_FILE, 'utf8');
if (!/^[a-f0-9]{48}$/.test(password)) throw new Error('unexpected isolated password format');

let stage = 'browser launch';
const responses = [];
async function main() {
  const browser = await chromium.launch({
    headless: true, executablePath: process.env.TEST_CHROMIUM,
    args: [
      '--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage',
      `--ignore-certificate-errors-spki-list=${process.env.TEST_CERT_SPKI}`,
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
    ],
  });
  const external = [];
  const pageErrors = [];
  try {
    async function login() {
      const isolated = await browser.newContext({ viewport: { width: 1280, height: 800 } });
      await isolated.route('**/*', route => {
        if (new URL(route.request().url()).origin !== origin) {
          external.push('blocked');
          return route.abort();
        }
        return route.continue();
      });
      const page = await isolated.newPage();
      page.setDefaultTimeout(10000);
      page.on('pageerror', error => pageErrors.push(error.name));
      page.on('response', response => {
        const url = new URL(response.url());
        if (url.origin === origin && (url.pathname.startsWith('/v1/') || url.pathname.startsWith('/self-service/'))) {
          responses.push([response.request().method(), url.pathname, response.status()]);
        }
      });
      await page.goto(`${origin}/login`);
      await page.locator('input[name="identifier"]').fill('local-admin');
      await page.locator('input[name="password"]').fill(password);
      await page.locator('input[name="password"]').press('Enter');
      await page.waitForURL(`${origin}/subjects`);
      await page.getByRole('heading', { name: '接入角色' }).waitFor();
      await page.goto(`${origin}/policies`);
      await page.getByRole('heading', { name: '策略包' }).waitFor();
      return page;
    }

    async function read(page, tenant) {
      await page.goto(`${origin}/policies?${new URLSearchParams({ tenantId: tenant, resourceId: 'policy' })}`);
    }

    async function draft(page, source, changesTraffic = false, capture = true) {
      await page.getByRole('button', { name: '添加规则', exact: true }).click();
      const editor = page.getByRole('dialog', { name: '添加规则' });
      await editor.getByLabel('其他来源地址', { exact: true }).fill(source);
      if (capture) await page.screenshot({ path: 'web/design-review/implementation/policy-rule-configure-real-api.png', fullPage: true, animations: 'disabled' });
      await editor.getByRole('button', { name: '下一步', exact: true }).click();
      await editor.getByRole('button', { name: '保存到草稿', exact: true }).click();
      await page.getByRole('button', { name: '预览变更' }).click();
      const preview = page.getByRole('dialog', { name: '确认变更' });
      await preview.waitFor();
      await preview.getByText(source, { exact: false }).waitFor();
      if (changesTraffic) await preview.locator('.sy-flow').first().waitFor();
      else await preview.getByText('本次修改不会改变现有流量的转发或阻断结果。', { exact: true }).waitFor();
      if (capture) await page.screenshot({ path: `web/design-review/implementation/policy-${changesTraffic ? "impact" : "preview"}-real-api.png`, fullPage: true, animations: 'disabled' });
      return preview;
    }

    async function comparePublished(first) {
      stage = 'compare exact published policy versions';
      await first.getByRole('button', { name: '版本记录', exact: true }).click();
      const historyDrawer = first.getByRole('dialog', { name: '版本记录' });
      await historyDrawer.getByText('198.18.2.0/24', { exact: false }).waitFor();
      await historyDrawer.getByRole('button', { name: '加载更早版本', exact: true }).click();
      await historyDrawer.getByRole('combobox', { name: '起始版本', exact: true }).press('ArrowDown');
      const chosenPublication = first.waitForResponse(response => {
        const url = new URL(response.url());
        return response.status() === 200 && url.pathname === '/v1/current-intent' && url.searchParams.get('revision') === '1';
      });
      await first.locator('.ant-select-item-option').filter({ hasText: /^版本 1$/ }).click();
      await chosenPublication;
      await historyDrawer.getByRole('columnheader', { name: '版本 1', exact: true }).waitFor();
      await historyDrawer.getByText('198.18.2.0/24', { exact: false }).waitFor();
      await first.screenshot({ path: 'web/design-review/implementation/policy-history-real-api.png', fullPage: true, animations: 'disabled' });
      await historyDrawer.locator('.ant-drawer-footer').getByRole('button', { name: '关闭', exact: true }).click();
    }

    async function revokeWorkHistory() {
      const bridge = process.env.TEST_STAGE_DIRECTORY;
      await fsAsync.writeFile(path.join(bridge, 'request-history-revoke'), 'requested\n');
      const deadline = Date.now() + 12000;
      while (!fs.existsSync(path.join(bridge, 'history-revoked'))) {
        if (Date.now() >= deadline) throw new Error('authorization update was not observed');
        await setTimeout(80);
      }
    }

    if (process.env.TEST_POLICY_HISTORY === '1') {
      stage = 'policy history login';
      const page = await login();
      page.setDefaultTimeout(20000);
      await read(page, 'tenant-a');
      await page.getByTestId('intent-revision').waitFor();
      for (const source of ['192.0.2.0/24', '198.18.0.0/24', '198.18.1.0/24', '198.18.2.0/24']) {
        stage = 'publish version ' + source;
        const preview = await draft(page, source, false, false);
        await preview.getByRole('button', { name: '确认并下发' }).click();
        await preview.waitFor({ state: 'hidden' });
      }
      assert.equal((await page.getByTestId('intent-revision').textContent()).trim(), '5');
      await comparePublished(page);
      stage = 'history scoped authorization';
      const forbiddenRevision = await page.evaluate(async () =>
        (await fetch('/v1/current-intent?tenantId=tenant-b&resourceId=policy&revision=1')).status);
      assert.equal(forbiddenRevision, 403);
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(external, []);
      console.log('PASS published policy history: real Chromium created four versions, compared version 1 to version 5 and verified the foreign-resource read was denied.');
      return;
    }

    if (process.env.TEST_INVENTORY_CONSOLE === 'serve-inventory-console') {
      stage = 'inventory login';
      await require(process.env.TEST_BINDING_CONSOLE === '1' ? './binding.cjs' : './inventory.cjs')(await login(), name => { stage = name; });
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(external, []);
      return;
    }

    if (['serve-object-library','serve-egress-target'].includes(process.env.TEST_INVENTORY_CONSOLE)) {
      await require('./catalog.cjs')(await login(), process.env.TEST_INVENTORY_CONSOLE, name => { stage = name; });
      assert.deepEqual(pageErrors, []); assert.deepEqual(external, []); return;
    }

    const routedVerification = {
      '1': verifyInstallations,
      '2': verifyInstallations.verifyConflict,
      '3': verifyInstallations.verifyMixedConflict,
      '4': verifyInstallations.verifyFinalTopology,
    }[process.env.TEST_ROUTED_CONSOLE];
    if (routedVerification) {
      stage = 'login for routed installation lookup';
      await routedVerification(await login(), name => { stage = name; });
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(external, []);
      return;
    }

    stage = 'login and scoped read';
    const first = await login();
    const second = await login();
    await read(first, 'tenant-a');
    await read(second, 'tenant-a');
    await first.getByTestId('intent-revision').waitFor();
    await second.getByTestId('intent-revision').waitFor();
    assert.equal((await first.getByTestId('intent-revision').textContent()).trim(), '1');
    assert.equal((await second.getByTestId('intent-revision').textContent()).trim(), '1');

    stage = 'draft and preview';
    const accepted = await draft(first, '192.0.2.0/24');
    const stale = await draft(second, '203.0.113.0/24');
    await accepted.getByText('技术详情', { exact: true }).click();
    await accepted.getByText('PlanHash', { exact: true }).waitFor();
    await stale.getByText('技术详情', { exact: true }).click();
    await stale.getByText('PlanHash', { exact: true }).waitFor();
    await stale.getByText('技术详情', { exact: true }).click();
    stage = 'submit and authoritative work lookup';
    const submittedRequests = [];
    let losePolicyAck = true;
    await first.context().route('**/v1/intent:submit', async route => {
      submittedRequests.push(JSON.parse(route.request().postData()));
      if (losePolicyAck) {
        losePolicyAck = false;
        const actual = await route.fetch({ headers: { ...await route.request().allHeaders(), 'sec-fetch-site': 'same-origin' } });
        assert.equal(actual.status(), 200);
        await route.abort('failed');
      } else await route.continue();
    });
    await accepted.getByText('技术详情', { exact: true }).click();
    await accepted.getByRole('button', { name: '确认并下发' }).click();
    await accepted.getByText('未收到服务器确认', { exact: true }).waitFor();
    await first.screenshot({path:'web/design-review/implementation/policy-ack-unknown-real-api.png', fullPage:true, animations:'disabled'});
    await accepted.getByRole('button', { name: '重试本次提交', exact: true }).click();
    await first.getByRole('region', { name: '提交记录', exact: true }).waitFor();
    assert.deepEqual(submittedRequests[0], submittedRequests[1]);
    await first.context().unroute('**/v1/intent:submit');
    await accepted.waitFor({ state: 'hidden' });
    assert.equal((await first.getByTestId('intent-revision').textContent()).trim(), '2');
    assert.equal(await first.getByRole('region', { name: '提交记录', exact: true }).count(), 1);
    if (process.env.TEST_SCREENSHOT) await first.screenshot({ path: process.env.TEST_SCREENSHOT });
    stage = 'mobile table containment';
    await first.setViewportSize({ width: 390, height: 820 });
    await first.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
    await first.setViewportSize({ width: 1280, height: 800 });
    stage = 'policy Work link opens the same exact record';
    await first.getByRole('link', { name: '查看安装记录' }).click();
    await first.getByRole('heading', { name: '安装记录' }).waitFor();
    assert.match(new URL(first.url()).searchParams.get('workId'), /^work-[a-f0-9]{64}$/);
    await first.getByRole('region', { name: '提交记录', exact: true }).waitFor();

    stage = 'stale preview conflict';
    await stale.getByRole('button', { name: '确认并下发' }).click();
    await second.getByText('策略已更新，你的修改已保留').waitFor();
    assert.equal(await second.getByRole('region', { name: '提交记录', exact: true }).count(), 0);

    await second.waitForFunction(() => { const button = document.querySelector('.ant-drawer-footer button.ant-btn-primary'); return button && !button.disabled; });
    await second.screenshot({ path: 'web/design-review/implementation/policy-stale-real-api.png', fullPage: true, animations: 'disabled' });
    assert.equal(await stale.getByRole('button', { name: '重新预览', exact: true }).count(), 1);
    await stale.getByRole('button', { name: '重新预览', exact: true }).click();
    await stale.getByRole('button', { name: '确认并下发', exact: true }).waitFor();
    await stale.locator('.sy-diff__summary').filter({hasText:'203.0.113.0/24'}).waitFor();
    await stale.getByRole('button', { name: '← 返回修改', exact: true }).click();
    stage = 'publish enough revisions for two history pages';
    await first.getByRole('link', { name: '策略包', exact: true }).click();
    await read(first, 'tenant-a');
    await first.getByTestId('intent-revision').waitFor();
    for (let index = 0; index < 3; index++) {
      const preview = await draft(first, `198.18.${index}.0/24`);
      await preview.getByRole('button', { name: '确认并下发' }).click();
      await preview.waitFor({ state: 'hidden' });
      assert.equal((await first.getByTestId('intent-revision').textContent()).trim(), String(3 + index));
    }

    await comparePublished(first);

    stage = 'authorized history pagination and detail binding';
    await first.getByRole('link', { name: '查看安装记录' }).click();
    const latestWork = new URL(first.url()).searchParams.get('workId');
    const openHistory = first.getByRole('button', { name: '刷新', exact: true });
    const details = version => first.getByRole('button', { name: `查看版本 ${version} 的安装记录` });
    const rows = first.getByRole('button', { name: /^查看版本/ });
    await openHistory.click();
    await details(5).waitFor();
    assert.deepEqual(await rows.evaluateAll(buttons => buttons.map(button => button.getAttribute('aria-label'))),
      [5, 4, 3, 2].map(version => `查看版本 ${version} 的安装记录`));
    await details(5).click();
    await first.getByRole('region', { name: '安装详情' }).getByRole('heading', { name: '版本 5', exact: true }).waitFor();
    await first.getByText('技术详情', { exact: true }).click();
    await first.getByText('PlanHash', { exact: true }).waitFor();
    assert.match(await first.locator('.sy-binding-details').innerText(), new RegExp(latestWork.slice(0, 10)));
    assert.equal(await first.getByRole('region', { name: '提交记录', exact: true }).count(), 1);
    await first.setViewportSize({ width: 390, height: 820 });
    await first.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
    await first.setViewportSize({ width: 1280, height: 800 });
    await first.getByRole('button', { name: '查看更早' }).click();
    await details(1).waitFor();
    assert.equal(await rows.count(), 1);
    assert.equal(await first.getByRole('button', { name: '查看更早' }).count(), 0);
    await details(1).click();
    await first.getByRole('region', { name: '提交记录', exact: true }).waitFor();
    assert.equal(await first.getByText('计划摘要', { exact: true }).count(), 0);
    await first.getByRole('button', { name: '查看最新' }).click();
    await details(5).waitFor();

    stage = 'history offline failure clears old rows';
    await first.context().setOffline(true);
    await first.getByRole('button', { name: '查看更早' }).click();
    await first.getByText('结果暂时无法确认，请稍后重试。').waitFor();
    assert.equal(await rows.count(), 0);
    stage = 'history online retry';
    await first.context().setOffline(false);
    await openHistory.click();
    await details(5).waitFor();
    stage = 'other granted resource lacks independent history access';
    await first.goto(`${origin}/installations?tenantId=tenant-control&resourceId=policy`);
    assert.equal(await rows.count(), 0);
    await first.getByText('当前权限仅支持按编号查看记录', { exact: true }).waitFor();
    assert.equal(await rows.count(), 0);
    stage = 'history returns after restoring original scope';
    await first.goto(`${origin}/installations?tenantId=tenant-a&resourceId=policy`);
    await openHistory.click();
    await details(5).waitFor();

    stage = 'real Work list revocation leaves exact Work permission';
    await revokeWorkHistory();
    await first.getByRole('button', { name: '查看更早' }).click();
    await first.getByText('当前账户没有访问此资源的权限。').waitFor();
    assert.equal(await rows.count(), 0);
    await first.goto(`${origin}/installations?${new URLSearchParams({tenantId:'tenant-a',resourceId:'policy',workId:latestWork})}`);
    await first.getByRole('region', { name: '提交记录', exact: true }).waitFor();
    console.log('Real browser: exact Work remained readable after the independent history grant was revoked; offline and denied pages were cleared.');

    stage = 'traffic change witness';
    await read(second, 'tenant-control');
    await second.getByText(/默认：转发至 baseline-egress/).waitFor();
    const impact = await draft(second, '198.51.100.0/24', true);
    await impact.locator('.sy-flow__tuple').filter({ hasText: '198.51.100.0' }).waitFor();
    await impact.getByText(/baseline-egress/).first().waitFor();
    await impact.locator('.sy-act.is-after').getByText('阻断', { exact: true }).waitFor();
    await impact.getByRole('button', { name: '← 返回修改' }).click();
    await impact.waitFor({ state: 'hidden' });

    stage = 'foreign tenant rejection';
    await read(second, 'tenant-b');
    await second.getByText('当前账户没有访问此资源的权限。').waitFor();
    assert.equal(await second.getByTestId('intent-revision').count(), 0);
    const forbiddenRevision = await second.evaluate(async () =>
      (await fetch('/v1/current-intent?tenantId=tenant-b&resourceId=policy&revision=1')).status);
    assert.equal(forbiddenRevision, 403);

    stage = 'logout';
    await first.getByRole('button', { name: 'local-admin' }).click();
    await first.getByRole('menuitem', { name: '退出登录' }).click();
    await first.waitForURL(url => url.pathname === '/login');
    const status = await first.evaluate(async () => (await fetch('/v1/current-intent?tenantId=tenant-a&resourceId=policy')).status);
    assert.equal(status, 401);
    assert.deepEqual(pageErrors, []);
    assert.deepEqual(external, []);
    console.log('Real browser: login, scoped read, semantic preview and PlanHash, CAS publication, both history pages, verified Work, mobile containment, stale conflict, tenant denial and logout passed.');
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(`isolated control browser failed at ${stage} (${error.name}); responses: ${JSON.stringify(responses)}`);
  console.error(error.message.split('\n').slice(0, 18).join('\n'));
  process.exitCode = 1;
});
