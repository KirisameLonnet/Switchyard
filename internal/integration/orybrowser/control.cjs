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
      await page.getByRole('button', { name: '登录', exact: true }).click();
      await page.waitForURL(`${origin}/subjects`);
      await page.getByRole('heading', { name: '接入角色' }).waitFor();
      await page.goto(`${origin}/policies`);
      await page.getByRole('heading', { name: '策略包' }).waitFor();
      return page;
    }

    async function read(page, tenant) {
      await page.getByLabel('租户 ID', { exact: true }).fill(tenant);
      await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
      await page.getByRole('button', { name: '读取策略', exact: true }).click();
    }

    async function draft(page, source, changesTraffic = false) {
      await page.getByRole('button', { name: '添加阻断规则', exact: true }).click();
      const editor = page.getByRole('dialog', { name: '添加阻断规则' });
      await editor.getByLabel('来源 IP/CIDR', { exact: true }).fill(source);
      await editor.getByRole('button', { name: '保存规则' }).click();
      await page.getByRole('button', { name: '预览差异' }).click();
      const preview = page.getByRole('dialog', { name: '差异预览' });
      await preview.waitFor();
      await preview.getByText(source, { exact: false }).waitFor();
      await preview.getByText(changesTraffic
        ? '检测到策略流量行为变化。'
        : '在已建模的报文字段中，流量行为无变化。', { exact: true }).waitFor();
      return preview;
    }

    if (process.env.TEST_INVENTORY_CONSOLE === 'serve-inventory-console') {
      stage = 'inventory login';
      await require('./inventory.cjs')(await login(), name => { stage = name; });
      assert.deepEqual(pageErrors, []);
      assert.deepEqual(external, []);
      return;
    }

    const routedVerification = {
      '1': verifyInstallations,
      '2': verifyInstallations.verifyConflict,
      '3': verifyInstallations.verifyMixedConflict,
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
    await accepted.getByText('计划摘要', { exact: true }).waitFor();
    await stale.getByText('计划摘要', { exact: true }).waitFor();
    stage = 'submit and authoritative work lookup';
    await accepted.getByRole('button', { name: '提交意图' }).click();
    await first.getByText('意图提交已核对', { exact: true }).waitFor();
    await accepted.waitFor({ state: 'hidden' });
    assert.equal((await first.getByTestId('intent-revision').textContent()).trim(), '2');
    assert.equal(await first.getByText('安装未确认', { exact: true }).count(), 1);
    if (process.env.TEST_SCREENSHOT) await first.screenshot({ path: process.env.TEST_SCREENSHOT });
    stage = 'mobile table containment';
    await first.setViewportSize({ width: 390, height: 820 });
    await first.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
    await first.setViewportSize({ width: 1280, height: 800 });
    stage = 'policy Work link opens the same exact record';
    await first.getByRole('link', { name: '查看安装记录' }).click();
    await first.getByRole('heading', { name: '安装记录' }).waitFor();
    assert.match(await first.getByLabel('工作 ID', { exact: true }).inputValue(), /^work-[a-f0-9]{64}$/);
    await first.getByRole('button', { name: '查询工作记录' }).click();
    await first.getByText('意图提交已核对', { exact: true }).waitFor();

    stage = 'stale preview conflict';
    await stale.getByRole('button', { name: '提交意图' }).click();
    await second.getByText('当前版本已变化。请重新读取策略后再预览。').waitFor();
    assert.equal(await second.getByText('意图提交已核对', { exact: true }).count(), 0);

    stage = 'publish enough revisions for two history pages';
    await first.getByRole('link', { name: '策略包', exact: true }).click();
    await read(first, 'tenant-a');
    await first.getByTestId('intent-revision').waitFor();
    for (let index = 0; index < 3; index++) {
      const preview = await draft(first, `198.18.${index}.0/24`);
      await preview.getByRole('button', { name: '提交意图' }).click();
      await preview.waitFor({ state: 'hidden' });
      assert.equal((await first.getByTestId('intent-revision').textContent()).trim(), String(3 + index));
    }

    stage = 'authorized history pagination and detail binding';
    await first.getByRole('link', { name: '查看安装记录' }).click();
    const workField = first.getByLabel('工作 ID', { exact: true });
    const latestWork = await workField.inputValue();
    await workField.fill('');
    const openHistory = first.getByRole('button', { name: '查看历史', exact: true });
    const details = version => first.getByRole('button', { name: `查看版本 ${version} 的安装记录` });
    const rows = first.getByRole('button', { name: /^查看版本/ });
    await openHistory.click();
    await details(5).waitFor();
    assert.deepEqual(await rows.evaluateAll(buttons => buttons.map(button => button.getAttribute('aria-label'))),
      [5, 4, 3, 2].map(version => `查看版本 ${version} 的安装记录`));
    await details(5).click();
    await first.getByText('计划摘要', { exact: true }).waitFor();
    assert.equal(await workField.inputValue(), latestWork);
    assert.equal(await first.getByText('安装未确认', { exact: true }).count(), 1);
    await first.setViewportSize({ width: 390, height: 820 });
    await first.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
    await first.setViewportSize({ width: 1280, height: 800 });
    await first.getByRole('button', { name: '查看更早' }).click();
    await details(1).waitFor();
    assert.equal(await rows.count(), 1);
    assert.equal(await first.getByRole('button', { name: '查看更早' }).count(), 0);
    await details(1).click();
    await first.getByText('意图提交已核对', { exact: true }).waitFor();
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
    const tenant = first.getByLabel('租户 ID', { exact: true });
    await tenant.fill('tenant-control');
    assert.equal(await rows.count(), 0);
    await openHistory.click();
    await first.getByText('当前账户没有访问此资源的权限。').waitFor();
    assert.equal(await rows.count(), 0);
    stage = 'history returns after restoring original scope';
    await tenant.fill('tenant-a');
    await openHistory.click();
    await details(5).waitFor();

    stage = 'real Work list revocation leaves exact Work permission';
    const bridge = process.env.TEST_STAGE_DIRECTORY;
    await fsAsync.writeFile(path.join(bridge, 'request-history-revoke'), 'requested\n');
    const deadline = Date.now() + 12000;
    while (!fs.existsSync(path.join(bridge, 'history-revoked'))) {
      if (Date.now() >= deadline) throw new Error('authorization update was not observed');
      await setTimeout(80);
    }
    await first.getByRole('button', { name: '查看更早' }).click();
    await first.getByText('当前账户没有访问此资源的权限。').waitFor();
    assert.equal(await rows.count(), 0);
    await workField.fill(latestWork);
    await first.getByRole('button', { name: '查询工作记录' }).click();
    await first.getByText('意图提交已核对', { exact: true }).waitFor();
    console.log('Real browser: exact Work remained readable after the independent history grant was revoked; offline and denied pages were cleared.');

    stage = 'traffic change witness';
    await read(second, 'tenant-control');
    await second.getByText('路由至 baseline-egress', { exact: true }).waitFor();
    const impact = await draft(second, '198.51.100.0/24', true);
    await impact.getByText('198.51.100.0 → 0.0.0.0 · 协议 0', { exact: true }).waitFor();
    await impact.getByText('baseline-egress', { exact: true }).waitFor();
    await impact.getByText('阻断', { exact: true }).waitFor();
    await impact.getByRole('button', { name: '继续编辑' }).click();
    await impact.waitFor({ state: 'hidden' });

    stage = 'foreign tenant rejection';
    await read(second, 'tenant-b');
    await second.getByText('当前账户没有访问此资源的权限。').waitFor();
    assert.equal(await second.getByTestId('intent-revision').count(), 0);

    stage = 'logout';
    await first.getByRole('button', { name: '当前会话' }).click();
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
  if (error.name === 'TimeoutError') console.error(error.message.split('\n').slice(0, 14).join('\n'));
  process.exitCode = 1;
});
