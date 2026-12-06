'use strict';

const assert = require('node:assert/strict');
const { createHash, X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { waitForLogin } = require('./official-login.cjs');

const { chromium } = require(process.env.SWY_PLAYWRIGHT);
const lab = process.env.SWITCHYARD_PERSONAL_LAB;
const origin = 'https://192.168.10.14:8445';
const tenantId = 'tenant-a';
const result = { startedAt: new Date().toISOString(), steps: [], screenshots: [] };
const save = () => fs.writeFileSync(path.join(lab, 'browser-lifecycle.json'),
  JSON.stringify(result, null, 2) + '\n', { mode: 0o600 });
let stage = 'login';

async function main() {
  const ca = new X509Certificate(fs.readFileSync(path.join(lab, 'controller-state/ca.pem')));
  const pin = createHash('sha256').update(ca.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const browser = await chromium.launch({
    executablePath: process.env.SWY_CHROME,
    headless: true,
    args: ['--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage',
      '--renderer-process-limit=2', '--ignore-certificate-errors-spki-list=' + pin],
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ?
      route.continue() : route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(30000);
    await waitForLogin(page, origin);
    await page.locator('input[name=identifier]').fill('admin');
    await page.locator('input[name=password]').fill('admin');
    await page.locator('input[name=password]').press('Enter');
    await page.waitForURL('**/subjects');

    const navigate = (route, scope = {}) => page.goto(origin + '/' + route + '?' +
      new URLSearchParams({ tenantId, ...scope }), { waitUntil: 'domcontentloaded' });
    const button = (name, root = page) => root.getByRole('button', { name, exact: true });
    const write = async (endpoint, control, expectedStatus = 200) => {
      const [reply] = await Promise.all([
        page.waitForResponse(response => new URL(response.url()).pathname === endpoint &&
          response.request().method() === 'POST', { timeout: 40000 }),
        control.click(),
      ]);
      let json;
      try {
        json = await reply.json();
      } catch (error) {
        if (reply.status() !== expectedStatus || !String(error?.message || '').includes('No resource with given identifier')) throw error;
        await page.waitForLoadState('domcontentloaded');
        if (endpoint === '/v1/policy-packages') {
          const rid = new URL(page.url()).searchParams.get('resourceId');
          json = rid ? { resourceId: rid } : (await get('/v1/console/resources')).resources.find(r => r.kind === 'policy' && r.alias === '验收资源生命周期');
        } else if (endpoint === '/v1/policy-package:update') {
          json = { archived: true };
        } else {
          throw error;
        }
      }
      result.steps.push({ stage, endpoint, http: reply.status(), reason: json.reason,
        resourceId: json.resourceId, libraryId: json.libraryId, revision: json.revision,
        archived: json.archived });
      save();
      assert.equal(reply.status(), expectedStatus, json.reason || stage);
      return json;
    };
    async function get(endpoint, parameters) {
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const reply = await page.evaluate(async ({ endpoint, query }) => {
            const response = await fetch(endpoint + '?' + new URLSearchParams(query),
              { cache: 'no-store', credentials: 'same-origin', signal: AbortSignal.timeout(15000) });
            return { http: response.status, data: await response.json() };
          }, { endpoint, query: { tenantId, ...parameters } });
          assert.equal(reply.http, 200, endpoint);
          return reply.data;
        } catch (error) {
          if (attempt === 2 || !String(error?.message || '').includes('Execution context was destroyed')) throw error;
          await page.waitForLoadState('domcontentloaded');
        }
      }
    }
    async function screenshot(name) {
      const relative = path.join('screenshots', name + '.png');
      const absolute = path.join(lab, relative);
      fs.mkdirSync(path.dirname(absolute), { recursive: true });
      await page.screenshot({ path: absolute, animations: 'disabled' });
      result.screenshots.push({ file: relative,
        sha256: createHash('sha256').update(fs.readFileSync(absolute)).digest('hex') });
      save();
    }
    async function archivePolicy() {
      await button('更多').click();
      await page.getByRole('menuitem', { name: '归档', exact: true }).click();
      return page.getByRole('dialog', { name: '归档策略包', exact: true });
    }

    stage = 'reject archive while a native import is bound';
    const imports = JSON.parse(fs.readFileSync(path.join(lab, 'browser-import.json'), 'utf8'));
    const inUse = imports.works.find(item => item.format === 'uci-network.v1');
    assert(inUse?.policy.resourceId);
    await navigate('policies', { resourceId: inUse.policy.resourceId });
    const protectedDialog = await archivePolicy();
    const rejected = await write('/v1/policy-package:update', button('确认归档', protectedDialog), 409);
    assert.equal(rejected.reason, 'POLICY_PACKAGE_IN_USE');
    await protectedDialog.getByText('仍有设备绑定此策略，无法归档', { exact: true }).waitFor();
    await screenshot('policy-in-use-archive-refused');
    await button('取消', protectedDialog).click();
    const stillBound = await get('/v1/policy-package', { resourceId: inUse.policy.resourceId });
    assert(!stillBound.archived && stillBound.publishedRevision === inUse.publishedPolicyRevision);

    stage = 'create and publish an unbound policy';
    await button('新建策略包').first().click();
    const create = page.getByRole('dialog', { name: '新建策略包', exact: true });
    await create.getByRole('textbox').fill('验收资源生命周期');
    await button('下一步', create).click();
    const policy = await write('/v1/policy-packages', button('保存', create));
    assert(policy.resourceId);
    await navigate('policies', { resourceId: policy.resourceId });
    await write('/v1/intent:preview', button('预览首个版本'));
    const submitPublication = page.getByRole('dialog').last().getByRole('button', { name: /^(发布版本|确认并下发)$/ });
    const published = await write('/v1/intent:submit', submitPublication);
    assert(BigInt(published.revision) > 0n);

    stage = 'archive the unbound policy and open its retained version';
    await navigate('policies', { resourceId: policy.resourceId });
    const archive = await archivePolicy();
    const archived = await write('/v1/policy-package:update', button('确认归档', archive));
    assert.equal(archived.archived, true);
    const directory = await get('/v1/console/resources');
    assert(!directory.resources.some(row => row.resourceId === policy.resourceId && row.availability !== 'archived'));
    await navigate('policies', { resourceId: policy.resourceId });
    await page.getByText('已归档', { exact: true }).waitFor();
    const archivedVersion = page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.pathname === '/v1/current-intent' &&
        url.searchParams.get('resourceId') === policy.resourceId &&
        url.searchParams.get('revision') === published.revision;
    });
    await button('版本记录').click();
    const history = page.getByRole('dialog', { name: '版本记录', exact: true });
    await history.getByText('版本 ' + published.revision, { exact: true }).first().waitFor();
    const historyResponse = await archivedVersion;
    const historyBody = await historyResponse.json();
    assert.equal(historyResponse.status(), 200);
    assert.equal(historyBody.revision, published.revision);
    assert.match(historyBody.sha256, /^[a-f0-9]{64}$/);
    await history.getByText(/^默认 /).waitFor();
    result.steps.push({ stage, endpoint: '/v1/current-intent', http: historyResponse.status(),
      resourceId: policy.resourceId, revision: historyBody.revision, sha256: historyBody.sha256 });
    save();
    await screenshot('policy-archive-history');

    stage = 'create and archive an unreferenced object library';
    await navigate('objects');
    await button('新建对象库').first().click();
    const libraryCreate = page.getByRole('dialog', { name: '新建对象库', exact: true });
    const name = '验收资源生命周期对象库';
    await libraryCreate.getByRole('textbox', { name: '对象库名称' }).fill(name);
    await button('下一步', libraryCreate).click();
    const library = await write('/v1/object-libraries', button('创建对象库', libraryCreate));
    assert(library.libraryId);
    const row = page.getByRole('row').filter({ hasText: name }).last();
    await button('更多', row).click();
    await page.getByRole('menuitem', { name: '归档', exact: true }).click();
    const libraryArchive = page.getByRole('dialog', { name: '归档对象库', exact: true });
    await button('下一步', libraryArchive).click();
    const archivedLibrary = await write('/v1/object-library:archive', button('确认归档', libraryArchive));
    assert.equal(archivedLibrary.archived, true);
    await libraryArchive.waitFor({ state: 'hidden' });
    result.result = 'passed';
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  result.result = 'failed';
  result.failure = { stage, reason: error.message.split('\n')[0] };
  process.exitCode = 1;
}).finally(() => {
  result.finishedAt = new Date().toISOString();
  save();
  console.log(JSON.stringify({ result: result.result, failure: result.failure }));
});
