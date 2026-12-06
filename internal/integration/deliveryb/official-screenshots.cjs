'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { createHash, X509Certificate } = require('node:crypto');
const { waitForLogin } = require('./official-login.cjs');

const lab = process.env.SWITCHYARD_PERSONAL_LAB;
const playwright = process.env.SWY_PLAYWRIGHT;
const executablePath = process.env.SWY_CHROME;
const requested = process.argv[2] || 'final';
const phase = { pre: 'initial', post: 'final' }[requested] || requested;
assert(lab && playwright && executablePath, 'set SWITCHYARD_PERSONAL_LAB, SWY_PLAYWRIGHT and SWY_CHROME');
assert(['initial', 'final'].includes(phase), 'usage: node official-screenshots.cjs initial|final');
const { chromium } = require(playwright);
const origin = 'https://192.168.10.14:8445';
const tenantId = 'tenant-a';
const viewport = { width: 1440, height: 900 };
const pages = [
  ['subjects', '接入角色'],
  ['policies', '策略包'],
  ['installations', '安装记录'],
  ['nodes', '节点与接口'],
  ['objects', '对象库'],
  ['egresses', '稳定出口'],
  ['audit', '审计'],
  ['settings', '租户设置'],
];
const emptyTabs = [
  ['地址组', 'objects'],
  ['域名组', 'objects-domains'],
  ['服务组', 'objects-services'],
  ['外部规则源', 'objects-sources'],
];
const build = JSON.parse(fs.readFileSync(path.join(lab, 'build.json'), 'utf8'));
const manifest = fs.readFileSync(path.join(lab, 'web-sha256sums.txt'), 'utf8');
const manifestHashFile = path.join(lab, 'web-build.sha256');
const manifestHash = fs.existsSync(manifestHashFile) ? fs.readFileSync(manifestHashFile, 'utf8').split(/\s+/)[0] :
  require('crypto').createHash('sha256').update(manifest).digest('hex');
assert(/^[a-f0-9]{64}$/.test(manifestHash), 'expected frontend build manifest SHA-256');
const frozenEntry = manifest.split('\n').map(line => line.trim().split(/\s+/).map((field, index) => index === 1 ? field.replace(/^\*?\.\//, '') : field))
  .find(([, file]) => /^umi\.[0-9a-f]+\.js$/.test(file ?? ''));
assert(frozenEntry, 'frozen entry in the frontend checksum manifest');
const result = { phase, origin, build, webManifestSha256: manifestHash, viewport,
  frontendEntry: { file: frozenEntry[1], sha256: frozenEntry[0] }, startedAt: new Date().toISOString(),
  pages: [], emptyTabs: [] };
const evidence = path.join(lab, 'official-screenshots-' + phase + '.json');
const save = () => fs.writeFileSync(evidence, JSON.stringify(result, null, 2) + '\n', { mode: 0o600 });
const currentOrigin = response => new URL(response.url()).origin === origin;
let stage = 'launch browser';

async function main() {
  const ca = new X509Certificate(fs.readFileSync(path.join(lab, 'controller-state/ca.pem')));
  const spki = createHash('sha256').update(ca.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const browser = await chromium.launch({ executablePath, headless: true, args: [
    '--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage', '--renderer-process-limit=2',
    '--ignore-certificate-errors-spki-list=' + spki,
  ] });
  try {
    const context = await browser.newContext({ viewport });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(22000);
    const calls = [];
    page.on('response', response => {
      if (!currentOrigin(response)) return;
      const url = new URL(response.url());
      if (url.pathname.startsWith('/v1/') || url.pathname.startsWith('/self-service/login')) {
        calls.push({ path: url.pathname, http: response.status(), method: response.request().method() });
      }
    });
    const folder = path.join(lab, 'screenshots');
    fs.mkdirSync(folder, { recursive: true });
    async function shot(name) {
      const file = path.join('screenshots', name + '.png');
      await page.screenshot({ path: path.join(lab, file), animations: 'disabled' });
      return { file, sha256: createHash('sha256').update(fs.readFileSync(path.join(lab, file))).digest('hex') };
    }
    async function recordRoute(route, heading, name) {
      stage = route + ' page';
      const first = calls.length;
      const directory = page.waitForResponse(response =>
        currentOrigin(response) && new URL(response.url()).pathname === '/v1/console/resources');
      const tenants = page.waitForResponse(response =>
        currentOrigin(response) && new URL(response.url()).pathname === '/v1/console/tenants');
      const navigation = await page.goto(origin + '/' + route + '?' + new URLSearchParams({ tenantId }), { waitUntil: 'domcontentloaded' });
      const [resources, tenantResponse] = await Promise.all([directory, tenants]);
      assert.equal(navigation?.status(), 200, route + ' document');
      assert.equal(resources.status(), 200, route + ' resource directory');
      const directoryBody = await resources.json();
      assert.equal(tenantResponse.status(), 200, route + ' tenant directory');
      const tenantBody = await tenantResponse.json();
      assert(tenantBody.complete === true && tenantBody.tenants?.some(tenant => tenant.tenantId === tenantId), route + ' complete tenant directory');
      assert(directoryBody.tenantId === tenantId && typeof directoryBody.authorizationRevision === 'string' && Array.isArray(directoryBody.resources), route + ' authorized resource directory');
      await page.getByRole('heading', { name: heading, level: 1, exact: true }).waitFor();
      await page.locator('.ant-spin-spinning:visible').first().waitFor({ state: 'hidden' });
      assert.equal(new URL(page.url()).pathname, '/' + route, route + ' must not redirect');
      const scope = await page.locator('main').evaluate(main => {
        const errorText = [...main.querySelectorAll('.policy-alert')].map(alert => alert.textContent?.trim()).filter(Boolean);
        const entry = [...document.querySelectorAll('script[src]')].map(script => script.getAttribute('src')).find(src => src?.includes('umi.'));
        return { errorText, entry };
      });
      assert.deepEqual(scope.errorText, [], route + ' visible alerts');
      assert.equal(new URL(scope.entry, origin).pathname.split('/').at(-1), frozenEntry[1],
        route + ' serves the exact frozen JavaScript entry');
      if (result.frontendEntry.servedSha256 === undefined) {
        const served = await page.evaluate(async entry => {
          const response = await fetch(entry, { cache: 'no-store', credentials: 'same-origin' });
          if (!response.ok) throw new Error('entry HTTP ' + response.status);
          const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', await response.arrayBuffer()));
          return Array.from(bytes, value => value.toString(16).padStart(2, '0')).join('');
        }, scope.entry);
        assert.equal(served, frozenEntry[0], 'actual browser JavaScript digest');
        result.frontendEntry.servedSha256 = served;
      }
      const screenshot = name ? await shot(name) : undefined;
      result.pages.push({ route, heading, documentHTTP: navigation.status(), directoryHTTP: resources.status(),
        authorizationRevision: directoryBody.authorizationRevision, entry: scope.entry, trackedRequests: calls.slice(first), ...screenshot });
      save();
      return directoryBody.resources;
    }

    stage = 'load and capture actual Ory login';
    const first = calls.length;
    await waitForLogin(page,origin);
    await page.locator('input[name=identifier]').waitFor();
    assert.equal(new URL(page.url()).pathname, '/login');
    const loginRequests = calls.slice(first);
    assert(loginRequests.some(entry => entry.http === 200 && entry.method === 'GET' && entry.path.startsWith('/self-service/login')),
      'successful Ory same-origin login form response');
    result.pages.push({ route: 'login', trackedRequests: loginRequests, ...await shot(phase === 'initial' ? 'login' : 'login-post') });
    save();
    stage = 'authenticate screenshot session';
    await page.locator('input[name=identifier]').fill('admin');
    await page.locator('input[name=password]').fill('admin');
    await page.locator('input[name=password]').press('Enter');
    await page.waitForURL('**/subjects');

    for (const [route, heading] of (phase === 'initial' ? pages.filter(([route]) => route === 'objects') : pages)) {
      const name = phase === 'initial' ? route === 'objects' ? undefined : 'empty-' + route :
        route;
      const resources = await recordRoute(route, heading, name);
      if (route === 'objects' && phase === 'initial') {
        assert(!resources.some(resource => resource.kind === 'object-library' && resource.availability !== 'archived'),
          'call pre before creating an object library');
        for (const [tabName, filename] of emptyTabs) {
          stage = 'empty objects tab ' + tabName;
          const tab = page.getByRole('tab', { name: tabName, exact: true });
          await tab.click();
          assert.equal(await tab.getAttribute('aria-selected'), 'true');
          const empty = page.getByText('当前租户暂无可访问的对象库', { exact: true });
          await empty.waitFor({ state: 'visible' });
          const panel = page.locator('.sy-surface').filter({ has: empty });
          const refresh = panel.getByRole('button', { name: '刷新', exact: true });
          const create = panel.getByRole('button', { name: '新建对象库', exact: true }).first();
          assert(await refresh.isEnabled() && await create.isEnabled(), tabName + ' refresh and create entry');
          const position = await panel.boundingBox();
          assert(position, tabName + ' empty panel is visible');
          const screenshot = await shot(filename);
          result.emptyTabs.push({ tab: tabName, panelTop: position.y, refresh: true, create: true, ...screenshot });
          if (tabName === '地址组') Object.assign(result.pages.find(pageResult => pageResult.route === 'objects'), screenshot);
          save();
        }
      }
      if (route === 'nodes' && phase === 'final') {
        stage = 'existing links tab';
        const firstRequest = calls.length;
        const links = page.getByRole('tab', { name: '既有链路', exact: true });
        await links.click();
        assert.equal(await links.getAttribute('aria-selected'), 'true');
        const pathPanel = page.locator('#device-exit-path');
        await pathPanel.getByRole('heading', { name: '核对设备出口路径', exact: true }).waitFor();
        const pathForm = pathPanel.getByRole('button', { name: '核对路径', exact: true });
        const noExits = pathPanel.getByText('暂无可核对的稳定出口', { exact: true });
        const noNodes = pathPanel.getByText('暂无可查询设备的节点', { exact: true });
        await pathForm.or(noExits).or(noNodes).first().waitFor();
        await page.locator('.ant-spin-spinning:visible').first().waitFor({ state: 'hidden' });
        result.links = { trackedRequests: calls.slice(firstRequest), formVisible: await pathForm.isVisible(),
          ...await shot('nodes-links') };
        save();
      }
    }
    result.result = 'passed';
  } finally {
    await browser.close();
  }
}

save();
main().catch(error => {
  result.result = 'failed';
  result.failure = { stage, reason: error.message.split('\n')[0] };
  process.exitCode = 1;
}).finally(() => {
  result.finishedAt = new Date().toISOString();
  save();
  console.log(JSON.stringify({ result: result.result, failure: result.failure, evidence }));
});
