// Rendered binding Work regression using a loopback API fixture. This is
// separate from the real Ory/serve and native kernel integration tests.
const { chromium } = require('playwright-core');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const root = path.resolve(__dirname, '../dist');
const resource = 'role-binding-' + 'a'.repeat(64), work = 'work-' + 'b'.repeat(64);
let scenario = 'unobserved';
const observation = () => {
  if (scenario === 'unknown-record') return { phase: 'ROLE_BINDING_INSTALLATION_PHASE_UNKNOWN', nativeHealth: 'ROLE_BINDING_NATIVE_HEALTH_UNKNOWN' };
  const value = { phase: 'ROLE_BINDING_INSTALLATION_PHASE_CONFIRMED', desiredRevision: '4', assignedRevision: '4', confirmedRevision: '4',
    nodeId: 'native-node', namespaceId: 'native-namespace', observedDigest: 'c'.repeat(64), receiptDigest: 'd'.repeat(64), nativeHealth: 'ROLE_BINDING_NATIVE_HEALTH_UNOBSERVED' };
  if (scenario !== 'unobserved') {
    value.nativeObservedAt = new Date().toISOString();
    value.nativeHealth = { fresh: 'ROLE_BINDING_NATIVE_HEALTH_FRESH', conflict: 'ROLE_BINDING_NATIVE_HEALTH_CONFLICTED', unknown: 'ROLE_BINDING_NATIVE_HEALTH_UNKNOWN' }[scenario];
    if (scenario !== 'unknown') value.nativeDigest = scenario === 'conflict' ? 'e'.repeat(64) : value.observedDigest;
  }
  return value;
};
const server = http.createServer((request, response) => {
  const url = new URL(request.url, 'http://127.0.0.1');
  if (url.pathname === '/v1/commit-work') {
    response.setHeader('content-type', 'application/json');
    if (scenario === 'unavailable' || scenario === 'forbidden') { response.writeHead(scenario === 'unavailable' ? 503 : 403).end('{}'); return; }
    response.end(JSON.stringify({ tenantId: 'tenant-a', resourceId: resource, workId: work, revision: '4', planHash: 'f'.repeat(64), artifactDigest: '1'.repeat(64), roleBindingInstallation: observation() })); return;
  }
  const file = url.pathname === '/installations' ? path.join(root, 'index.html') : path.resolve(root, '.' + url.pathname);
  if (!file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) { response.writeHead(404).end(); return; }
  response.setHeader('content-type', file.endsWith('.js') ? 'application/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html');
  fs.createReadStream(file).pipe(response);
});
(async () => {
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ headless: true, executablePath: process.env.SWITCHYARD_CHROMIUM, args: ['--disable-background-networking', '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'] });
  try {
    const context = await browser.newContext();
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await context.newPage(), errors = [];
    page.on('pageerror', error => errors.push(String(error)));
    await page.goto(`${origin}/installations?tenantId=tenant-a&resourceId=${resource}&workId=${work}`);
    await page.getByRole('button', { name: '查询工作记录' }).click();
    await page.getByText('尚无原生观察', { exact: true }).waitFor();
    await page.getByText('已确认', { exact: true }).waitFor();
    for (const [next, text] of [['fresh', '观察新鲜且匹配'], ['conflict', '原生状态冲突'], ['unknown', '原生状态未知']]) {
      scenario = next;
      await page.getByRole('button', { name: '刷新状态' }).click();
      await page.getByText(text, { exact: true }).waitFor();
      assert.equal(await page.getByText('已确认', { exact: true }).count(), 1);
    }
    scenario = 'unknown-record';
    await page.getByRole('button', { name: '刷新状态' }).click();
    await page.getByText('状态未知', { exact: true }).waitFor();
    assert.equal(await page.getByText('尚未分配', { exact: true }).count(), 0);
    assert.equal(await page.getByText('尚未确认', { exact: true }).count(), 0);
    scenario = 'unavailable';
    await page.getByRole('button', { name: '刷新状态' }).click();
    await page.getByText('安装数据已过期，以下为上次查询结果。', { exact: true }).waitFor();
    scenario = 'forbidden';
    await page.getByRole('button', { name: '刷新状态' }).click();
    await page.waitForFunction(expected => !document.body.textContent.includes(expected), work);
    assert.deepEqual(errors, []);
    console.log('PASS: rendered binding confirmation/native state remain separate; stale data marked; authorization loss clears protected result. Loopback API fixture only.');
  } finally { await browser.close(); }
})().then(() => server.close()).catch(error => { console.error(error); server.close(); process.exitCode = 1; });
