'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { readFile } = require('node:fs/promises');
const { createConnection, createServer } = require('node:net');
const { chromium } = require('../../../web/node_modules/playwright-core');

const [socket, passwordFile, executablePath, pin] = process.argv.slice(2);

async function applyLocalRule() {
  assert.match(pin, /^[A-Za-z0-9+/]{43}=$/);
  const password = (await readFile(passwordFile, 'utf8')).trim();
  assert.match(password, /^[a-f0-9]{48}$/);
  const relay = createServer(client => {
    const backend = createConnection({ path: socket });
    client.on('error', () => backend.destroy());
    client.on('close', () => backend.destroy());
    backend.on('error', () => client.destroy());
    client.pipe(backend).pipe(client);
  });
  relay.listen(0, '127.0.0.1');
  await once(relay, 'listening');
  const origin = `https://openwrt.internal:${relay.address().port}`;
  const rulePath = '/cgi-bin/luci/admin/network/firewall/rules';
  const originalRule = 'Independent native rejected service';
  const newRule = 'Independent LuCI edited service';
  let browser;
  let step = 'start isolated browser';
  const requests = [];
  try {
    browser = await chromium.launch({ executablePath, headless: true, args: [
      `--ignore-certificate-errors-spki-list=${pin}`,
      '--host-resolver-rules=MAP openwrt.internal 127.0.0.1, MAP * ~NOTFOUND',
      '--disable-background-networking', '--disable-dev-shm-usage', '--no-proxy-server',
    ] });
    const session = await browser.newContext({ locale: 'en-US' });
    await session.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await session.newPage();
    page.setDefaultTimeout(11000);
    page.on('response', response => {
      const path = new URL(response.url()).pathname;
      if (response.request().method() === 'POST' && path.includes('/admin/uci/')) {
        requests.push(`${path.split('/').at(-1)}=${response.status()}`);
      }
    });
    step = 'open the native login form';
    await page.goto(`${origin}${rulePath}`, { waitUntil: 'domcontentloaded' });
    await page.locator('input[name=luci_username]').fill('root');
    await page.locator('input[name=luci_password]').fill(password);
    await page.getByRole('button', { name: 'Log in', exact: true }).click();

    step = 'edit the independent native traffic rule';
    const row = page.locator('[data-sid="swy_traffic_reject"]').filter({ hasText: originalRule });
    await row.getByRole('button', { name: 'Edit', exact: true }).click();
    const editor = page.locator('.modal:visible');
    await editor.locator('input[id$=".swy_traffic_reject.name"]').fill(newRule);
    await editor.getByRole('button', { name: 'Save', exact: true }).click();

    step = 'locate the native Save & Apply control';
    const apply = page.locator('.cbi-page-actions .cbi-dropdown.cbi-button-apply')
      .getByText('Save & Apply', { exact: true }).filter({ visible: true });
    await apply.waitFor({ state: 'visible' });
    step = 'send and confirm native UCI Apply';
    const applyResponse = page.waitForResponse(response => response.request().method() === 'POST' &&
      new URL(response.url()).pathname.endsWith('/admin/uci/apply_rollback') && response.status() === 200);
    const confirmResponse = page.waitForResponse(response => response.request().method() === 'POST' &&
      new URL(response.url()).pathname.endsWith('/admin/uci/confirm') && response.ok());
    await Promise.all([applyResponse, confirmResponse, apply.click()]);
    step = 'read the committed local rule after LuCI Apply';
    await page.getByText(newRule, { exact: true }).waitFor({ state: 'visible' });
    process.stdout.write('Chromium edited the independent LuCI rule and received successful native Apply and confirm responses.\n');
  } catch (error) {
    throw new Error(`LuCI browser failed to ${step} (${error.name}, native results: ${requests.join(', ') || 'none'})`);
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => relay.close(resolve));
  }
}

applyLocalRule().catch(error => {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
});
