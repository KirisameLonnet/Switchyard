'use strict';

const assert = require('node:assert/strict');
const { once } = require('node:events');
const { readFile } = require('node:fs/promises');
const { createConnection, createServer } = require('node:net');
const { chromium } = require('../../../web/node_modules/playwright-core');

const [socket, passwordFile, executablePath, pin] = process.argv.slice(2);

async function applyNativeRules() {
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
  const origin = `https://opnsense.internal:${relay.address().port}`;
  let browser;
  let step = 'start browser';
  try {
    browser = await chromium.launch({
      executablePath, headless: true,
      args: [
        `--ignore-certificate-errors-spki-list=${pin}`,
        '--host-resolver-rules=MAP opnsense.internal 127.0.0.1, MAP * ~NOTFOUND',
        '--disable-background-networking', '--disable-dev-shm-usage', '--no-proxy-server',
      ],
    });
    const context = await browser.newContext({ locale: 'en-US' });
    await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(12000);
    step = 'open the vendor login form';
    await page.goto(`${origin}/ui/firewall/filter`, { waitUntil: 'domcontentloaded' });
    await page.locator('#usernamefld').fill('root');
    await page.locator('#passwordfld').fill(password);
    step = 'sign in and open the vendor rule editor';
    await page.locator('button[name=login]').click();
    await page.goto(`${origin}/ui/firewall/filter`, { waitUntil: 'domcontentloaded' });
    const apply = page.locator('button#reconfigureAct[data-endpoint="/api/firewall/filter/apply"]')
      .and(page.getByRole('button', { name: 'Apply', exact: true }));
    await apply.waitFor({ state: 'visible' });
    step = 'click Apply and verify the native response';
    const [response] = await Promise.all([
      page.waitForResponse(entry => entry.request().method() === 'POST' &&
        new URL(entry.url()).pathname === '/api/firewall/filter/apply'),
      apply.click(),
    ]);
    assert(response.ok());
    assert.match((await response.json()).status, /^ok\b/i);
    process.stdout.write('The authenticated OPNsense browser clicked the native firewall Apply button and received a successful response.\n');
  } catch (error) {
    throw new Error(`OPNsense browser failed to ${step} (${error.name})`);
  } finally {
    if (browser) await browser.close();
    await new Promise(resolve => relay.close(resolve));
  }
}

applyNativeRules().catch(error => {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
});
