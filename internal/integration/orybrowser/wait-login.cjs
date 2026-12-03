'use strict';

async function waitForLogin(page, origin) {
  const flow = page.waitForResponse(response => {
    const url = new URL(response.url());
    return url.origin === origin && response.request().method() === 'GET' && response.status() === 200 &&
      ['/self-service/login/browser', '/self-service/login/flows'].includes(url.pathname);
  }, { timeout: 60000 });
  const navigation = page.goto(origin + '/login', { waitUntil: 'domcontentloaded', timeout: 60000 });
  await Promise.all([flow, navigation]);
  await page.locator('input[name="identifier"]').waitFor({ state: 'visible', timeout: 30000 });
}

module.exports = { waitForLogin };
