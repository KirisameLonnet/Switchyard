'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');

const tenantId = 'tenant-a';
const retriedSteps = new Set();

async function readyDirectory(page, endpoint, query, find) {
  const url = endpoint + '?' + new URLSearchParams({ tenantId, ...query });
  let status;
  for (let attempt = 0; attempt < 14; attempt++) {
    const response = await page.evaluate(async url => {
      const reply = await fetch(url, { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(12000) });
      return { status: reply.status, data: await reply.json().catch(() => null) };
    }, url);
    status = response.status;
    if (status === 200) {
      const matched = find(response.data);
      if (matched) return { endpoint, http: status, matched };
    } else if (status !== 503) {
      throw Error(endpoint + ' returned HTTP ' + status);
    }
    await delay(1500);
  }
  throw Error(endpoint + ' lacks the expected current option (HTTP ' + status + ')');
}

const resourceDirectory = (page, criteria) => readyDirectory(page, '/v1/console/resources', {}, body =>
  body?.resources?.find(row => Object.entries(criteria).every(([key,value]) => row[key] === value) &&
    !['archived', 'forbidden', 'not-found'].includes(row.availability)));

const roleDirectory = (page, nodeId, alias) => readyDirectory(page, '/v1/inventory',
  { nodeId, kind: 'INVENTORY_CATALOG_KIND_SUBJECTS', pageSize: 100 }, body =>
    body?.items?.map(row => row.subject).find(role => role?.alias === alias && role.observedAddresses?.length));

async function chooseReadyOption(page, trigger, label, { check, prefix = false, step = label }) {
  const root = trigger.locator('xpath=ancestor-or-self::div[contains(concat(" ", normalize-space(@class), " "), " ant-select ")][1]');
  const input = root.getByRole('combobox');
  const optionList = page.locator('.ant-select-dropdown:visible .ant-select-item-option');
  const option = (prefix ? optionList.filter({ hasText: label }) : optionList.getByText(label, { exact: true })).first();
  const waitForOption = async () => {
    const selector = root.locator('xpath=self::div[not(contains(concat(" ",normalize-space(@class)," ")," ant-select-disabled ")) and not(contains(concat(" ",normalize-space(@class)," ")," ant-select-loading "))]').locator('.ant-select-selector');
    await selector.waitFor({ state: 'visible', timeout: 20000 });
    if (await input.getAttribute('aria-expanded') !== 'true') await selector.click({ timeout: 12000 });
    await option.waitFor({ state: 'visible', timeout: 12000 });
  };
  if (check) await check();
  try {
    await waitForOption();
    await option.click({ timeout: 10000 });
  } catch (original) {
    const key = JSON.stringify([step, label]);
    if (!check || original.name !== 'TimeoutError' || retriedSteps.has(key)) throw original;
    const proof = await check();
    await waitForOption();
    const visibleLabel = await option.innerText();
    retriedSteps.add(key);
    const event = {
      category: 'browser-step-retry', countsAgainstRepairBudget: false, at: new Date().toISOString(), step, label,
      initialTimeout: original.message.split('\n').slice(0, 12).join('\n'), directoryProof: proof, visibleLabel,
    };
    try {
      const alreadySelected = await option.evaluate(element => {
        const row = element.closest('.ant-select-item-option');
        return row?.classList.contains('ant-select-item-option-selected') || row?.getAttribute('aria-selected') === 'true';
      });
      if (alreadySelected) {
        event.result = 'already-selected';
        return;
      }
      await option.click({ timeout: 10000 });
      event.result = 'passed';
    } catch (error) {
      event.result = 'failed';
      event.failure = error.message.split('\n')[0];
      throw error;
    } finally {
      fs.appendFileSync(path.join(process.env.SWITCHYARD_PERSONAL_LAB, 'browser-step-retries.ndjson'), JSON.stringify(event) + '\n', { mode: 0o600 });
    }
  }
}

module.exports = { chooseReadyOption, readyDirectory, resourceDirectory, roleDirectory };
