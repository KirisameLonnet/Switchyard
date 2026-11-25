const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');

async function readWorkIDs(stage) {
  const source = path.join(process.env.TEST_STAGE_DIRECTORY, `entries-${stage}.json`);
  const deadline = Date.now() + 18000;
  while (Date.now() < deadline) {
    try {
      const ids = JSON.parse(await fs.readFile(source, 'utf8'));
      assert.ok(ids.length > 0 && ids.every(id => /^work-[a-f0-9]{64}$/.test(id)));
      return ids;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      await setTimeout(80);
    }
  }
  throw new Error(`the fixture did not publish ${stage}`);
}

function acknowledge(stage) {
  return fs.writeFile(path.join(process.env.TEST_STAGE_DIRECTORY, `verified-${stage}`), 'verified\n');
}

async function verifyInstallations(page, setStage) {
  await page.getByRole('link', { name: '安装记录', exact: true }).click();
  await page.getByRole('heading', { name: '安装记录' }).waitFor();
  const refresh = page.getByRole('button', { name: '刷新状态' });
  const node = namespace => page.getByRole('row').filter({ has: page.getByRole('cell', { name: namespace, exact: true }) });
  const first = node('test-router');
  const second = node('test-router-second');
  const exact = text => page.getByText(text, { exact: true }).first();

  async function lookup(id, tenant = 'tenant-a') {
    await page.getByLabel('租户 ID', { exact: true }).fill(tenant);
    await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
    await page.getByLabel('工作 ID', { exact: true }).fill(id);
    await page.getByRole('button', { name: '查询工作记录' }).click();
  }

  async function assertNode(row, phase, version) {
    await row.getByText(phase, { exact: true }).waitFor();
    const cells = row.getByRole('cell');
    assert.equal((await cells.nth(3).textContent()).trim(), version ?? '—');
    const observed = (await cells.nth(4).textContent()).trim();
    if (version) assert.match(observed, /^[a-f0-9]{64}$/);
    else assert.equal(observed, '—');
  }

  setStage('routed Work awaiting confirmation');
  const [initialID] = await readWorkIDs('awaiting');
  await lookup(initialID);
  await exact('意图提交已核对').waitFor();
  await assertNode(first, '待节点确认');
  await assertNode(second, '待节点确认');
  assert.equal(await exact('已确认').count(), 0);
  await acknowledge('awaiting');

  setStage('one real node confirmed');
  await readWorkIDs('partial');
  await refresh.click();
  await exact('部分节点已确认').waitFor();
  await assertNode(first, '已确认', '1');
  await assertNode(second, '待节点确认');
  await acknowledge('partial');

  setStage('both real nodes confirmed, browser network loss and recovery');
  await readWorkIDs('confirmed');
  await refresh.click();
  await assertNode(first, '已确认', '1');
  await assertNode(second, '已确认', '1');
  assert.equal(await page.getByText('已确认', { exact: true }).count(), 3);
  await page.context().setOffline(true);
  await refresh.click();
  await exact('安装数据已过期，以下为上次查询结果。').waitFor();
  await assertNode(first, '已确认（上次查询）', '1');
  assert.equal(await page.getByText('已确认', { exact: true }).count(), 0);
  await page.context().setOffline(false);
  await refresh.click();
  await exact('已确认').waitFor();
  assert.equal(await exact('安装数据已过期，以下为上次查询结果。').count(), 0);
  await acknowledge('confirmed');

  setStage('historical receipt after a new publication');
  const [oldID, nextID] = await readWorkIDs('superseded');
  assert.equal(oldID, initialID);
  await refresh.click();
  await exact('已被更新版本替换').waitFor();
  await assertNode(first, '已确认', '1');
  await assertNode(second, '已确认', '1');
  await lookup(nextID);
  await assertNode(first, '待节点确认', '1');
  await assertNode(second, '待节点确认', '1');
  assert.equal(await exact('已确认').count(), 0);
  await acknowledge('superseded');

  setStage('missing real receipt and scoped access denial');
  await readWorkIDs('unknown');
  await refresh.click();
  await assertNode(second, '状态未知');
  await assertNode(first, '待节点确认', '1');
  assert.equal(await page.getByText('状态未知', { exact: true }).count(), 2);
  await page.setViewportSize({ width: 390, height: 820 });
  await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
  await page.setViewportSize({ width: 1280, height: 800 });
  await lookup(nextID, 'tenant-b');
  await exact('当前账户没有访问此资源的权限。').waitFor();
  assert.equal(await first.count(), 0);
  await lookup(nextID);
  await assertNode(second, '状态未知');
  const code = await page.evaluate(async () => (await fetch('/self-service/logout', { method: 'POST' })).status);
  assert.equal(code, 204);
  await refresh.click();
  await exact('登录已失效，请重新登录。').waitFor();
  assert.equal(await first.count(), 0);
  await acknowledge('unknown');
  console.log('Real browser: awaiting, partial, two confirmations, offline stale and recovery, old receipt after publication, missing proof, foreign tenant and expired session passed.');
}

module.exports = verifyInstallations;
