const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const path = require('node:path');
const { setTimeout } = require('node:timers/promises');

async function readWorkIDs(stage, timeout = 18000) {
  const source = path.join(process.env.TEST_STAGE_DIRECTORY, `entries-${stage}.json`);
  const deadline = Date.now() + timeout;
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
  setStage('compiled policy diagnostic');
  const [initialID] = await readWorkIDs('awaiting');
  await page.getByLabel('租户 ID', { exact: true }).fill('tenant-a');
  await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
  await page.getByRole('button', { name: '读取策略', exact: true }).click();
  await page.getByTestId('intent-revision').waitFor();
  await page.getByRole('button', { name: '添加阻断规则', exact: true }).click();
  const editor = page.getByRole('dialog', { name: '添加阻断规则' });
  const blockedSource = '192.0.2.2/32';
  await editor.getByLabel('来源 IP/CIDR', { exact: true }).fill(blockedSource);
  await editor.getByRole('button', { name: '保存规则' }).click();
  const rule = page.getByRole('row').filter({ has: page.getByRole('cell', { name: blockedSource, exact: true }) });
  const move = rule.getByRole('button', { name: '上移' });
  for (let index = 0; index < 5 && await move.isEnabled(); index++) await move.click();
  assert.equal(await move.isEnabled(), false);
  await page.getByRole('button', { name: '预览差异' }).click();
  await page.getByRole('alert').getByText('缺少完整的转发或回程证明。（inventory.witnesses）').waitFor();
  assert.equal(await page.getByRole('dialog', { name: '差异预览' }).count(), 0);
  assert.equal((await page.getByTestId('intent-revision').textContent()).trim(), '1');
  console.log('Real browser: a rejected draft displayed the compiler diagnostic while the published version stayed visible.');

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
  await page.getByLabel('租户 ID', { exact: true }).fill('tenant-a');
  await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
  await page.getByRole('button', { name: '查看历史', exact: true }).click();
  await page.getByRole('button', { name: '查看版本 1 的安装记录' }).click();
  await exact('意图提交已核对').waitFor();
  assert.equal(await page.getByLabel('工作 ID', { exact: true }).inputValue(), initialID);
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

module.exports.verifyConflict = async function verifyConflict(page, setStage) {
  setStage('signed downstream conflict and unaffected upper node');
  const [work] = await readWorkIDs('conflicted', 32000);
  await page.getByRole('link', { name: '安装记录', exact: true }).click();
  await page.getByLabel('租户 ID', { exact: true }).fill('tenant-a');
  await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
  await page.getByLabel('工作 ID', { exact: true }).fill(work);
  await page.getByRole('button', { name: '查询工作记录' }).click();
  const status = page.getByText('受管资源冲突', { exact: true });
  await status.first().waitFor();
  const downstream = page.getByRole('row').filter({ has: page.getByRole('cell', { name: 'test-router-second', exact: true }) });
  await downstream.getByText('nftables 受管链已变化', { exact: true }).waitFor();
  assert.equal(await status.count(), 2);
  assert.equal((await downstream.getByRole('cell').nth(3).textContent()).trim(), '1');
  assert.equal(await page.getByText('已确认', { exact: true }).count(), 1);
  await acknowledge('conflicted');

  setStage('fresh downstream and upstream confirmations after repair');
  const [recovered] = await readWorkIDs('recovered', 38000);
  assert.equal(recovered, work);
  await page.getByRole('button', { name: '刷新状态' }).click();
  await downstream.getByText('已确认', { exact: true }).waitFor();
  assert.equal(await status.count(), 0);
  assert.equal(await page.getByText('已确认', { exact: true }).count(), 3);
  await acknowledge('recovered');
  console.log('Real browser: signed downstream conflict, preserved prior revision, and fresh confirmations after exact repair passed.');
};

module.exports.verifyMixedConflict = async function verifyMixedConflict(page, setStage) {
  setStage('previously confirmed mixed installation');
  const [work] = await readWorkIDs('mixed-confirmed', 38000);
  await page.getByRole('link', { name: '安装记录', exact: true }).click();
  const tenant = page.getByLabel('租户 ID', { exact: true });
  const workId = page.getByLabel('工作 ID', { exact: true });
  const lookup = page.getByRole('button', { name: '查询工作记录' });
  await tenant.fill('tenant-a');
  await page.getByLabel('策略资源 ID', { exact: true }).fill('policy');
  await workId.fill(work);
  await lookup.click();
  const refresh = page.getByRole('button', { name: '刷新状态' });
  const node = name => page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) });
  const linux = node('n1');
  const pf = node('n2');
  const phase = (row, value) => row.getByText(value, { exact: true }).waitFor();
  const confirmed = '已确认';
  const conflict = page.getByText('受管资源冲突', { exact: true });
  const detail = pf.getByText('OPNsense 受管 PF 规则已变化', { exact: true });
  const digest = async row => (await row.getByRole('cell').nth(4).textContent()).trim();

  await page.getByRole('columnheader', { name: '最近确认版本', exact: true }).waitFor();
  await phase(linux, confirmed);
  await phase(pf, confirmed);
  const original = await digest(pf);
  assert.match(original, /^[a-f0-9]{64}$/);
  await acknowledge('mixed-confirmed');

  setStage('signed conflict on the PF node and stale browser connection');
  assert.deepEqual(await readWorkIDs('mixed-conflicted'), [work]);
  await refresh.click();
  await detail.waitFor();
  assert.equal(await conflict.count(), 2);
  await phase(linux, confirmed);
  assert.equal((await pf.getByRole('cell').nth(3).textContent()).trim(), '1');
  assert.equal(await digest(pf), original);
  await page.setViewportSize({ width: 390, height: 820 });
  await detail.scrollIntoViewIfNeeded();
  await detail.waitFor();
  await page.waitForFunction(() => document.documentElement.scrollWidth <= innerWidth, undefined, { timeout: 4000 });
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.context().setOffline(true);
  await refresh.click();
  const outdated = page.getByText('安装数据已过期，以下为上次查询结果。', { exact: true });
  await outdated.waitFor();
  await phase(pf, '受管资源冲突（上次查询）');
  assert.equal(await conflict.count(), 0);
  await page.context().setOffline(false);
  await refresh.click();
  await phase(pf, '受管资源冲突');
  assert.equal(await outdated.count(), 0);
  await acknowledge('mixed-conflicted');

  setStage('same-work recovery after a fresh PF observation');
  assert.deepEqual(await readWorkIDs('mixed-recovered'), [work]);
  await refresh.click();
  await phase(pf, confirmed);
  assert.equal(await detail.count(), 0);
  assert.equal(await digest(pf), original);
  await acknowledge('mixed-recovered');

  setStage('unknown PF proof, foreign tenant and revoked browser session');
  assert.deepEqual(await readWorkIDs('mixed-unknown'), [work]);
  await refresh.click();
  await phase(pf, '状态未知');
  assert.equal(await digest(pf), '—');
  await phase(linux, confirmed);
  await tenant.fill('tenant-b');
  await workId.fill(work);
  await lookup.click();
  await page.getByText('当前账户没有访问此资源的权限。', { exact: true }).waitFor();
  assert.equal(await pf.count(), 0);
  await tenant.fill('tenant-a');
  await workId.fill(work);
  await lookup.click();
  await phase(pf, '状态未知');
  assert.equal(await page.evaluate(async () => (await fetch('/self-service/logout', { method: 'POST' })).status), 204);
  await refresh.click();
  await page.getByText('登录已失效，请重新登录。', { exact: true }).waitFor();
  assert.equal(await pf.count(), 0);
  await acknowledge('mixed-unknown');
  console.log('Real browser: mixed PF conflict, historical confirmation, mobile layout, offline, native proof rejection, foreign tenant and session withdrawal passed.');
};
