'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { setTimeout } = require('node:timers/promises');
const { chromium } = require('../../../web/node_modules/playwright-core');

const state = process.env.TEST_MESH_STATE;
const origin = 'https://127.0.0.1:8443';
const tenantId = 'tenant-a';
const resourceId = 'policy';
let enrolledExit;

async function request(page, endpoint, { query, body } = {}) {
  const url = endpoint + (query ? '?' + new URLSearchParams({ tenantId, ...query }) : '');
  const result = await page.evaluate(async ({ url, body }) => {
    const reply = await fetch(url, { credentials: 'same-origin', cache: 'no-store', signal: AbortSignal.timeout(10000), ...(body ? {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
    } : {}) });
    return { status: reply.status, payload: await reply.json().catch(() => null) };
  }, { url, body });
  if (result.status !== 200) {
    const error = new Error(endpoint + ' status ' + result.status + ' ' + JSON.stringify(result.payload));
    error.status = result.status;
    throw error;
  }
  return result.payload;
}

const catalog = (page, kind, nodeId) => request(page, '/v1/inventory', {
  query: { kind: 'INVENTORY_CATALOG_KIND_' + kind, nodeId, pageSize: '100' },
});
const sourceRef = ({ nodeId, namespaceId, ingressPointId, sourceKind, sourceKey }) => ({
  nodeId, namespaceId, ingressPointId, sourceKind, sourceKey,
});

async function select(page, id, label) {
  await selectField(page, page.locator('#' + id), label);
}

async function selectField(page, field, label) {
  await field.locator('xpath=ancestor::div[contains(@class, "ant-select-selector")][1]').click();
  await page.locator('.ant-select-dropdown:visible .ant-select-item-option').getByText(label, { exact: true }).click();
}

async function createRule(page, device, address, exit) {
  await page.getByRole('button', { name: '添加规则' }).click();
  const editor = page.getByRole('dialog', { name: '添加规则' });
  await selectField(page, editor.getByRole('combobox', { name: '来源设备', exact: true }), device);
  await editor.locator('#destinations').fill(address + '/32');
  await editor.getByText('指定出口', { exact: true }).click();
  await selectField(page, editor.locator('#egress'), exit);
  await editor.getByText('更多匹配条件', { exact: true }).click();
  await selectField(page, editor.locator('#protocols'), 'TCP');
  await editor.locator('#ports').fill('8080');
  await editor.getByRole('button', { name: '下一步' }).click();
  await editor.getByRole('button', { name: '保存到草稿' }).click();
}

async function registerInventory(page) {
  const interfaceNames = { a: ['lanx', 'lany', 'wgab'], b: ['wgba', 'wgbc', 'wan'], [enrolledExit]: ['wgcb', 'tun0'] };
  for (const [nodeId, names] of Object.entries(interfaceNames)) {
    for (const name of names) {
      for (let attempt = 0; attempt < 4; attempt++) {
        const rows = (await catalog(page, 'INTERFACES', nodeId)).items?.map(item => item.observedInterface) ?? [];
        const row = rows.find(item => item.interface.nativeName === name);
        assert(row, 'native interface ' + name);
        if (row.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED') break;
        try {
          await request(page, '/v1/inventory/interface:confirm', { body: {
            tenantId, ...sourceRef(row.observation), interfaceId: row.interface.interfaceId,
            observationSha256: row.observation.observationSha256,
            expectedRevision: row.identityResolution?.confirmation?.revision ?? '0', operationId: randomUUID(),
          } });
          break;
        } catch (error) {
          if (error.status !== 409 || attempt === 3) throw new Error(nodeId + '/' + name, { cause: error });
        }
      }
    }
  }
  const subjects = {};
  for (const [address, name] of [['192.0.2.42/32', 'X'], ['192.0.2.58/32', 'Y']]) {
    for (let attempt = 0; attempt < 4; attempt++) {
      const nodes = (await catalog(page, 'CLIENTS', 'a')).items.map(item => item.discoveredClient);
      const item = nodes.find(row => row.candidate.addresses.includes(address));
      assert(item, 'real neighbor address ' + address);
      try {
        subjects[name] = item.registeredSubject?.subjectId ?? (await request(page, '/v1/inventory/client:register', { body: {
          tenantId, ...sourceRef(item.observation), candidateId: item.candidate.candidateId,
          observationSha256: item.observation.observationSha256, operationId: randomUUID(), alias: name,
        } })).subject.subjectId;
        break;
      } catch (error) {
        if (error.status !== 409 || attempt === 3) throw error;
      }
    }
  }
  const exits = {};
  for (const [nodeId, name, interfaceName] of [['b', 'B 出口', 'wan'], [enrolledExit, 'C TUN 出口', 'tun0']]) {
    const resources = (await request(page, '/v1/console/resources', { query: {} })).resources;
    const existing = resources.find(resource => resource.kind === 'egress-target' && resource.alias === name);
    if (existing) {
      exits[nodeId] = existing.egressId;
      continue;
    }
    for (let attempt = 0; attempt < 4; attempt++) {
      const rows = (await catalog(page, 'INTERFACES', nodeId)).items.map(item => item.observedInterface);
      const row = rows.find(item => item.interface.nativeName === interfaceName);
      assert(row?.egressPaths?.length, 'signed native egress ' + interfaceName);
      try {
        exits[nodeId] = (await request(page, '/v1/egress-registrations', { body: {
          tenantId, operationId: randomUUID(), name,
          selection: { interface: { ...sourceRef(row.observation), interfaceId: row.interface.interfaceId },
            observationSha256: row.observation.observationSha256, confirmationRevision: row.identityResolution.confirmation.revision,
            pathIds: [row.egressPaths.find(route => route.family === 'ipv4').observationId],
          },
        } })).egressId;
        break;
      } catch (error) {
        if (error.status !== 409 || attempt === 3) throw error;
      }
    }
  }
  return { subjects, exits };
}

async function prepare(page, client, alias, address, expectedNodes) {
  const drawer = page.getByRole('dialog', { name: '为策略准备路径' });
  if (await drawer.isVisible()) {
    await drawer.locator('.ant-drawer-close').click();
  } else {
    await page.goto(origin + '/nodes?tenantId=tenant-a&nodeId=a', { waitUntil: 'domcontentloaded' });
    await page.getByRole('tab', { name: '既有链路' }).click();
  }
  await select(page, 'path-check-subject', client);
  await select(page, 'path-check-exit', alias);
  await page.locator('#path-check-destination').fill(address);
  await page.locator('#path-check-port').fill('8080');
  const checked = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/topology-path' && r.request().method() === 'GET');
  await page.getByRole('button', { name: '核对路径' }).click();
  const observed = await (await checked).json();
  assert.equal(observed.state, 'observed', JSON.stringify(observed));
  assert.deepEqual(observed.forward.map(hop => hop.toNodeId), expectedNodes);
  assert.deepEqual(observed.reply.map(hop => hop.toNodeId), expectedNodes.length === 2 ? ['b', 'a'] : ['a']);
  const prepareButton = page.getByRole('button', { name: '为策略准备路径' });
  await prepareButton.click();
  await select(page, 'path-release-policy', '多跳出口策略');
  await page.getByRole('button', { name: '下一步' }).click();
  const drafted = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/topology-path:prepare');
  await page.getByRole('button', { name: '准备预览' }).click();
  const response = await drafted;
  const result = await response.json();
  assert.equal(response.status(), 200, JSON.stringify(result));
  await page.getByRole('link', { name: '打开策略预览' }).waitFor();
  await page.screenshot({ path: path.join(state, client + '-prepared.png'), fullPage: true });
  return result;
}

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.TEST_CHROMIUM, headless: true,
    args: ['--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage',
      '--disable-gpu', '--renderer-process-limit=2',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
      '--ignore-certificate-errors-spki-list=' + process.env.TEST_CERT_SPKI] });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1024 } });
  page.setDefaultTimeout(15000);
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      await page.goto(origin + '/login', { waitUntil: 'domcontentloaded' });
      await page.locator('input[name="identifier"]').fill('local-admin');
      await page.locator('input[name="password"]').fill(fs.readFileSync(path.join(state, 'password'), 'utf8'));
      await page.locator('input[name="password"]').press('Enter');
      try {
        await page.waitForURL(url => url.pathname === '/subjects', { waitUntil: 'domcontentloaded' });
        break;
      } catch (error) {
        if (attempt === 2 || !await page.getByText('登录服务不可用，请稍后重试。').isVisible()) throw error;
      }
    }
    console.log('Isolated browser signed in');
    await page.goto(origin + '/nodes', { waitUntil: 'domcontentloaded' });
    await page.getByRole('button', { name: '接入节点', exact: true }).click();
    const enrollment = page.getByRole('dialog', { name: '接入节点' });
    await enrollment.getByPlaceholder('例如：宿舍路由器').fill('中转 C');
    await enrollment.getByText('Linux', { exact: true }).click();
    const enrolling = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/node-enrollments');
    await enrollment.getByRole('button', { name: '生成接入脚本' }).click();
    const reply = await enrolling;
    assert.equal(reply.status(), 200, 'create Linux enrollment');
    const { credential, enrollment: node } = await reply.json();
    enrolledExit = node.nodeId;
    assert(credential && enrolledExit.startsWith('node-'));
    fs.writeFileSync(path.join(state, 'node/c/scope.json'), JSON.stringify({ tenantId, nodeId: enrolledExit, namespaceId: node.namespaceId }));
    fs.writeFileSync(path.join(state, 'node/c/enrollment.id'), node.enrollmentId);
    const handoff = path.join(state, 'node/c/enrollment.pending');
    fs.writeFileSync(handoff, credential + '\n', { mode: 0o600 });
    fs.renameSync(handoff, path.join(state, 'node/c/enrollment.token'));
    await enrollment.getByText('中转 C 已接入', { exact: true }).waitFor({ timeout: 45000 });
    await page.screenshot({ path: path.join(state, 'mesh-node-enrolled.png'), fullPage: true });
    await enrollment.getByRole('button', { name: '返回节点列表' }).click();
    const preparedByFixture = path.join(state, 'native-inputs-ready');
    const inputDeadline = Date.now() + 45000;
    while (!fs.existsSync(preparedByFixture) && Date.now() < inputDeadline) await setTimeout(200);
    assert(fs.existsSync(preparedByFixture), 'native test inputs registered');
    const inventory = await registerInventory(page);
    console.log('Both clients and named exits are registered');
    const first = await prepare(page, 'X', 'B 出口', '203.0.113.80', ['b']);
    const second = await prepare(page, 'Y', 'C TUN 出口', '203.0.113.90', ['b', enrolledExit]);
    assert(BigInt(first.inputGeneration) <= BigInt(second.inputGeneration));
    await page.getByRole('link', { name: '打开策略预览' }).click();
    await page.waitForURL(url => url.pathname === '/policies');
    await createRule(page, 'X', '203.0.113.80', 'B 出口');
    await createRule(page, 'Y', '203.0.113.90', 'C TUN 出口');
    let previewResponse;
    let preview;
    for (let attempt = 0; attempt < 3; attempt++) {
      const previewed = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/intent:preview');
      await page.getByRole('button', { name: '预览首个版本' }).click();
      previewResponse = await previewed;
      preview = await previewResponse.json();
      if (previewResponse.status() !== 503) break;
    }
    assert.equal(previewResponse.status(), 200, JSON.stringify(preview));
    assert.equal(preview.planHash.length, 64);
    const sent = previewResponse.request().postDataJSON();
    const reviewed = JSON.parse(Buffer.from(sent.candidate, 'base64'));
    assert.equal(reviewed.rules[0].action.egress, inventory.exits.b);
    assert.equal(reviewed.rules[1].action.egress, inventory.exits[enrolledExit]);
    assert.deepEqual(reviewed.rules[0].match.sources, ['192.0.2.42/32']);
    assert.deepEqual(reviewed.rules[1].match.sources, ['192.0.2.58/32']);
    const commit = page.getByRole('button', { name: '确认并下发' });
    await commit.waitFor();
    await page.screenshot({ path: path.join(state, 'mesh-policy-preview.png'), fullPage: true });
    const submitted = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/intent:submit');
    await commit.click();
    const submitResponse = await submitted;
    const work = await submitResponse.json();
    assert.equal(submitResponse.status(), 200, JSON.stringify(work));
    const id = work.workId ?? work.work?.workId;
    assert(id, JSON.stringify(work));
    fs.writeFileSync(path.join(state, 'work.json'), JSON.stringify({ preview, work, first, second }, null, 2));
    const installation = origin + '/installations?' + new URLSearchParams({ tenantId, resourceId, workId: id });
    await page.goto(installation, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: '安装记录' }).waitFor();
    const installationDeadline = Date.now() + 145000;
    while (Date.now() < installationDeadline) {
      let record;
      try {
        record = await request(page, '/v1/commit-work', { query: { resourceId, workId: id } });
      } catch (error) {
        if (error.status !== 503) throw error;
        await setTimeout(1000);
        continue;
      }
      fs.writeFileSync(path.join(state, 'work-progress.json'), JSON.stringify(record, null, 2));
      if (record.routedInstallation?.phase === 'ROUTED_INSTALLATION_PHASE_CONFIRMED' &&
          record.routedInstallation.nodes.length === 3 && record.routedInstallation.nodes.every(
            node => node.nativeHealth === 'ROLE_BINDING_NATIVE_HEALTH_FRESH')) {
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.getByRole('heading', { name: '安装记录' }).waitFor();
        await page.screenshot({ path: path.join(state, 'mesh-installation.png'), fullPage: true });
        const recorded = page.locator(`tr[data-row-key='${JSON.stringify(['a', 'mesh'])}']`);
        await recorded.getByRole('button', { name: '排查此版本去向' }).click();
        const diagnostic = page.getByRole('dialog', { name: '排查去向', exact: true });
        await selectField(page, diagnostic.getByRole('combobox', { name: '设备地址' }), '192.0.2.42 · lanx');
        await diagnostic.getByRole('textbox', { name: '目的 IP' }).fill('203.0.113.80');
        await diagnostic.getByRole('spinbutton', { name: '目的端口' }).fill('8080');
        const checked = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/commit-work/traffic' && new URL(r.url()).searchParams.has('destination'));
        await diagnostic.getByRole('button', { name: '查询去向' }).click();
        const response = await checked;
        const diagnosis = await response.json();
        assert.equal(response.status(), 200, JSON.stringify(diagnosis));
        assert.equal(diagnosis.evidence, 'verified', JSON.stringify(diagnosis));
        assert.equal(diagnosis.disposition, 'route');
        assert.equal(diagnosis.egressId, inventory.exits.b);
        await diagnostic.getByText('当前设备规则一致 · 经「B 出口」转发', { exact: true }).waitFor();
        await page.screenshot({ path: path.join(state, 'traffic-diagnostic.png'), animations: 'disabled' });
        fs.writeFileSync(path.join(state, 'traffic-diagnostic.json'), JSON.stringify(diagnosis, null, 2));
        return;
      }
      await setTimeout(1000);
    }
    await page.screenshot({ path: path.join(state, 'mesh-installation.png'), fullPage: true });
    throw new Error('Native stage confirmations did not finish');
  } catch (error) {
    await page.screenshot({ path: path.join(state, 'mesh-failed.png'), fullPage: true }).catch(() => {});
    throw error;
  } finally {
    await browser.close();
  }
}

if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1; });
