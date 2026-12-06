'use strict';
const { chooseReadyOption, readyDirectory, resourceDirectory, roleDirectory } = require('./acceptance-selection.cjs');

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { randomUUID, createHash, X509Certificate } = require('node:crypto');
const { setTimeout } = require('node:timers/promises');
const { chromium } = require(process.env.SWY_PLAYWRIGHT);
const { captureAStageEvidence, captureOfficialMeshScreenshot, waitForMeshLogin } = require('./swy1188-final-mesh.cjs');

const lab = process.env.SWITCHYARD_PERSONAL_LAB;
const state = path.join(lab, 'mesh-final');
const node = JSON.parse(fs.readFileSync(path.join(state, 'nodes.json')));
const a = node.a.nodeId;
const b = node.b.nodeId;
const cert = new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
const spki = createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
const origin = 'https://192.168.10.14:8445';
const tenantId = 'tenant-a';
let resourceId;
const enrolledExit = node.c.nodeId;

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

const meshNode = page => resourceDirectory(page, { kind: 'node', resourceId: a });
const meshExit = (page, alias) => resourceDirectory(page, { kind: 'egress-target', alias, availability: 'registered' });
const meshPolicy = page => resourceDirectory(page, { kind: 'policy', resourceId, alias: '多跳出口策略' });
function select(page, id, label, check) {
  return chooseReadyOption(page, page.locator('#' + id), label, { check, step: 'mesh ' + id });
}
async function createRule(page, device, address, exit) {
  await page.getByRole('button', { name: '添加规则', exact: true }).click();
  const editor = page.getByRole('dialog', { name: '添加规则', exact: true });
  await chooseReadyOption(page, editor.getByRole('combobox', { name: '设备所在节点', exact: true }), node.a.alias, {
    check: () => meshNode(page), step: 'mesh ingress node',
  });
  await chooseReadyOption(page, editor.getByRole('combobox', { name: '来源设备', exact: true }), device, {
    check: () => roleDirectory(page, a, device), step: 'mesh source device',
  });
  await editor.locator('#destinations').fill(address + '/32');
  await editor.getByText('指定出口', { exact: true }).click();
  await chooseReadyOption(page, editor.locator('#egress'), exit, {
    check: () => meshExit(page, exit), prefix: true, step: 'mesh rule exit',
  });
  await editor.getByText('更多匹配条件', { exact: true }).click();
  await chooseReadyOption(page, editor.locator('#protocols'), 'TCP', { check: () => meshPolicy(page), step: 'mesh rule protocol' });
  await editor.locator('#ports').fill('8080');
  await editor.getByRole('button', { name: '下一步' }).click();
  await editor.getByRole('button', { name: '保存到草稿' }).click();
  await editor.waitFor({ state: 'hidden', timeout: 5000 });
}

async function registerInventory(page) {
  const interfaceNames = { [a]: ['mh_lanx', 'mh_lany', 'mh_ab'], [b]: ['mh_ba', 'mh_bc', 'mh_wan'], [enrolledExit]: ['mh_cb', 'mh_tun'] };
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
      const nodes = (await catalog(page, 'CLIENTS', a)).items.map(item => item.discoveredClient);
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
  for (const [nodeId, name, interfaceName] of [[b, 'B 出口', 'mh_wan'], [enrolledExit, 'C TUN 出口', 'mh_tun']]) {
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
    await page.goto(origin + '/nodes?' + new URLSearchParams({ tenantId, nodeId:a }), { waitUntil: 'domcontentloaded' });
    await page.getByRole('tab', { name: '既有链路' }).click();
    await select(page, 'path-check-node', node.a.alias, () => meshNode(page));
  }
  await select(page, 'path-check-subject', client, () => roleDirectory(page, a, client));
  await select(page, 'path-check-exit', alias, () => meshExit(page, alias));
  await page.locator('#path-check-destination').fill(address);
  await page.locator('#path-check-port').fill('8080');
  const checked = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/topology-path' && r.request().method() === 'GET');
  await page.getByRole('button', { name: '核对路径' }).click();
  const observed = await (await checked).json();
  assert.equal(observed.state, 'observed', JSON.stringify(observed));
  assert.deepEqual(observed.forward.map(hop => hop.toNodeId), expectedNodes);
  assert.deepEqual(observed.reply.map(hop => hop.toNodeId), expectedNodes.length === 2 ? [b, a] : [a]);
  const prepareButton = page.getByRole('button', { name: '为策略准备路径' });
  await prepareButton.click();
  await select(page, 'path-release-policy', '多跳出口策略', () => meshPolicy(page));
  await page.getByRole('button', { name: '下一步' }).click();
  const drafted = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/topology-path:prepare');
  await page.getByRole('button', { name: '准备预览' }).click();
  const response = await drafted;
  const result = await response.json();
  if (response.status() !== 200) {
    appendInstallationEvent({event:'prepare-http-error',client,alias,address,observed,status:response.status(),reason:result.reason});
    throw Object.assign(new Error(JSON.stringify(result)), { status: response.status() });
  }
  await page.getByRole('link', { name: '打开策略预览' }).waitFor();
  await captureOfficialMeshScreenshot(page, 'mesh-' + client + '-prepared.png');
  return result;
}

// Cover a scheduled turn (90s), the maximum permit lifetime (180s),
// and the receipt freshness window (30s) for this single submission.
const observationWindowMs = (90 + 180 + 30) * 1000;
const stageCaptureIntervalMs = 15_000;
const appendInstallationEvent = entry => fs.appendFileSync(path.join(state, 'installation-timeline.ndjson'),
  JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n', { mode: 0o600 });
async function captureA(label) {
  try {
    return await captureAStageEvidence(label);
  } catch (error) {
    appendInstallationEvent({ event: 'a-stage-capture-error', label, error: error.message });
    return null;
  }
}

async function main() {
  const browser = await chromium.launch({ executablePath: process.env.SWY_CHROME, headless: true,
    args: ['--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage',
      '--disable-gpu', '--renderer-process-limit=2',
      '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE 192.168.10.14',
      '--ignore-certificate-errors-spki-list=' + spki] });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1024 } });
  page.setDefaultTimeout(15000);
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        await waitForMeshLogin(page, origin);
        await page.locator('input[name="identifier"]').fill('admin');
        await page.locator('input[name="password"]').fill(process.env.SWY_BROWSER_ADMIN_PASSWORD || 'admin');
        await page.locator('input[name="password"]').press('Enter');
        await page.waitForURL(url => url.pathname === '/subjects', { waitUntil: 'domcontentloaded' });
        break;
      } catch (error) {
        if (attempt === 2 || !await page.getByText('登录服务不可用，请稍后重试。').isVisible()) throw error;
      }
    }
    console.log('Isolated browser signed in');
    const inventory = await registerInventory(page);
    console.log('Both clients and named exits are registered');
    const findPolicy = async()=> (await request(page,'/v1/console/resources',{query:{}})).resources
      .find(row=>row.kind==='policy'&&row.alias==='多跳出口策略');
    let policy=await findPolicy();
    if(!policy){
      await page.goto(origin + '/policies', { waitUntil:'domcontentloaded' });
      await page.getByRole('button',{name:'新建策略包',exact:true}).first().click();
      const creation=page.getByRole('dialog',{name:'新建策略包'});
      await creation.locator('input').fill('多跳出口策略');
      await creation.getByRole('button',{name:'下一步',exact:true}).click();
      await creation.getByRole('button',{name:'保存',exact:true}).click();
      await creation.waitFor({state:'hidden'});
      policy=await findPolicy();
    }
    assert(policy?.resourceId && policy.revision==='0','current empty mesh policy');
    resourceId=policy.resourceId;
    async function prepareFresh(...args){
      try {return await prepare(page,...args)}
      catch(error){
        if(error.status!==409) throw error;
        const current=await findPolicy();
        assert(current?.resourceId===resourceId&&current.revision==='0','mesh draft still matches the rejected preparation');
        await page.reload({waitUntil:'domcontentloaded'});
        return prepare(page,...args);
      }
    }
    const first = await prepareFresh('X', 'B 出口', '203.0.113.171', [b]);
    const second = await prepareFresh('Y', 'C TUN 出口', '203.0.113.172', [b, enrolledExit]);
    assert(BigInt(first.inputGeneration) <= BigInt(second.inputGeneration));
    await page.getByRole('link', { name: '打开策略预览' }).click();
    await page.waitForURL(url => url.pathname === '/policies');
    const autoEditor = page.getByRole('dialog', { name: '添加规则', exact: true });
    if (await autoEditor.waitFor({ state: 'visible', timeout: 10000 }).then(() => true, () => false)) {
      await autoEditor.getByRole('button', { name: '取消' }).click();
      await autoEditor.waitFor({ state: 'hidden', timeout: 5000 });
    }
    await createRule(page, 'X', '203.0.113.171', 'B 出口');
    await createRule(page, 'Y', '203.0.113.172', 'C TUN 出口');
    await page.getByRole('button',{name:'保存草稿',exact:true}).click();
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
    assert.equal(reviewed.rules[0].action.egress, inventory.exits[b]);
    assert.equal(reviewed.rules[1].action.egress, inventory.exits[enrolledExit]);
    assert.deepEqual(reviewed.rules[0].match.sources, ['192.0.2.42/32']);
    assert.deepEqual(reviewed.rules[1].match.sources, ['192.0.2.58/32']);
    const commit = page.getByRole('button', { name: '确认并下发' });
    await commit.waitFor();
    await captureOfficialMeshScreenshot(page, 'mesh-policy-preview.png');
    const armed = await captureA('before-submit');
    assert(armed?.loggingConfigured && armed.nodeCommandExit === 0, 'A stage diagnostics not available before submission');
    const submitted = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/intent:submit');
    await commit.click();
    const submitResponse = await submitted;
    const work = await submitResponse.json();
    assert.equal(submitResponse.status(), 200, JSON.stringify(work));
    const id = work.workId ?? work.work?.workId;
    assert(id, JSON.stringify(work));
    fs.writeFileSync(path.join(state, 'work.json'), JSON.stringify({ preview, work, first, second }, null, 2));
    appendInstallationEvent({ event: 'submit', workId: id, resourceId, observationSeconds: observationWindowMs / 1000 });
    const installationDeadline = Date.now() + observationWindowMs;
    let captureAfter = 0;
    let lastPhaseKey = '';
    let latest;
    const installation = origin + '/installations?' + new URLSearchParams({ tenantId, resourceId, workId: id });
    await page.goto(installation, { waitUntil: 'domcontentloaded' });
    await page.getByRole('heading', { name: '安装记录' }).waitFor();
    while (Date.now() < installationDeadline) {
      let record;
      try {
        record = await request(page, '/v1/commit-work', { query: { resourceId, workId: id } });
      } catch (error) {
        if (error.status !== 503) throw error;
        appendInstallationEvent({ event: 'work-read-unavailable', workId: id, status: error.status });
      }
      if (record) {
        latest = record.routedInstallation;
        fs.writeFileSync(path.join(state, 'work-progress.json'), JSON.stringify(record, null, 2), { mode: 0o600 });
        const stages = (latest?.stages || []).map(({ nodeId, stage, state }) => ({ nodeId, stage, state }));
        const health = (latest?.nodes || []).map(({ nodeId, nativeHealth }) => ({ nodeId, nativeHealth }));
        const phaseKey = JSON.stringify({ phase: latest?.phase, stages, health });
        if (phaseKey !== lastPhaseKey) {
          appendInstallationEvent({ event: 'work-readback', workId: id, phase: latest?.phase, stages, health });
          lastPhaseKey = phaseKey;
        }
      }
      if (Date.now() >= captureAfter) {
        await captureA('publication-wait');
        captureAfter = Date.now() + stageCaptureIntervalMs;
      }
      if (record?.routedInstallation?.phase === 'ROUTED_INSTALLATION_PHASE_CONFIRMED' &&
          record.routedInstallation.nodes.length === 3 && record.routedInstallation.nodes.every(
            node => node.nativeHealth === 'ROLE_BINDING_NATIVE_HEALTH_FRESH')) {
        await captureA('confirmed-before-packet-probes');
        await page.reload({ waitUntil: 'domcontentloaded' });
        await page.getByRole('heading', { name: '安装记录' }).waitFor();
        const recorded = page.locator(`tr[data-row-key='${JSON.stringify([a, 'root'])}']`);
        await recorded.waitFor();
        await captureOfficialMeshScreenshot(page, 'mesh-installation.png');
        await recorded.getByRole('button', { name: '排查此版本去向' }).click();
        const diagnostic = page.getByRole('dialog', { name: '排查去向', exact: true });
        await chooseReadyOption(page, diagnostic.getByRole('combobox', { name: '设备地址' }), '192.0.2.42 · mh_lanx', {
          check: () => readyDirectory(page, '/v1/commit-work/traffic', { resourceId, workId: id, nodeId: a, namespaceId: 'root' },
            body => body?.sources?.find(row => row.prefix === '192.0.2.42/32' && row.ingressInterface === 'mh_lanx')),
          step: 'mesh diagnostic source',
        });
        await diagnostic.getByRole('textbox', { name: '目的 IP' }).fill('203.0.113.171');
        await diagnostic.getByRole('spinbutton', { name: '目的端口' }).fill('8080');
        const checked = page.waitForResponse(r => new URL(r.url()).pathname === '/v1/commit-work/traffic' && new URL(r.url()).searchParams.has('destination'));
        await diagnostic.getByRole('button', { name: '查询去向' }).click();
        const response = await checked;
        const diagnosis = await response.json();
        assert.equal(response.status(), 200, JSON.stringify(diagnosis));
        assert.equal(diagnosis.evidence, 'verified', JSON.stringify(diagnosis));
        assert.equal(diagnosis.disposition, 'route');
        assert.equal(diagnosis.egressId, inventory.exits[b]);
        await diagnostic.getByText('当前设备规则一致 · 经「B 出口」转发', { exact: true }).waitFor();
        await captureOfficialMeshScreenshot(page, 'mesh-traffic-diagnostic.png');
        fs.writeFileSync(path.join(state, 'traffic-diagnostic.json'), JSON.stringify(diagnosis, null, 2));
        return;
      }
      await setTimeout(2500);
    }
    const activation = latest?.stages?.find(item => item.nodeId === a && item.stage === 'activate-ingress');
    appendInstallationEvent({ event: 'confirmation-window-expired', workId: id, phase: latest?.phase, aActivation: activation });
    throw new Error('Native stage confirmations did not finish: ' + (latest?.phase || 'no readback') +
      ', A ActivateIngress ' + (activation?.state || 'no stage record'));
  } catch (error) {
    appendInstallationEvent({ event: 'mesh-browser-failed', error: error.message });
    await captureA('browser-failed');
    throw error;
  } finally {
    await browser.close();
  }
}

if (require.main === module) main().catch(error => { console.error(error); process.exitCode = 1; });
