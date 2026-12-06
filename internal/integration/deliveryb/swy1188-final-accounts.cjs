'use strict';

const assert = require('node:assert/strict');
const { createHash, randomBytes, X509Certificate } = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { waitForLogin } = require('./official-login.cjs');

const lab = process.env.SWITCHYARD_PERSONAL_LAB;
const executablePath = process.env.SWY_CHROME;
const playwright = process.env.SWY_PLAYWRIGHT;
const origin = 'https://192.168.10.14:8445';
const tenantId = 'tenant-a';
assert(lab && executablePath && playwright, 'set SWITCHYARD_PERSONAL_LAB, SWY_CHROME, and SWY_PLAYWRIGHT');
const { chromium } = require(playwright);

const companyAlias = 'company-router';
const dormAlias = 'dorm-router';
const readEvidence = file => JSON.parse(fs.readFileSync(path.join(lab, file), 'utf8'));
const result = {
  startedAt: new Date().toISOString(),
  origin,
  ...readEvidence('build.json'),
  account: 'browser-acceptance-' + randomBytes(5).toString('hex'),
  operations: [],
  membershipReadbacks: [],
  accessChecks: [],
  screenshots: [],
};
const report = () => fs.writeFileSync(path.join(lab, 'browser-account-cycle.json'), JSON.stringify(result, null, 2) + '\n', { mode: 0o600 });
const password = () => randomBytes(28).toString('base64url') + 'A4!';
const initial = password(), own = password(), reset = password();
let stage = 'read final enrolled nodes';

async function main() {
  const nodes = readEvidence('browser-progress.json').nodes;
  const company = nodes.find(node => node.alias === companyAlias);
  const dorm = nodes.find(node => node.alias === dormAlias);
  assert(company?.nodeId && dorm?.nodeId && company.nodeId !== dorm.nodeId, 'two distinct current-run nodes required');

  stage = 'open isolated Chromium sessions';
  const cert = new X509Certificate(fs.readFileSync(path.join(lab, 'controller-state/ca.pem')));
  const spki = createHash('sha256').update(cert.publicKey.export({ type: 'spki', format: 'der' })).digest('base64');
  const browser = await chromium.launch({ executablePath, headless: true, args: [
    '--no-sandbox', '--disable-background-networking', '--disable-dev-shm-usage', '--renderer-process-limit=2',
    '--ignore-certificate-errors-spki-list=' + spki,
  ] });
  try {
    async function open() {
      const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
      await context.route('**/*', route => new URL(route.request().url()).origin === origin ? route.continue() : route.abort());
      const page = await context.newPage();
      page.setDefaultTimeout(28000);
      return page;
    }
    async function login(page, username, secret) {
      await waitForLogin(page,origin);
      await page.locator('input[name=identifier]').fill(username);
      await page.locator('input[name=password]').fill(secret);
      await page.locator('input[name=password]').press('Enter');
      await page.waitForURL(url => url.pathname === '/subjects', { waitUntil: 'domcontentloaded' });
    }
    async function settings(page) {
      await page.goto(origin + '/settings?tenantId=' + tenantId, { waitUntil: 'domcontentloaded' });
      await page.getByRole('heading', { name: '租户设置', level: 1 }).waitFor();
    }
    const button = (within, name) => within.getByRole('button', { name, exact: true });
    const draw = (page, name) => page.getByRole('dialog', { name, exact: true });
    async function screenshot(page, name, detail) {
      const file = path.join('screenshots', name + '.png');
      fs.mkdirSync(path.join(lab, 'screenshots'), { recursive: true });
      await page.screenshot({ path: path.join(lab, file), animations: 'disabled' });
      result.screenshots.push({ file, ...detail });
      report();
    }
    async function write(page, endpoint, action) {
      const permissionWrite = endpoint.startsWith('/v1/tenant-members:');
      const item = { step: stage, endpoint, postSent: false };
      result.operations.push(item);
      const matches = request => {
        const url = new URL(request.url());
        return url.origin === origin && url.pathname === endpoint && request.method() === 'POST';
      };
      const onRequest = request => {
        if (matches(request)) {
          item.postSent = true;
          report();
        }
      };
      page.on('request', onRequest);
      // Keep the response promise handled even if actionability fails before
      // the click can send a POST. Do not issue a replacement mutation.
      const pending = page.waitForResponse(response => matches(response.request()), { timeout: 45000 })
        .then(response => ({ response }), error => ({ error }));
      try {
        let clickFailure;
        try { await action.click({ timeout: 21000 }); }
        catch (error) {
          clickFailure = error;
          item.clickFailure = error.message;
        }
        const outcome = clickFailure && !item.postSent ? {} : await pending;
        if (!outcome.response) {
          const failure = clickFailure || outcome.error || new Error(endpoint + ' did not return a response');
          item.outcome = item.postSent ? 'post-without-response' : 'no-post';
          item.failureDetail = failure.message;
          if (permissionWrite) {
            item.dialog = await page.getByRole('dialog').evaluateAll(dialogs => dialogs.map(dialog => ({
              text: dialog.innerText.slice(0, 1900),
              buttons: Array.from(dialog.querySelectorAll('button')).map(button => {
                const rect = button.getBoundingClientRect();
                const hit = document.elementFromPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
                return { label: button.innerText, disabled: button.disabled, loading: button.classList.contains('ant-btn-loading'),
                  visible: !!(rect.width && rect.height), receivesPointer: !!hit && button.contains(hit),
                  blocker: hit && !button.contains(hit) ? hit.className : undefined };
              }),
            }))).catch(error => ({ captureFailure: error.message }));
            await screenshot(page, 'settings-permissions-' + endpoint.split(':').at(-1) + '-failed',
              { state: item.outcome }).catch(error => { item.screenshotFailure = error.message; });
          }
          throw failure;
        }
        const reply = outcome.response;
        const body = await reply.json().catch(() => ({}));
        item.outcome = 'response';
        item.http = reply.status();
        if (!reply.ok()) item.reason = body.reason;
        const sent = permissionWrite ? reply.request().postDataJSON() : undefined;
        if (sent) {
          item.request = { expectedRevision: sent.change?.expectedRevision, grants: sent.change?.grants ?? [],
            actorId: sent.change?.actorId, hasPlan: !!sent.planDigest, hasOperationId: !!sent.operationId };
          if (endpoint.endsWith(':preview') && reply.ok()) item.preview = { beforeGrants: body.before?.grants ?? [],
            afterGrants: body.after?.grants ?? [], boundActor: !!body.after?.actorId, hasPlan: !!body.planDigest };
          if (endpoint.endsWith(':submit') && reply.ok()) item.authorizationRevision = body.authorizationRevision;
        }
        assert(reply.ok(), endpoint + ' ' + reply.status() + ' ' + (item.reason || ''));
        return { body, sent };
      } finally {
        page.off('request', onRequest);
        report();
      }
    }
    async function check(page, label, node, expected, accountOnly=false) {
      const observed = await page.evaluate(async ({ tenantId, nodeId, accountOnly }) => {
        const target = nodeId ? '/v1/inventory?' + new URLSearchParams({ tenantId, nodeId,
          kind: 'INVENTORY_CATALOG_KIND_INTERFACES', pageSize: '8' }) : accountOnly ? '/v1/console/tenants' : '/v1/console/resources?' + new URLSearchParams({ tenantId });
        const reply = await fetch(target, { credentials: 'same-origin', cache: 'no-store' });
        const body = await reply.json().catch(() => ({}));
        return { http: reply.status, reason: reply.ok ? undefined : body.reason,
          ...(accountOnly && reply.ok ? { complete: body.complete, tenantCount: (body.tenants || []).length } : {}) };
      }, { tenantId, nodeId: node?.nodeId, accountOnly });
      result.accessChecks.push({ step: label, node: node?.alias, ...observed });
      report();
      if (Array.isArray(expected)) {
        assert(expected.includes(observed.http), label + ' ' + JSON.stringify(observed));
        if (observed.http === 403) assert.equal(observed.reason,'PERMISSION_DENIED',label);
      } else if (expected !== undefined) assert.equal(observed.http, expected, label);
      return observed;
    }
    async function passwordFields(editor, secret) {
      await editor.getByLabel('新密码', { exact: true }).fill(secret);
      await editor.getByLabel('确认新密码', { exact: true }).fill(secret);
    }
    const admin = await open();
    let member = await open();
    const accounts = () => admin.getByRole('region', { name: '平台账户', exact: true });
    const members = () => admin.getByRole('region', { name: '租户成员', exact: true });
    const accountRow = () => accounts().getByRole('row').filter({ has: admin.getByRole('cell', { name: result.account, exact: true }) });
    async function setRead(editor, section, resource, enabled) {
      const checkbox = editor.getByRole('checkbox', { name: '查看 ' + resource, exact: true });
      if (!await checkbox.isVisible()) await editor.getByText(section, { exact: true }).click();
      try {
        if (enabled) await checkbox.check(); else await checkbox.uncheck();
      } catch (error) {
        result.permissionCheckboxFailure = { section, resource, expected: enabled, at: new Date().toISOString(),
          rows: await editor.locator('.sy-permission-table tbody tr').evaluateAll(rows => rows.map(row => ({
            label: row.cells[0]?.textContent?.trim(),
            controls: Array.from(row.querySelectorAll('input[type=checkbox]')).map(input => ({
              label: input.getAttribute('aria-label'), disabled: input.disabled, checked: input.checked,
              visible: input.getClientRects().length > 0,
            })),
          }))).catch(() => []),
        };
        await screenshot(admin, 'settings-permissions-checkbox-failure', result.permissionCheckboxFailure).catch(() => {});
        throw error;
      }
    }
    function grantKeys(grants) {
      return (grants || []).map(grant => JSON.stringify([grant.resourceId, grant.operation])).sort();
    }
    async function observeMembership(label, actorId) {
      const view = await admin.evaluate(async ({ tenantId, account, actorId }) => {
        const reply = await fetch('/v1/tenant-members?' + new URLSearchParams({ tenantId }), {
          credentials: 'same-origin', cache: 'no-store',
        });
        const data = await reply.json().catch(() => ({}));
        const member = data.members?.find(row => row.actorId === actorId || row.username === account);
        return { http: reply.status, tenantId: data.tenantId, authorizationRevision: data.authorizationRevision,
          member: member ? { actorId: member.actorId, grants: member.grants || [] } : null };
      }, { tenantId, actorId, account: result.account });
      result.membershipReadbacks.push({ step: label, ...view });
      report();
      assert(view.http === 200 && view.tenantId === tenantId && /^[1-9][0-9]*$/.test(view.authorizationRevision || ''),
        label + ' authoritative tenant membership readback');
      if (view.member) assert.equal(view.member.actorId, actorId, label + ' exact actor');
      return view;
    }
    async function submitPermissions(editor, previous, expectedResources) {
      const preview = await write(admin, '/v1/tenant-members:preview', button(editor, '预览变更'));
      const planned = preview.body;
      const actorId = planned.after?.actorId;
      const before = planned.before?.grants || [];
      const after = planned.after?.grants || [];
      assert(actorId && /^[a-f0-9]{64}$/.test(planned.planDigest || ''), 'preview authoritatively identifies the tenant member and plan');
      assert.equal(preview.sent.change.tenantId, tenantId);
      assert.deepEqual(grantKeys(before), grantKeys(previous?.grants), 'preview must include all actual prior grants');
      if (previous) assert.equal(actorId, previous.actorId, 'revocation has the exact previously granted actor');
      assert.deepEqual([...new Set(after.map(grant => grant.resourceId))].sort(), [...expectedResources].sort(),
        'preview leaves exactly the requested resource scopes');
      assert.deepEqual(grantKeys(after), grantKeys(preview.sent.change.grants), 'confirmed preview contains exactly the requested operations');
      const confirmation = button(editor.locator('.ant-drawer-footer'), '确认变更');
      const submitted = await write(admin, '/v1/tenant-members:submit', confirmation);
      assert.equal(submitted.sent.planDigest, planned.planDigest, 'submission matches the reviewed plan');
      assert.equal(submitted.sent.change.expectedRevision, preview.sent.change.expectedRevision, 'submission matches the reviewed authorization revision');
      assert.deepEqual(grantKeys(submitted.sent.change.grants), grantKeys(after), 'submission uses the reviewed remaining grants');
      assert(/^[1-9][0-9]*$/.test(submitted.body.authorizationRevision || ''), 'submission returns the committed authorization revision');
      const observed = await observeMembership('after ' + stage, actorId);
      assert(BigInt(observed.authorizationRevision) >= BigInt(submitted.body.authorizationRevision), 'membership readback includes the committed change');
      assert.deepEqual(grantKeys(observed.member?.grants), grantKeys(after), 'membership readback matches confirmed grants');
      return observed;
    }
    async function changeStatus(action, label) {
      await button(accountRow(), '管理账户').click();
      await admin.getByText(action, { exact: true }).click();
      const editor = draw(admin, action);
      await button(editor, '下一步').click();
      await write(admin, '/v1/local-accounts:setEnabled', button(editor, action));
      await editor.waitFor({ state: 'hidden' });
      await accountRow().getByText(label, { exact: true }).waitFor();
    }

    stage = 'platform owner login';
    await login(admin, 'admin', 'admin');
    await settings(admin);

    stage = 'create a temporary account';
    await button(accounts(), '创建账户').click();
    const create = draw(admin, '创建账户');
    await create.getByLabel('登录名', { exact: true }).fill(result.account);
    await passwordFields(create, initial);
    await button(create, '下一步').click();
    await write(admin, '/v1/local-accounts:create', button(create, '创建账户'));
    await accountRow().getByText('已启用', { exact: true }).waitFor();

    stage = 'grant only the company node';
    await button(members(), '添加成员').click();
    const grant = draw(admin, '添加成员');
    await grant.getByPlaceholder('输入已有账户的登录名').fill(result.account);
    await setRead(grant, '租户管理', '当前租户', true);
    await setRead(grant, '节点与接口', companyAlias, true);
    const grantedMembership = await submitPermissions(grant, undefined, [tenantId, company.nodeId]);
    const memberRow = members().getByRole('row').filter({ has: admin.getByRole('cell', { name: result.account, exact: true }) });
    await memberRow.waitFor();
    await login(member, result.account, initial);
    await check(member, 'company-in-scope', company, 200);
    await check(member, 'dorm-out-of-scope', dorm, 403);

    stage = 'change own password';
    await settings(member);
    await button(member, '修改密码').click();
    const change = draw(member, '修改密码');
    await passwordFields(change, own);
    await button(change, '下一步').click();
    await write(member, '/self-service/settings', button(change, '确认修改'));
    const afterOwnChange = await check(member, 'old-session-after-own-change', company);
    assertResetDenied(afterOwnChange);
    const freshOwnSession = await open();
    await login(freshOwnSession, result.account, own);
    await check(freshOwnSession, 'own-password-login', company, 200);
    member = freshOwnSession;

    stage = 'reset password and retire the old session';
    await button(accountRow(), '管理账户').click();
    await admin.getByText('重置密码', { exact: true }).click();
    const changeByAdmin = draw(admin, '重置密码');
    await passwordFields(changeByAdmin, reset);
    await button(changeByAdmin, '下一步').click();
    await write(admin, '/v1/local-accounts:resetPassword', button(changeByAdmin, '重置密码'));
    await changeByAdmin.waitFor({ state: 'hidden' });
    // Record the existing fail-closed 503 separately if this environment exhibits it.
    function assertResetDenied(observed) {
      assert(observed.http === 401 && observed.reason === 'UNAUTHENTICATED' ||
        observed.http === 503 && observed.reason === 'AUTHENTICATION_UNAVAILABLE', JSON.stringify(observed));
    }
    assertResetDenied(await check(member, 'old-session-after-admin-reset', company));
    const renewed = await open();
    await login(renewed, result.account, reset);
    await check(renewed, 'administrator-reset-login', company, 200);
    assertResetDenied(await check(member, 'old-session-after-renewed-login', company));

    stage = 'revoke scoped tenant access';
    const revokeBase = await observeMembership('before revocation', grantedMembership.member.actorId);
    assert.deepEqual(grantKeys(revokeBase.member?.grants), grantKeys(grantedMembership.member.grants),
      'last active grants are the grants issued to this rehearsal account');
    await button(memberRow, '管理权限').click();
    const revoke = draw(admin, '管理成员权限');
    await revoke.getByText('节点与接口', { exact: true }).click();
    const granted = revoke.getByRole('checkbox', { name: '查看 ' + companyAlias, exact: true });
    assert(await granted.isChecked(), 'company node read is still granted in the permissions drawer');
    const columns = revoke.locator('.sy-permission-table:visible').getByRole('columnheader');
    const visibleColumns = await columns.allTextContents();
    for (const name of ['资源', '查看', '变更']) assert(visibleColumns.includes(name), name + ' permission column');
    const shortNames = await revoke.locator('.sy-permission-table:visible tbody tr').evaluateAll(rows =>
      rows.flatMap(row => (row.querySelector('td')?.textContent || '').match(/节点 · …[a-f0-9]{8}/gi) || []));
    await screenshot(admin, 'settings-permissions', {
      state: 'existing member permission drawer with node read granted', visibleColumns, shortenedNodeNames: shortNames,
    });
    await setRead(revoke, '租户管理', '当前租户', false);
    await setRead(revoke, '节点与接口', companyAlias, false);
    await submitPermissions(revoke, revokeBase.member, []);
    await check(renewed, 'renewed-session-after-revocation', null, [403, 404]);
    await check(renewed, 'company-after-revocation', company, 403);

    stage = 'disable, re-enable and disable temporary account';
    await settings(admin);
    await changeStatus('停用账户', '已停用');
    await check(renewed, 'session-after-account-disabled', company, 401);
    await changeStatus('启用账户', '已启用');
    const enabled = await open();
    await login(enabled, result.account, reset);
    const directory = await check(enabled, 'login-after-account-enabled', null, 200, true);
    assert(directory.complete && directory.tenantCount === 0, 'authenticated account has a complete empty tenant directory after revocation');
    await check(enabled, 'tenant-directory-still-revoked', null, [403,404]);
    await check(enabled, 'revocation-persists-after-enable', company, 403);
    await changeStatus('停用账户', '已停用');
    await check(enabled, 'session-after-final-disable', company, 401);

    stage = 'capture same-build account evidence';
    await admin.getByRole('heading', { name: '平台账户', level: 2 }).scrollIntoViewIfNeeded();
    await screenshot(admin, 'platform-accounts', { state: 'temporary account disabled after verified revocation' });
    result.result = 'passed';
  } finally {
    await browser.close();
  }
}

report();
main().catch(error => {
  result.result = 'failed';
  result.failure = { stage, reason: error.message.split('\n')[0] };
  process.exitCode = 1;
}).finally(() => {
  result.finishedAt = new Date().toISOString();
  report();
  console.log(JSON.stringify({ result: result.result, failure: result.failure, evidence: path.join(lab, 'browser-account-cycle.json') }));
});
