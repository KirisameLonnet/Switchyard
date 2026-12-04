import { useState } from 'react';
import { Button, Collapse, Table, Typography } from 'antd';
import { useConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { controlMessage, logout } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner } from '../components/clear-track';
import { SyDrawerPresence } from '../components/motion-primitives';
import { PasswordChange } from '../components/password-change';
import { TenantMembers } from '../components/tenant-members';
import { LocalAccounts } from '../components/local-accounts';
import './settings.css';

const modules = [
  { path: '/nodes', label: '节点与接口', kind: 'node', read: ['inventory.list-nodes', 'inventory.list-interfaces'], write: ['nodes.enroll', 'inventory.confirm-interface'] },
  { path: '/subjects', label: '接入角色', kind: 'role-binding', read: ['inventory.list-subjects', 'inventory.list-clients'], write: ['inventory.register-client', 'inventory.rename-subject'] },
  { path: '/policies', label: '策略包', kind: 'policy', read: [], write: [] },
  { path: '/objects', label: '对象库', kind: 'object-library', read: [], write: [] },
  { path: '/egresses', label: '稳定出口', kind: 'egress-target', read: [], write: [] },
  { path: '/installations', label: '安装记录', read: ['operation.list-commit-work', 'operation.get-commit-work'], write: [] },
  { path: '/audit', label: '审计', read: ['audit.list-events', 'audit.get-event'], write: [] },
];

function hasOperation(resource: ConsoleResource, operations: string[]) {
  return operations.some(operation => resource.operations.includes(operation));
}

function accessRows(resources: ConsoleResource[], tenantId: string, managesTenant: boolean) {
  return modules.map(module => {
    const scoped = resources.filter(resource => resource.kind === module.kind && module.kind && hasOperation(resource, ['intent.get-current', 'commit-intent']));
    const extraReads = resources.filter(resource => hasOperation(resource, module.read));
    const extraWrites = resources.filter(resource => hasOperation(resource, module.write));
    const canRead = scoped.some(resource => resource.operations.includes('intent.get-current')) || extraReads.length > 0;
    const canCreate = managesTenant && (module.kind === 'policy' || module.kind === 'object-library' ||
      module.kind === 'egress-target' && resources.some(resource => resource.operations.includes('inventory.list-interfaces')));
    const canWrite = scoped.some(resource => resource.operations.includes('commit-intent')) || extraWrites.length > 0 || canCreate;
    const granted = new Set([...scoped, ...extraReads, ...extraWrites].map(resource => resource.resourceId));
    const tenantLevel = granted.delete(tenantId);
    const coverage = [tenantLevel && '租户级权限', granted.size > 0 && `${granted.size} 个授权资源`].filter(Boolean).join('、');
    return { ...module, coverage: coverage || (canCreate ? '可在当前租户新建' : '—'), canRead, canWrite };
  });
}

export default function SettingsPage() {
  const directory = useConsoleDirectory();
  const [problem, setProblem] = useState<unknown>();
  const [passwordOpen, setPasswordOpen] = useState(false);
  const tenant = directory.tenants.find(item => item.tenantId === directory.tenantId);
  const manageMembers = directory.resources.some(resource => resource.resourceId === directory.tenantId && resource.operations.includes('manage-tenant'));
  const rows = accessRows(directory.resources, directory.tenantId, manageMembers);
  const technical = JSON.stringify({ tenant, resources: directory.resources, complete: directory.complete }, null, 2);

  return <ConsoleLayout page="settings" directory={directory} context={[directory.tenantId]} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>租户设置</h1>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    <section className="sy-surface sy-settings-profile" aria-label="当前租户和登录账户">
      <div className="sy-settings-kv"><span>登录账户</span><strong>{directory.displayName || '当前登录账户'}</strong></div>
      <div className="sy-settings-kv"><span>当前租户</span><strong>{tenant?.alias || tenant?.tenantId || '尚未选择'}</strong></div>
      <Button onClick={() => setPasswordOpen(true)}>修改密码</Button>
    </section>
    {directory.tenantId && <section className="sy-surface sy-install-detail" aria-labelledby="settings-access-heading">
      <h2 id="settings-access-heading">我的访问范围</h2>
      <Table className="sy-table" rowKey="path" pagination={false} size="small" dataSource={rows} columns={[
        { title: '模块', dataIndex: 'label' },
        { title: '授权范围', dataIndex: 'coverage' },
        { title: '可用操作', key: 'access', render: (_, row) => [row.canRead && '查看', row.canWrite && '管理'].filter(Boolean).join('、') || '未授权' },
        { title: '入口', key: 'open', render: (_, row) => row.canRead || row.canWrite ?
          <a href={`${row.path}?${new URLSearchParams({ tenantId: directory.tenantId })}`} aria-label={`打开${row.label}`}>打开</a> : <span className="sy-settings-muted">—</span> },
      ]} />
    </section>}
    {manageMembers && <TenantMembers key={directory.tenantId} tenantId={directory.tenantId} resources={directory.resources} />}
    <LocalAccounts />
    {directory.tenantId && <div className="sy-settings-details">
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Typography.Paragraph copyable={{ text: technical }}><pre className="sy-request-json">{technical}</pre></Typography.Paragraph> }]} />
    </div>}
    <SyDrawerPresence>{passwordOpen && <PasswordChange onClose={() => setPasswordOpen(false)} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
