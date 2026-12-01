import { useState } from 'react';
import { Collapse, Table, Typography } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { controlMessage, logout } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner } from '../components/clear-track';
const modules = [{ kind: 'node', label: '节点与接口', path: '/nodes' }, { kind: 'role-binding', label: '接入角色', path: '/subjects' }, { kind: 'policy', label: '策略包', path: '/policies' }, { kind: 'object-library', label: '对象库', path: '/objects' }, { kind: 'egress-target', label: '稳定出口', path: '/egresses' }];
export default function SettingsPage() {
  const directory = useConsoleDirectory();
  const [problem, setProblem] = useState<unknown>();
  const tenant = directory.tenants.find(t => t.tenantId === directory.tenantId);
  const rows = modules.map(m => { const resources = directory.resources.filter(r => r.kind === m.kind); return { ...m, count: resources.length, readable: resources.some(r => r.operations.some(op => !op.startsWith('commit') && !op.endsWith('confirm-interface'))), writable: resources.some(r => r.operations.includes('commit-intent') || r.operations.includes('inventory.confirm-interface')) }; });
  return <ConsoleLayout page="settings" directory={directory} context={[directory.tenantId]} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>租户设置</h1>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    <section className="sy-surface sy-settings-summary" aria-label="当前租户与会话">
      <div className="sy-settings-kv"><span>当前租户</span><strong>{tenant?.alias || tenant?.tenantId || '—'}</strong></div>
      <div className="sy-settings-kv"><span>登录账户</span><strong>{directory.displayName || '当前登录账户'}</strong></div>
      <div className="sy-settings-kv"><span>权限分配</span><strong>由控制面统一管理</strong></div>
    </section>
    <section className="sy-surface sy-install-detail"><h2>我的访问范围</h2><Table className="sy-table" rowKey="kind" pagination={false} size="small" dataSource={rows} columns={[
      { title: '模块', dataIndex: 'label' }, { title: '可见对象', dataIndex: 'count' }, { title: '权限', key: 'access', render: (_, r) => [r.readable ? '可查看' : '', r.writable ? '可变更' : ''].filter(Boolean).join(' · ') || '未授权' },
      { title: '操作', key: 'open', render: (_, r) => r.count ? <a href={`${r.path}?${new URLSearchParams({ tenantId: directory.tenantId })}`}>打开</a> : <span className="sy-settings-muted">—</span> },
    ]} /></section>
    <div className="sy-settings-details">
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Typography.Paragraph copyable={{ text: JSON.stringify({ tenant, resources: directory.resources, complete: directory.complete }, null, 2) }}><pre className="sy-request-json">{JSON.stringify({ tenant, resources: directory.resources, complete: directory.complete }, null, 2)}</pre></Typography.Paragraph> }]} />
    </div>
  </ConsoleLayout>;
}
