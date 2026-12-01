import { useEffect, useRef, useState } from 'react';
import { Button, Input, Table, Typography } from 'antd';
import { ReloadOutlined, SearchOutlined } from '@ant-design/icons';
import { readConsoleDirectory, type ConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner, StatusBadge } from '../components/clear-track';
import { EgressWorkbench } from '../components/egress-workbench';

export default function EgressesPage() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<ConsoleResource>();
  const [locked, setLocked] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, []);
  async function refresh() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setSelected(undefined); setProblem(undefined); setDirectory(old => ({ ...old, resources: [], loading: true }));
    try {
      const result = await readConsoleDirectory(new URLSearchParams(location.search).get('tenantId') ?? '', abort.signal);
      if (!abort.signal.aborted) setDirectory(result);
    } catch (error) {
      if (abort.signal.aborted) return;
      setDirectory(old => ({ ...old, resources: [], loading: false, problem: error }));
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    }
  }
  function accessLost(error: unknown) {
    setSelected(undefined); setLocked(false); setProblem(error);
    setDirectory(old => ({ ...old, resources: [] }));
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
  }
  const entries = directory.resources.filter(r => r.kind === 'egress-target' && `${r.alias || ''} ${r.egressId || ''}`.toLowerCase().includes(search.toLowerCase()));
  const name = (r: ConsoleResource) => r.alias || r.egressId || `未初始化出口（…${r.resourceId.slice(-6)}）`;
  const available = (r: ConsoleResource) => !!r.egressId && ['ready', 'unpublished'].includes(r.availability ?? '');
  return <ConsoleLayout page="egresses" directory={directory} context={[directory.tenantId]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>稳定出口</h1>
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={controlMessage(problem)} />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters"><Input aria-label="搜索稳定出口" placeholder="搜索稳定出口…" prefix={<SearchOutlined />} value={search} disabled={locked} onChange={event => { setSearch(event.target.value); setSelected(undefined); }} style={{ width: 260 }} />
        <Button icon={<ReloadOutlined />} disabled={locked} onClick={() => void refresh()}>刷新</Button></div>
      <Table className="sy-table" size="small" rowKey="resourceId" pagination={false} dataSource={entries} loading={directory.loading}
        locale={{ emptyText: search ? '没有匹配的稳定出口' : '当前租户暂无可访问的稳定出口' }}
        onRow={record => ({ onClick: () => { if (available(record)) setSelected(record); }, onKeyDown: event => { if (event.target === event.currentTarget && event.key === 'Enter' && available(record)) setSelected(record); }, tabIndex: available(record) ? 0 : undefined, className: available(record) ? 'sy-role-row' : '' })}
        columns={[
          { title: '稳定出口', key: 'name', render: (_, row) => <span title={row.egressId ? undefined : '尚未在控制面完成首次初始化，暂无法从浏览器编辑'}><Typography.Text strong>{name(row)}</Typography.Text></span> },
          { title: '版本', key: 'version', render: (_, row) => row.revision && row.revision !== '0' ? `版本 ${row.revision}` : '尚未保存' },
          { title: '状态', key: 'status', render: (_, row) => <StatusBadge status={available(row) ? row.revision === '0' ? 'pending' : 'config_only' : 'unknown'} label={available(row) ? row.revision === '0' ? '待配置' : '已保存配置' : '暂不可用'} /> },
          { title: '', key: 'action', render: (_, row) => <Button type="link" disabled={!available(row)} onClick={event => { event.stopPropagation(); setSelected(row); }}>{row.operations.includes('commit-intent') ? row.revision === '0' ? '配置稳定出口' : '编辑稳定出口' : '查看稳定出口'}</Button> },
        ]} />
    </div>
    {selected?.egressId && <EgressWorkbench key={selected.resourceId} scope={{ tenantId: directory.tenantId, egressId: selected.egressId, resourceId: selected.resourceId }}
      resources={directory.resources} editable={selected.operations.includes('commit-intent')} onLocked={setLocked} onAccessLost={accessLost}
      onClose={() => { setSelected(undefined); setLocked(false); void refresh(); }} />}
  </ConsoleLayout>;
}
