import { SyDrawer, SyDrawerPresence, SyEmptyDataSwap, SyStepSlide, SyTabs } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Dropdown, Empty, Input, Select, Space, Table, Typography } from 'antd';
import { SearchOutlined } from '@ant-design/icons';
import { readConsoleDirectory, type ConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner, StatusBadge } from '../components/clear-track';
import { normalizeObjectWorkbenchFocus, OBJECT_LIBRARY_SECTIONS, ObjectWorkbench, type ObjectWorkbenchFocus } from '../components/object-workbench';
import { DNSRuleSources } from '../components/dns-rule-sources';
import { DomainGroups } from '../components/domain-groups';
import { ObjectLibraryName } from '../components/object-library-name';
import { ObjectLibraryReferenceList } from '../components/object-library-references';

export type ObjectsEmptyState = {
  description: string;
  action?: { kind: 'clear-search' | 'create'; label: string };
};

export function describeObjectsEmptyState(input: { search: string; canCreate: boolean }): ObjectsEmptyState {
  const query = input.search.trim();
  if (query) {
    return {
      description: `没有匹配「${query}」的对象库。`,
      action: { kind: 'clear-search', label: '清空搜索' },
    };
  }
  if (input.canCreate) {
    return {
      description: '当前租户尚未创建对象库。新建对象库后，可在其中维护地址组、外部地址源、设备分组、出口分组、域名组、服务组和外部规则源，供策略包复用。',
      action: { kind: 'create', label: '新建对象库' },
    };
  }
  return {
    description: '当前租户暂无可访问的对象库，且当前账户无创建对象库权限。请联系管理员创建对象库并授予访问权限。',
  };
}

export default function ObjectsPage() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<ConsoleResource>();
  const [selectedFocus, setSelectedFocus] = useState<ObjectWorkbenchFocus>('address');
  const [naming, setNaming] = useState<{ libraryId?: string; archive?: boolean }>();
  const [referenced, setReferenced] = useState<ConsoleResource>();
  const [tab, setTab] = useState('libraries');
  const [sourceLibraryId, setSourceLibraryId] = useState<string>();
  const [locked, setLocked] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  const initialLibrary = useRef(new URLSearchParams(location.search).get('libraryId'));
  const initialSection = useRef(new URLSearchParams(location.search).get('section'));
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, []);
  function openLibrary(record: ConsoleResource, focus: ObjectWorkbenchFocus = 'address') {
    setSelectedFocus(focus);
    setSelected(record);
  }
  async function refresh() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setSelected(undefined); setSelectedFocus('address'); setProblem(undefined); setDirectory(old => ({ ...old, resources: [], loading: true }));
    try {
      const tenant = new URLSearchParams(location.search).get('tenantId') ?? '';
      const result = await readConsoleDirectory(tenant, abort.signal);
      if (!abort.signal.aborted) {
        setDirectory(result);
        const id = initialLibrary.current;
        const sectionParam = initialSection.current;
        initialLibrary.current = null;
        initialSection.current = null;
        if (id && result.tenantId === tenant) {
          const matched = result.resources.find(resource => resource.kind === 'object-library' &&
            resource.libraryId === id && ['ready', 'unpublished'].includes(resource.availability ?? ''));
          if (matched) openLibrary(matched, normalizeObjectWorkbenchFocus('address', sectionParam));
        }
      }
    } catch (error) {
      if (abort.signal.aborted) return;
      setDirectory(old => ({ ...old, resources: [], loading: false, problem: error }));
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
    }
  }
  function accessLost(error: unknown) {
    setSelected(undefined); setLocked(false); setProblem(error);
    setNaming(undefined);
    setReferenced(undefined);
    setDirectory(old => ({ ...old, resources: [] }));
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
  }
  const entries = directory.resources.filter(r => r.kind === 'object-library' && r.availability !== 'archived' && `${r.alias || ''} ${r.libraryId || ''}`.toLowerCase().includes(search.toLowerCase()));
  const name = (r: ConsoleResource) => r.alias || r.libraryId || '对象库信息暂不可用';
  const available = (r: ConsoleResource) => !!r.libraryId && ['ready', 'unpublished'].includes(r.availability ?? '');
  const sourceLibraries = directory.resources.filter(r => r.kind === 'object-library' && available(r));
  const sourceLibrary = sourceLibraries.find(r => r.libraryId === sourceLibraryId) ?? sourceLibraries[0];
  const canCreate = directory.resources.some(resource => resource.resourceId === directory.tenantId && resource.operations.includes('manage-tenant'));
  const showLibraryList = tab === 'libraries' || tab === 'services';
  const emptyDirectory = !sourceLibrary?.libraryId && !directory.loading && problem === undefined &&
    (!showLibraryList || (!entries.length && !search));
  const emptyState = describeObjectsEmptyState({ search, canCreate });
  const renderEmpty = (state: ObjectsEmptyState) => <Empty className="sy-install-empty sy-object-empty" image={Empty.PRESENTED_IMAGE_SIMPLE} description={state.description}>
    {state.action?.kind === 'clear-search' && <Button onClick={() => setSearch('')}>{state.action.label}</Button>}
    {state.action?.kind === 'create' && <Button disabled={locked || !!selected} onClick={() => setNaming({})}>{state.action.label}</Button>}
  </Empty>;
  return <ConsoleLayout page="objects" directory={directory} context={[directory.tenantId]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>对象库</h1>
    <SyTabs activeKey={tab} onChange={key => { setSelected(undefined); setTab(key); }} items={[
      { key: 'libraries', label: '地址组与分组' }, { key: 'domains', label: '域名组' }, { key: 'services', label: '服务组' }, { key: 'sources', label: '外部规则源' },
    ]} />
    {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={controlMessage(problem)} />}
    <SyStepSlide kind="tab" step={tab} index={['libraries', 'domains', 'services', 'sources'].indexOf(tab)}>{showLibraryList || emptyDirectory ? <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters">
        {showLibraryList && <Input aria-label="搜索对象库" placeholder="搜索对象库…" prefix={<SearchOutlined />} value={search} disabled={locked}
          onChange={event => { setSearch(event.target.value); setSelected(undefined); }} style={{ width: 260 }} />}
        <Button disabled={locked} onClick={() => void refresh()}>刷新</Button>
        {canCreate && <Button type="primary" disabled={locked || !!selected} onClick={() => setNaming({})}>新建对象库</Button>}
      </div>
      <SyEmptyDataSwap hasData={!emptyDirectory && entries.length > 0}>{emptyDirectory ? renderEmpty(describeObjectsEmptyState({ search: '', canCreate })) :
        <Table className="sy-table" size="small" rowKey="resourceId" pagination={false} dataSource={entries} loading={directory.loading}
        locale={{ emptyText: renderEmpty(emptyState) }}
        onRow={record => ({ onClick: () => { if (available(record)) openLibrary(record); }, onKeyDown: event => { if (event.target === event.currentTarget && event.key === 'Enter' && available(record)) openLibrary(record); }, tabIndex: available(record) ? 0 : undefined, className: available(record) ? 'sy-role-row' : '' })}
        columns={[
          { title: '对象库', key: 'name', render: (_, row) => <Typography.Text strong>{name(row)}</Typography.Text> },
          ...(tab === 'libraries' ? [{
            title: '包含分类', key: 'sections', render: (_: unknown, row: ConsoleResource) => <Space size={10} wrap>
              {OBJECT_LIBRARY_SECTIONS.map(section => <Button key={section.key} type="link" size="small" disabled={!available(row)}
                onClick={event => { event.stopPropagation(); openLibrary(row, section.key); }}>{section.label}</Button>)}
            </Space>,
          }] : []),
          { title: '版本', key: 'version', render: (_, row) => row.revision && row.revision !== '0' ? `版本 ${row.revision}` : '尚未保存' },
          { title: '状态', key: 'status', render: (_, row) => <StatusBadge status={available(row) ? row.revision === '0' ? 'unbound_rev0' : 'config_only' : 'unknown'} label={available(row) ? row.revision === '0' ? '尚未保存' : '已保存' : '暂不可用'} /> },
          { title: '', key: 'action', render: (_, row) => <Space>
            <Button type="link" disabled={!available(row)} onClick={event => { event.stopPropagation(); openLibrary(row); }}>
              {tab === 'services' ? row.operations.includes('commit-intent') ? '编辑服务组' : '查看服务组'
                : row.operations.includes('commit-intent') ? row.revision === '0' ? '配置对象库' : '编辑对象库' : '查看对象库'}
            </Button>
            {available(row) && (row.operations.includes('commit-intent') || tab === 'libraries') && <Dropdown trigger={['click']} menu={{
              items: [
                ...(tab === 'libraries' ? [{ key: 'references', label: '查看引用' }] : []),
                ...(row.operations.includes('commit-intent') ? [{ key: 'rename', label: '重命名' }] : []),
                ...(tab === 'libraries' && row.operations.includes('commit-intent') && /^library-[0-9a-f]{64}$/.test(row.libraryId || '') ? [{ key: 'archive', label: '归档' }] : []),
              ],
              onClick: ({ key, domEvent }) => {
                domEvent.stopPropagation();
                if (key === 'references') setReferenced(row);
                else setNaming({ libraryId: row.libraryId, archive: key === 'archive' });
              },
            }}><Button type="text" onClick={event => event.stopPropagation()}>更多</Button></Dropdown>}
          </Space> },
        ]} />}</SyEmptyDataSwap>
    </div> : sourceLibrary?.libraryId ? <>
      {sourceLibraries.length > 1 && <Select aria-label="对象库" value={sourceLibrary.libraryId} onChange={setSourceLibraryId}
        options={sourceLibraries.map(r => ({ value: r.libraryId!, label: name(r) }))} />}
      {tab === 'domains' ? <DomainGroups key={sourceLibrary.resourceId} tenantId={directory.tenantId} libraryId={sourceLibrary.libraryId}
        editable={sourceLibrary.operations.includes('commit-intent')} onSessionExpired={() => location.replace('/login')} /> :
        <DNSRuleSources key={sourceLibrary.resourceId} tenantId={directory.tenantId} libraryId={sourceLibrary.libraryId}
          editable={sourceLibrary.operations.includes('commit-intent')} onAccessLost={accessLost} />}
    </> : null}</SyStepSlide>
    <SyDrawerPresence>{selected?.libraryId && <ObjectWorkbench key={`${selected.resourceId}:${selectedFocus}`} scope={{ tenantId: directory.tenantId, libraryId: selected.libraryId, resourceId: selected.resourceId }} title={name(selected)} section={tab === 'services' ? 'service' : 'address'} focusSection={selectedFocus}
      resources={directory.resources} published={selected.revision !== '0'} editable={selected.operations.includes('commit-intent')} onLocked={setLocked} onAccessLost={accessLost}
      onClose={() => { setSelected(undefined); setSelectedFocus('address'); setLocked(false); void refresh(); }} />}</SyDrawerPresence>
    <SyDrawerPresence>{referenced?.libraryId && <SyDrawer rootClassName="sy-drawer" width={540} title="对象库引用" open onClose={() => setReferenced(undefined)}
      footer={<div className="sy-binding-footer"><Button onClick={() => setReferenced(undefined)}>关闭</Button></div>}>
      <div className="sy-binding-flow">
        <div className="sy-binding-identity"><strong>{name(referenced)}</strong></div>
        <ObjectLibraryReferenceList tenantId={directory.tenantId} libraryId={referenced.libraryId} resources={directory.resources} onAccessLost={accessLost} />
      </div>
    </SyDrawer>}</SyDrawerPresence>
    <SyDrawerPresence>{naming && <ObjectLibraryName tenantId={directory.tenantId} libraryId={naming.libraryId} archive={naming.archive} resources={directory.resources} onAccessLost={accessLost} onClose={saved => {
      setNaming(undefined);
      if (saved) void refresh();
    }} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
