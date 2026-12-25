import { SyDrawer, SyDrawerPresence, SyStepSlide, SyTabs } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Dropdown, Empty, Select, Spin, Typography } from 'antd';
import { readConsoleDirectory, type ConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage, logout } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { InlineStateBanner } from '../components/clear-track';
import { DNSRuleSources } from '../components/dns-rule-sources';
import { DomainGroups } from '../components/domain-groups';
import { LibraryAddressSources } from '../components/library-address-sources';
import { LIBRARY_SECTIONS, LibraryObjects, librarySection, type LibrarySection } from '../components/library-objects';
import { ObjectLibraryName } from '../components/object-library-name';
import { ObjectLibraryReferenceList } from '../components/object-library-references';

export function describeObjectsEmptyState({ canCreate, unavailable }: { canCreate: boolean; unavailable: boolean }): { description: string; create: boolean } {
  if (unavailable) return { description: '对象库信息暂不可用，请稍后刷新。', create: false };
  if (canCreate) return { description: '当前租户尚未创建对象库。新建后可维护地址组、域名组、服务组、设备分组和出口分组，供策略包选用。', create: true };
  return { description: '当前租户暂无可访问的对象库，且当前账户无创建对象库权限。请联系管理员创建对象库并授予访问权限。', create: false };
}

const available = (row: ConsoleResource) => !!row.libraryId && ['ready', 'unpublished'].includes(row.availability ?? '');

export default function ObjectsPage() {
  const [directory, setDirectory] = useState<ConsoleDirectory>({ tenantId: '', tenants: [], resources: [], loading: true, complete: false });
  const [section, setSection] = useState<LibrarySection>(() => librarySection(new URLSearchParams(location.search).get('section')));
  const [libraryId, setLibraryId] = useState(() => new URLSearchParams(location.search).get('libraryId') ?? undefined);
  const [naming, setNaming] = useState<{ libraryId?: string; archive?: boolean }>();
  const [referenced, setReferenced] = useState<ConsoleResource>();
  const [locked, setLocked] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const request = useRef<AbortController>();
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, []);
  async function refresh() {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setProblem(undefined); setDirectory(old => ({ ...old, resources: [], loading: true }));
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
    setLocked(false); setProblem(error); setNaming(undefined); setReferenced(undefined);
    setDirectory(old => ({ ...old, resources: [] }));
    if (error instanceof ControlError && error.status === 401) location.replace('/login');
  }
  function show(next: { section?: LibrarySection; libraryId?: string }) {
    if (next.section) setSection(next.section);
    if (next.libraryId) setLibraryId(next.libraryId);
    const url = new URL(location.href);
    for (const [key, value] of Object.entries(next)) if (value) url.searchParams.set(key, value);
    history.replaceState(history.state, '', url);
  }
  const all = directory.resources.filter(row => row.kind === 'object-library' && row.availability !== 'archived');
  const libraries = all.filter(available);
  const library = libraries.find(row => row.libraryId === libraryId) ?? libraries[0];
  const name = (row: ConsoleResource) => row.alias || row.libraryId || '对象库';
  const editable = !!library?.operations.includes('commit-intent');
  const canCreate = directory.resources.some(row => row.resourceId === directory.tenantId && row.operations.includes('manage-tenant'));
  const empty = describeObjectsEmptyState({ canCreate, unavailable: all.length > 0 });
  const scope = library && { tenantId: directory.tenantId, libraryId: library.libraryId!, resourceId: library.resourceId };
  return <ConsoleLayout page="objects" directory={directory} context={[directory.tenantId, ...(library ? [name(library)] : [])]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(setProblem)}>
    <h1>对象库</h1>
    {library && <div className="sy-role-filters" style={{ marginBottom: 12 }}>
      {libraries.length > 1 ? <Select aria-label="对象库" showSearch optionFilterProp="label" value={library.libraryId} disabled={locked} onChange={value => show({ libraryId: value })}
        options={libraries.map(row => ({ value: row.libraryId!, label: name(row) }))} /> : <Typography.Text strong>{name(library)}</Typography.Text>}
      <Dropdown trigger={['click']} disabled={locked} menu={{ items: [
        { key: 'references', label: '查看引用' },
        ...(editable ? [{ key: 'rename', label: '重命名对象库' }] : []),
        ...(editable && /^library-[0-9a-f]{64}$/.test(library.libraryId!) ? [{ key: 'archive', label: '归档对象库' }] : []),
        ...(canCreate ? [{ key: 'create', label: '新建对象库' }] : []),
      ], onClick: ({ key }) => {
        if (key === 'references') setReferenced(library);
        else setNaming(key === 'create' ? {} : { libraryId: library.libraryId, archive: key === 'archive' });
      } }}><Button>管理对象库</Button></Dropdown>
    </div>}
    <SyTabs activeKey={section} onChange={key => { if (!locked) show({ section: key as LibrarySection }); }} items={LIBRARY_SECTIONS.map(item => ({ ...item }))} />
    {(problem ?? directory.problem) !== undefined && <InlineStateBanner status={(problem ?? directory.problem) instanceof ControlError && ((problem ?? directory.problem) as ControlError).status === 403 ? 'forbidden' : 'unknown'}
      title={controlMessage(problem ?? directory.problem)} actions={<Button onClick={() => void refresh()}>刷新</Button>} />}
    <SyStepSlide kind="tab" step={section} index={LIBRARY_SECTIONS.findIndex(item => item.key === section)}>
      {!scope ? directory.loading ? <div className="sy-surface sy-install-detail"><Spin /></div> : (problem ?? directory.problem) === undefined && <div className="sy-surface">
        <Empty className="sy-install-empty sy-object-empty" image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty.description}>
          {empty.create && <Button type="primary" onClick={() => setNaming({})}>新建对象库</Button>}
        </Empty></div> :
      section === 'domains' ? <DomainGroups key={scope.resourceId} tenantId={scope.tenantId} libraryId={scope.libraryId} editable={editable} onSessionExpired={() => location.replace('/login')} /> :
      section === 'sources' ? <>
        <DNSRuleSources key={scope.resourceId} tenantId={scope.tenantId} libraryId={scope.libraryId} editable={editable} onAccessLost={accessLost} />
        <LibraryAddressSources key={'address-' + scope.resourceId} scope={scope} resources={directory.resources} editable={editable} onAccessLost={accessLost} onLocked={setLocked} />
      </> : <LibraryObjects key={section + scope.resourceId} kind={section} scope={scope} name={name(library)} resources={directory.resources} editable={editable} onAccessLost={accessLost} onLocked={setLocked} />}
    </SyStepSlide>
    <SyDrawerPresence>{referenced?.libraryId && <SyDrawer rootClassName="sy-drawer" width={540} title="对象库引用" open onClose={() => setReferenced(undefined)}
      footer={<div className="sy-binding-footer"><Button onClick={() => setReferenced(undefined)}>关闭</Button></div>}>
      <div className="sy-binding-flow">
        <div className="sy-binding-identity"><strong>{name(referenced)}</strong></div>
        <ObjectLibraryReferenceList tenantId={directory.tenantId} libraryId={referenced.libraryId} resources={directory.resources} onAccessLost={accessLost} />
      </div>
    </SyDrawer>}</SyDrawerPresence>
    <SyDrawerPresence>{naming && <ObjectLibraryName tenantId={directory.tenantId} libraryId={naming.libraryId} archive={naming.archive} resources={directory.resources} onAccessLost={accessLost} onClose={saved => {
      setNaming(undefined);
      if (saved) { if (saved.libraryId && !saved.archived) show({ libraryId: saved.libraryId }); void refresh(); }
    }} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
