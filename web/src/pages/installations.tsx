import { SyDrawerPresence, SyEmptyDataSwap, SyStepSlide } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { SearchOutlined } from '@ant-design/icons';
import { Button, Empty, Space, Table, Tag } from 'antd';
import { useConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { getLibrary } from '../api/object-library';
import { getEgress } from '../api/egress-target';
import { resourceLabel } from '../api/resource-label';
import { ControlError, controlMessage, getIntent, getWork, listWork, logout } from '../api/control';
import type { VerifiedWork, WorkHistoryPage, WorkSummary } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { ResourceSelect } from '../components/resource-select';
import { InlineStateBanner } from '../components/clear-track';
import { AuditDetail } from '../components/audit-detail';
import { WorkRecord } from '../components/work-record';
import { TrafficDiagnosticDrawer, type TrafficContext } from '../components/traffic-diagnostic';

export type InstallationEmptyAction = { label: string; href?: string; kind?: 'find-record' };
export type InstallationEmptyState = { title: string; hint?: string; actions: InstallationEmptyAction[] };

export function describeInstallationEmptyState(input: {
  mode: 'no-commits' | 'no-resources' | 'lookup-only';
  tenantId: string;
  selected?: Pick<ConsoleResource, 'kind' | 'resourceId' | 'libraryId' | 'egressId'>;
}): InstallationEmptyState {
  const tenantParams = new URLSearchParams({ tenantId: input.tenantId });
  const policiesHref = `/policies?${tenantParams}`;
  const subjectsHref = `/subjects?${tenantParams}`;
  if (input.mode === 'lookup-only') {
    return {
      title: '当前权限仅支持按编号查看记录',
      actions: [{ label: '按编号查找', kind: 'find-record' }],
    };
  }
  if (input.mode === 'no-resources') {
    return {
      title: '暂无可查看的对象',
      hint: '请先在「策略包」发布策略或在「接入角色」为设备设置上网策略，提交变更后即可在此查看生效记录。',
      actions: [
        { label: '前往策略包', href: policiesHref },
        { label: '前往接入角色', href: subjectsHref },
      ],
    };
  }
  if (input.selected?.kind === 'policy') {
    const params = new URLSearchParams({ tenantId: input.tenantId, resourceId: input.selected.resourceId });
    return {
      title: '这个对象还没有提交过变更',
      hint: '请先在「策略包」编辑规则并预览下发，或在「接入角色」为设备设置上网策略后查看安装记录。',
      actions: [
        { label: '前往策略包', href: `/policies?${params}` },
        { label: '前往接入角色', href: subjectsHref },
      ],
    };
  }
  if (input.selected?.kind === 'object-library') {
    const params = new URLSearchParams({ tenantId: input.tenantId, ...(input.selected.libraryId ? { libraryId: input.selected.libraryId } : {}) });
    return {
      title: '这个对象还没有提交过变更',
      hint: '请先在「对象库」保存配置后再查看记录。',
      actions: [{ label: '前往对象库', href: `/objects?${params}` }],
    };
  }
  if (input.selected?.kind === 'egress-target') {
    const params = new URLSearchParams({ tenantId: input.tenantId, ...(input.selected.egressId ? { egressId: input.selected.egressId } : {}) });
    return {
      title: '这个对象还没有提交过变更',
      hint: '请先在「稳定出口」保存配置后再查看记录。',
      actions: [{ label: '前往稳定出口', href: `/egresses?${params}` }],
    };
  }
  return {
    title: '这个对象还没有提交过变更',
    hint: '请先在「策略包」或「接入角色」提交策略变更后查看安装记录。',
    actions: [
      { label: '前往接入角色', href: subjectsHref },
      { label: '前往策略包', href: policiesHref },
    ],
  };
}

export default function InstallationsPage() {
  const directory = useConsoleDirectory();
  const [resourceId, setResourceId] = useState('');
  const [work, setWork] = useState<VerifiedWork>();
  const [auditOpen, setAuditOpen] = useState(false);
  const [traffic, setTraffic] = useState<TrafficContext>();
  const [stale, setStale] = useState(false);
  const [history, setHistory] = useState<WorkHistoryPage>();
  const [beforeRevision, setBeforeRevision] = useState<string>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState(false);
  const request = useRef<AbortController>();
  const [switchingDetail, setSwitchingDetail] = useState(false);
  const [detailKeyboard, setDetailKeyboard] = useState(false);
  const [initial] = useState(() => Object.fromEntries(new URLSearchParams(location.search)));
  const resources = directory.resources.filter(r => r.operations.some(op => op === 'operation.get-commit-work' || op === 'operation.list-commit-work'));
  const selected = resources.find(r => r.resourceId === resourceId);
  const selectedWorkId = work?.workId;
  const selectedRevision = work?.revision;
  const selectedPlan = work?.planHash;
  const selectedArtifact = work?.artifactDigest;

  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const id = initial.resourceId || resources[0]?.resourceId;
    if (id) void load(id, undefined, initial.workId ? { workId: initial.workId, revision: initial.revision, planHash: initial.planHash } : undefined);
    return () => request.current?.abort();
  }, [directory]);

  useEffect(() => {
    if (busy || !resourceId || !directory.tenantId) return;
    const url = new URL(location.href);
    url.searchParams.set('tenantId', directory.tenantId);
    url.searchParams.set('resourceId', resourceId);
    for (const [key, value] of [['workId', selectedWorkId], ['revision', selectedRevision], ['planHash', selectedPlan]] as const) {
      if (value) url.searchParams.set(key, value);
      else url.searchParams.delete(key);
    }
    if (url.href !== location.href) window.history.replaceState(window.history.state, '', url);
  }, [busy, directory.tenantId, resourceId, selectedWorkId, selectedRevision, selectedPlan]);

  useEffect(() => {
    if (busy || !resourceId || !selectedWorkId || !selectedRevision || !selectedPlan ||
        selected?.kind === 'object-library' || selected?.kind === 'egress-target' ||
        !selected?.operations.includes('operation.get-commit-work')) return;
    const expected = { workId: selectedWorkId, revision: selectedRevision, planHash: selectedPlan, artifactDigest: selectedArtifact };
    const foreground = request.current;
    if (!foreground || foreground.signal.aborted) return;
    const monitor = new AbortController();
    const signal = AbortSignal.any([monitor.signal, foreground.signal]);
    const scope = { tenantId: directory.tenantId, resourceId };
    const active = () => !signal.aborted && request.current === foreground;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let refreshing = false;
    function schedule() {
      if (active() && !document.hidden) timer = setTimeout(() => void refresh(), 5_000);
    }
    async function refresh() {
      if (!active() || refreshing || document.hidden) return;
      refreshing = true;
      try {
        const loaded = await getWork(scope, expected.workId, expected, signal);
        if (active()) {
          setWork(current => current?.workId === expected.workId ? loaded : current);
          setStale(false);
        }
      } catch (error) {
        if (!active()) return;
        if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
          setAuditOpen(false);
          failed(error, monitor);
          monitor.abort();
        } else {
          setStale(true);
        }
      } finally {
        refreshing = false;
        schedule();
      }
    }
    function onVisibility() {
      clearTimeout(timer);
      if (!document.hidden) void refresh();
    }
    schedule();
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      monitor.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [busy, directory.tenantId, resourceId, selected, selectedWorkId, selectedRevision, selectedPlan, selectedArtifact]);

  function begin(keepWork = false) {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    setProblem(undefined); if (!keepWork) setWork(undefined);
    setStale(false); setAuditOpen(false); setTraffic(undefined); setBusy(true); setSwitchingDetail(false);
    return controller;
  }
  function failed(error: unknown, controller: AbortController) {
    if (controller.signal.aborted) return;
    setProblem(error);
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
      setHistory(undefined); setWork(undefined); setTraffic(undefined);
      if (error.status === 401) location.replace('/login');
    }
  }
  async function readWork(id: string, row: { workId: string }, expected: WorkSummary | undefined, signal: AbortSignal) {
    const scope = { tenantId: directory.tenantId, resourceId: id };
    const loaded = await getWork(scope, row.workId, expected, signal);
    const resource = resources.find(r => r.resourceId === id);
    if (resource?.kind === 'object-library' && resource.libraryId) {
      loaded.configurationRevision = (await getLibrary({ ...scope, libraryId: resource.libraryId }, signal))?.revision;
    } else if (resource?.kind === 'egress-target' && resource.egressId) {
      loaded.configurationRevision = (await getEgress({ ...scope, egressId: resource.egressId }, signal)).revision;
    } else if (!loaded.planHash && resource?.kind === 'policy' && resource.operations.includes('intent.get-current')) {
      loaded.configurationRevision = (await getIntent(scope, signal)).revision;
    }
    return loaded;
  }
  async function load(id: string, before?: string, direct?: { workId: string; revision?: string; planHash?: string }) {
    const controller = begin(); setResourceId(id); setHistory(undefined); setBeforeRevision(before);
    const scope = { tenantId: directory.tenantId, resourceId: id };
    const resource = resources.find(r => r.resourceId === id);
    try {
      let first: WorkSummary | undefined;
      if (resource?.operations.includes('operation.list-commit-work')) {
        const page = await listWork(scope, before, controller.signal);
        if (controller.signal.aborted) return;
        setHistory(page); first = page.items[0];
      }
      const target = direct || first;
      if (target && resource?.operations.includes('operation.get-commit-work')) {
        const expected = target.revision ? { ...target, revision: target.revision } : undefined;
        const loaded = await readWork(id, target, expected, controller.signal);
        if (!controller.signal.aborted) setWork(loaded);
      } else if (direct && !resource) throw new ControlError(403);
    } catch (error) { failed(error, controller); }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  async function openWork(row: WorkSummary, refresh = false, keyboard = false) {
    if (!selected?.operations.includes('operation.get-commit-work')) return;
    const previous = refresh ? work : undefined;
    const controller = begin(true);
    setSwitchingDetail(!refresh);
    try {
      const loaded = await readWork(resourceId, row, row, controller.signal);
      if (!controller.signal.aborted) {
        setDetailKeyboard(keyboard);
        setWork(loaded);
      }
    } catch (error) {
      failed(error, controller);
      if (!controller.signal.aborted && previous && !(error instanceof ControlError && [401, 403, 404].includes(error.status))) { setWork(previous); setStale(true); }
    }
    finally { if (!controller.signal.aborted) setBusy(false); }
  }
  async function exitSession() {
    const controller = begin(); setHistory(undefined);
    try { await logout(); location.assign('/login'); }
    catch (error) { failed(error, controller); setBusy(false); }
  }
  const historyBusy = busy && !switchingDetail;
  const status = problem instanceof ControlError && problem.status === 403 ? 'forbidden' : problem instanceof ControlError && problem.status === 404 ? 'not_found' : 'unknown';
  return <ConsoleLayout directory={directory} page="installations" context={[directory.tenantId, ...(selected ? [resourceLabel(selected, directory.resources)] : [])]}
    jumpResourceId={resourceId} busy={busy} onLogout={exitSession}>
    <h1>安装记录</h1>
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters">
        <ResourceSelect resources={resources} value={resourceId || undefined} onChange={id => void load(id)} />
        <Button loading={busy} disabled={!resourceId || busy} onClick={() => void load(resourceId)}>刷新</Button>
        {selected?.kind === 'policy' && selected.availability === 'archived' && selected.operations.includes('intent.get-current') &&
          selected.operations.includes('operation.list-commit-work') && <Button href={'/policies?' + new URLSearchParams({ tenantId: directory.tenantId, resourceId })}>查看策略版本</Button>}
        <Button type="text" className="sy-toolbar-spacer" icon={<SearchOutlined />} onClick={() => window.dispatchEvent(new Event('switchyard:find-record'))}>按编号查找</Button>
      </div>
      {problem !== undefined && <div className="sy-install-message"><InlineStateBanner status={status}
        title={problem instanceof ControlError && problem.status === 503 ? '服务暂时不可用' : controlMessage(problem)}
        actions={<Button onClick={() => void load(resourceId)}>重试</Button>} /></div>}
      <SyEmptyDataSwap hasData={!!history?.items.length}>{history && history.items.length > 0 && <>
        <Table<WorkSummary> className="sy-table" size="small" rowKey="workId" dataSource={history.items} pagination={false} loading={historyBusy}
          rowClassName={row => `sy-role-row${work?.workId === row.workId ? ' sy-install-selected' : ''}`}
          onRow={row => ({ tabIndex: 0, onClick: event => { if (!historyBusy && !(event.target as HTMLElement).closest('button')) void openWork(row); },
            onKeyDown: event => { if (!historyBusy && event.target === event.currentTarget && event.key === 'Enter') void openWork(row, false, true); } })}
          columns={[
            { title: '版本', key: 'revision', render: (_, row, index) => <Space>版本 {row.revision}{!beforeRevision && index === 0 && <Tag>当前最新</Tag>}</Space> },
            { title: '变更类型', key: 'kind', render: (_, row) => selected?.kind === 'object-library' || selected?.kind === 'egress-target' || !row.planHash ? '仅保存配置' : '策略变更' },
            { title: '操作', key: 'open', width: 100, render: (_, row) => <Button type="link" disabled={historyBusy || !selected?.operations.includes('operation.get-commit-work')} aria-label={`查看版本 ${row.revision} 的安装记录`} onClick={event => void openWork(row, false, event.detail === 0)}>查看</Button> },
          ]} />
        {(beforeRevision || history.nextBeforeRevision) && <div className="sy-pager"><Space>
          {beforeRevision && <Button disabled={busy} onClick={() => void load(resourceId)}>查看最新</Button>}
          {history.nextBeforeRevision && <Button disabled={busy} onClick={() => void load(resourceId, history.nextBeforeRevision)}>查看更早</Button>}
        </Space></div>}
      </>}
      {!busy && problem === undefined && history?.items.length === 0 && (() => {
        const empty = describeInstallationEmptyState({ mode: 'no-commits', tenantId: directory.tenantId, selected });
        return <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={<><div>{empty.title}</div>{empty.hint && <div>{empty.hint}</div>}</>}>
          <Space wrap>{empty.actions.map(action => <Button key={action.label} href={action.href}>{action.label}</Button>)}</Space>
        </Empty>;
      })()}
      {!busy && !resources.length && !directory.loading && (() => {
        const empty = describeInstallationEmptyState({ mode: 'no-resources', tenantId: directory.tenantId });
        return <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE}
          description={<><div>{empty.title}</div>{empty.hint && <div>{empty.hint}</div>}</>}>
          <Space wrap>{empty.actions.map(action => <Button key={action.label} href={action.href}>{action.label}</Button>)}</Space>
        </Empty>;
      })()}
      {!busy && selected && !selected.operations.includes('operation.list-commit-work') && !work && problem === undefined && (() => {
        const empty = describeInstallationEmptyState({ mode: 'lookup-only', tenantId: directory.tenantId, selected });
        return <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE} description={empty.title}>
          <Button onClick={() => window.dispatchEvent(new Event('switchyard:find-record'))}>{empty.actions[0].label}</Button>
        </Empty>;
      })()}</SyEmptyDataSwap>
    </div>
    {work && <section className="sy-surface sy-install-detail" aria-label="安装详情" aria-busy={switchingDetail || undefined}>
      <SyStepSlide kind="view" keyboard={detailKeyboard} step={work.workId} index={history?.items.findIndex(row => row.workId === work.workId) ?? 0}>
      <div className="sy-install-detail-heading"><h2>版本 {work.revision}</h2><Space>{selected?.operations.includes('audit.get-event') && <Button onClick={() => setAuditOpen(true)}>查看关联审计</Button>}<Button disabled={busy} onClick={() => void openWork(work, true)}>刷新状态</Button></Space></div>
      <WorkRecord work={work} resourceId={resourceId} resources={directory.resources} configurationOnly={selected?.kind === 'object-library' || selected?.kind === 'egress-target'} verified stale={stale}
        onInspectTraffic={work.planHash && !stale ? (nodeId, namespaceId, nodeName) => setTraffic({ tenantId: directory.tenantId, resourceId,
          workId: work.workId, revision: work.revision, nodeId, namespaceId, nodeName }) : undefined} />
      </SyStepSlide>
    </section>}
    <SyDrawerPresence>{auditOpen && work && <AuditDetail scope={{ tenantId: directory.tenantId, resourceId }} work={work} eventId={work.workId} onClose={() => setAuditOpen(false)} onAccessLost={error => { request.current?.abort(); setAuditOpen(false); setTraffic(undefined); setWork(undefined); setHistory(undefined); setProblem(error); if (error instanceof ControlError && error.status === 401) location.replace('/login'); }} />}</SyDrawerPresence>
    <SyDrawerPresence>{traffic && <TrafficDiagnosticDrawer context={traffic} resources={directory.resources} onClose={() => setTraffic(undefined)} onAccessLost={error => {
      request.current?.abort(); setTraffic(undefined); setWork(undefined); setHistory(undefined); setProblem(error);
      if (error.status === 401) location.replace('/login');
    }} />}</SyDrawerPresence>
  </ConsoleLayout>;
}
