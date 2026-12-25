import { SyDrawer, SyDrawerPresence, syMotionTable } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Space, Spin, Table } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { controlMessage } from '../api/control';
import { getLibrary, getLibrarySources, libraryAccessLost, sourceKey, type LibraryCurrent, type LibraryScope, type LibrarySource } from '../api/object-library';
import { InlineStateBanner } from './clear-track';
import { LibraryChangeDetails, LibraryChangeFooter, LibraryChangeNotice, useLibraryChange } from './library-change';

type Row = { sourceId: string; selected?: LibrarySource; available?: LibrarySource; count?: number };
type Target = { row: Row; next?: LibrarySource };

/** Imported IP address sources. A selected source appears among the library's address groups. */
export function LibraryAddressSources({ scope, resources, editable, onAccessLost, onLocked }: {
  scope: LibraryScope; resources: ConsoleResource[]; editable: boolean; onAccessLost: (error: unknown) => void; onLocked: (locked: boolean) => void;
}) {
  const [current, setCurrent] = useState<LibraryCurrent>();
  const [rows, setRows] = useState<Row[]>([]);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<unknown>();
  const [target, setTarget] = useState<Target>();
  const lifetime = useRef(new AbortController());
  async function load() {
    lifetime.current.abort();
    const abort = new AbortController(); lifetime.current = abort;
    setLoading(true); setProblem(undefined);
    try {
      const [library, catalog] = await Promise.all([getLibrary(scope, abort.signal), getLibrarySources(scope, abort.signal)]);
      if (abort.signal.aborted) return;
      const found = new Map<string, Row>();
      for (const selected of library?.library.ruleSources ?? []) found.set(selected.sourceId, { sourceId: selected.sourceId, selected });
      for (const option of catalog.sources) {
        const available = option.reference!;
        found.set(available.sourceId, { ...found.get(available.sourceId), sourceId: available.sourceId, available, count: option.prefixCount });
      }
      setCurrent(library); setRows([...found.values()]);
    } catch (error) {
      if (abort.signal.aborted) return;
      if (libraryAccessLost(error)) onAccessLost(error); else setProblem(error);
    } finally { if (!abort.signal.aborted) setLoading(false); }
  }
  useEffect(() => { void load(); return () => lifetime.current.abort(); }, [scope.tenantId, scope.libraryId]);
  const outdated = (row: Row) => row.selected && row.available && sourceKey(row.selected) !== sourceKey(row.available);
  return <section className="sy-surface sy-install-detail" aria-label="外部地址源">
    <div className="sy-members-toolbar"><h2>外部地址源</h2><Button disabled={loading || !!target} onClick={() => void load()}>刷新</Button></div>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    <Table<Row> components={syMotionTable} className="sy-table" size="small" rowKey="sourceId" loading={loading} pagination={false} dataSource={rows}
      locale={{ emptyText: '尚无外部地址源' }} columns={[
        { title: '名称', dataIndex: 'sourceId' },
        { title: '对应地址组', key: 'group', render: (_, row) => (row.selected ?? row.available)?.groupId },
        { title: '地址', key: 'count', render: (_, row) => row.count ?? '—' },
        { title: '状态', key: 'state', render: (_, row) => !row.selected ? '未启用' : outdated(row) ? '有新版本' : '已启用' },
        ...(editable ? [{ title: '操作', key: 'actions', render: (_: unknown, row: Row) => <Space size={12}>
          {row.available && (!row.selected || outdated(row)) && <Button type="link" disabled={!!target} onClick={() => setTarget({ row, next: row.available })}>{row.selected ? '更新' : '启用'}</Button>}
          {row.selected && <Button type="link" danger disabled={!!target} onClick={() => setTarget({ row })}>停用</Button>}
        </Space> }] : []),
      ]} />
    <SyDrawerPresence>{target && <SourceChange scope={scope} current={current} target={target} resources={resources} onLocked={onLocked} onAccessLost={onAccessLost}
      onClose={changed => { onLocked(false); setTarget(undefined); if (changed) void load(); }} onSaved={() => { onLocked(false); setTarget(undefined); void load(); }} />}</SyDrawerPresence>
  </section>;
}

function SourceChange({ scope, current, target, resources, onLocked, onAccessLost, onSaved, onClose }: {
  scope: LibraryScope; current?: LibraryCurrent; target: Target; resources: ConsoleResource[];
  onLocked: (locked: boolean) => void; onAccessLost: (error: unknown) => void; onSaved: () => void; onClose: (changed: boolean) => void;
}) {
  const { row, next } = target;
  const change = useLibraryChange({ scope, initial: current, onSaved, onAccessLost });
  const close = () => onClose(change.baseline !== current || change.state === 'ack_unknown');
  const preview = () => void change.preview(library => ({ ...library,
    ruleSources: [...(library.ruleSources ?? []).filter(source => source.sourceId !== row.sourceId), ...(next ? [next] : [])] }));
  useEffect(() => { onLocked(change.locked); }, [change.locked]);
  useEffect(preview, []);
  const action = !next ? '停用' : row.selected ? '更新' : '启用';
  return <SyDrawer rootClassName="sy-drawer" width={620} open title={`${action}外部地址源`}
    onClose={change.locked ? undefined : close} closable={!change.locked} keyboard={!change.locked} maskClosable={!change.locked}
    footer={<LibraryChangeFooter change={change} submitLabel={`确认${action}`} onPreview={preview} onClose={close} onBack={close} />}>
    <div className="sy-binding-flow">
      <LibraryChangeNotice change={change} resources={resources} />
      {change.busy === 'preview' && !change.reviewed && <Spin />}
      {change.reviewed && <div className="sy-binding-confirm-main"><dl className="sy-detail-list">
        <div><dt>名称</dt><dd>{row.sourceId}</dd></div>
        <div><dt>对应地址组</dt><dd>{(next ?? row.selected)?.groupId}</dd></div>
        {next && row.count !== undefined && <div><dt>地址</dt><dd>{row.count} 条</dd></div>}
      </dl>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>仅保存对象库，正在使用的策略和网络连接不会改变。</span></div>
        <LibraryChangeDetails change={change} />
      </div>}
    </div>
  </SyDrawer>;
}
