import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Form, Input, Space, Steps } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { components, paths } from '../api/schema.gen';
import type { ConsoleResource } from '../api/console-directory';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { InlineStateBanner } from './clear-track';
import { ObjectLibraryReferenceList } from './object-library-references';

type Metadata = components['schemas']['switchyard.v1.ObjectLibraryMetadata'];
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
}) });

function readName(data: Metadata | undefined, response: Response, tenantId: string, libraryId?: string) {
  if (!response.ok) throw new ControlError(response.status);
  if (!data?.libraryId || !data.resourceId || !data.name || data.tenantId !== tenantId || libraryId && libraryId !== data.libraryId) {
    throw new Error('Unexpected object library metadata');
  }
  return data;
}

export function ObjectLibraryName({ tenantId, libraryId, archive, resources, onClose, onAccessLost }: {
  tenantId: string; libraryId?: string; onClose: (saved?: Metadata) => void; onAccessLost: (error: ControlError) => void;
  archive?: boolean; resources: ConsoleResource[];
}) {
  const [name, setName] = useState('');
  const [before, setBefore] = useState<Metadata>();
  const [change, setChange] = useState<{ name: string; operationId: string }>();
  const [loading, setLoading] = useState(!!libraryId);
  const [busy, setBusy] = useState(false);
  const [unknown, setUnknown] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [reason, setReason] = useState<unknown>();
  const [referenceRefresh, setReferenceRefresh] = useState(0);
  const lifetime = useRef<AbortController>();
  const pending = useRef(false);

  function fail(error: unknown) {
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
    else setProblem(error);
  }
  useEffect(() => {
    const abort = new AbortController();
    lifetime.current = abort;
    if (libraryId) void client.GET('/v1/object-library/metadata', { params: { query: { tenantId, libraryId } }, signal: abort.signal }).then(result => {
      const data = readName(result.data, result.response, tenantId, libraryId);
      if (!abort.signal.aborted) {
        setBefore(data); setName(data.name!);
      }
    }).catch(error => { if (!abort.signal.aborted) fail(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    return () => abort.abort();
  }, [tenantId, libraryId, archive]);

  async function save() {
    const signal = lifetime.current?.signal;
    if (!signal || !change || pending.current) return;
    pending.current = true; setBusy(true); setProblem(undefined); setReason(undefined);
    try {
      const result: { data?: Metadata; response: Response; error?: unknown } = archive && libraryId ? await client.POST('/v1/object-library:archive', {
        body: { tenantId, libraryId, operationId: change.operationId, expectedMetadataRevision: before?.metadataRevision ?? '0' }, signal,
      }) : libraryId ? await client.POST('/v1/object-library:rename', {
        body: { tenantId, libraryId, ...change, expectedMetadataRevision: before?.metadataRevision ?? '0' }, signal,
      }) : await client.POST('/v1/object-libraries', { body: { tenantId, ...change }, signal });
      if (!signal.aborted && result.response.status === 409 && typeof result.error === 'object' && result.error && 'reason' in result.error) {
        setReason(result.error.reason);
        if (result.error.reason === 'OBJECT_LIBRARY_IN_USE') setReferenceRefresh(value => value + 1);
      }
      const data = readName(result.data, result.response, tenantId, libraryId);
      if (archive && !data.archived) throw new Error('Unexpected object library archive state');
      if (!signal.aborted) onClose(data);
    } catch (error) {
      if (signal.aborted) return;
      fail(error);
      setUnknown(!(error instanceof ControlError) || error.status >= 500);
    } finally { pending.current = false; if (!signal.aborted) setBusy(false); }
  }

  const blocked = reason === 'OBJECT_LIBRARY_IN_USE';
  const stale = problem instanceof ControlError && problem.status === 409 && !blocked;
  const valid = !!name.trim() && name.trim() !== before?.name && new TextEncoder().encode(name.trim()).length <= 240;
  return <SyDrawer rootClassName="sy-drawer" width={archive ? 540 : 520} open title={archive ? '归档对象库' : libraryId ? '重命名对象库' : '新建对象库'}
    onClose={busy || unknown ? undefined : () => onClose()} closable={!busy && !unknown} keyboard={!busy && !unknown} maskClosable={!busy && !unknown}
    footer={<div className="sy-binding-footer"><Space>
      {unknown ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => onClose()} okText="放弃并关闭" cancelText="继续核对">
        <Button disabled={busy}>放弃并关闭</Button>
      </Popconfirm> : <Button disabled={busy} onClick={change && !stale ? () => { setChange(undefined); setProblem(undefined); } : () => onClose()}>
        {change && !stale ? '返回修改' : '关闭'}
      </Button>}
      <Button type="primary" danger={!!archive} loading={busy} disabled={loading || !!libraryId && !before || (!change && !valid && !archive) || stale}
        onClick={() => { if (change) void save(); else setChange({ name: archive ? before?.name ?? name.trim() : name.trim(), operationId: crypto.randomUUID() }); }}>
        {unknown ? '重试本次提交' : archive ? change ? '确认归档' : '下一步' : change ? libraryId ? '保存名称' : '创建对象库' : '下一步'}
      </Button>
    </Space></div>}>
    <div className="sy-binding-flow">
      <Steps size="small" current={change ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
      {blocked ? <InlineStateBanner status="unsupported" title="仍有策略或设备正在引用此对象库，请先移除引用后再归档。" /> : problem !== undefined && <InlineStateBanner status={unknown ? 'ack_unknown' : stale ? 'stale' : 'unknown'}
        title={unknown ? '未收到服务器确认' : stale ? '对象库已更新，请关闭并刷新后重试。' : controlMessage(problem)}>
        {unknown && ACK_UNKNOWN_MESSAGE}
      </InlineStateBanner>}
      {archive ? before && <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>{change
        ? `归档后将从对象库列表隐藏「${before.name}」，其分组和外部规则源将无法再被新策略选用。历史版本与审计记录仍可查询，设备当前配置保持原样。`
        : `请确认是否归档「${before.name}」。归档后，该对象库将无法再用于新策略。`}</span></div> : change ? <dl className="sy-detail-list">
        {before && <div><dt>当前名称</dt><dd>{before.name}</dd></div>}
        <div><dt>{before ? '修改后' : '对象库名称'}</dt><dd>{change.name}</dd></div>
      </dl> : <Form layout="vertical"><Form.Item label="对象库名称" htmlFor="object-library-name">
        <Input id="object-library-name" value={name} disabled={loading} maxLength={128} onChange={event => setName(event.target.value)} />
      </Form.Item></Form>}
      {archive && libraryId && <ObjectLibraryReferenceList tenantId={tenantId} libraryId={libraryId} resources={resources}
        refreshKey={referenceRefresh} onAccessLost={onAccessLost} />}
    </div>
  </SyDrawer>;
}
