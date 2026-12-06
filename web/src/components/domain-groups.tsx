import { SyDrawer, SyDrawerPresence, SyStepPanels, syMotionTable } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Form, Input, Select, Space, Steps, Table } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import { ControlError, controlMessage } from '../api/control';
import { domainGroupKey, readDomainGroups, readDomainSources, saveDomainGroup, type DomainGroup, type DomainGroupReference, type DomainGroupRequest, type DomainGroupSummary } from '../api/domain-groups';
import type { components } from '../api/schema.gen';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { HashChip, InlineStateBanner } from './clear-track';

type Snapshot = components['schemas']['switchyard.v1.DnsRuleSourceSnapshot'];
type Fields = { name: string; included?: string; excluded?: string; sources?: string[] };
type SourceReference = NonNullable<DomainGroupRequest['sources']>[number];
const sourceKey = (source: SourceReference) => JSON.stringify([source.sourceId, source.generation, source.sha256]);
const toLines = (group: DomainGroup | undefined, excluded: boolean) => (group?.patterns ?? [])
  .filter(pattern => !!pattern.excluded === excluded)
  .map(pattern => (pattern.kind === 'suffix' ? '*.' : '') + pattern.name).join('\n');
function patterns(text: string | undefined, excluded: boolean) {
  return (text ?? '').split(/[\n,]+/).map(line => line.trim()).filter(Boolean).map(line => {
    const suffix = line.startsWith('*.');
    return { kind: suffix ? 'suffix' : 'exact', name: suffix ? line.slice(2) : line, excluded };
  });
}

export function DomainGroups({ tenantId, libraryId, editable, onSessionExpired }: {
  tenantId: string; libraryId: string; editable: boolean; onSessionExpired: () => void;
}) {
  const scope = { tenantId, libraryId };
  const lifetime = useRef<AbortController>();
  const [rows, setRows] = useState<DomainGroupSummary[]>([]);
  const [sources, setSources] = useState<Snapshot>();
  const [editor, setEditor] = useState<{ current?: DomainGroup }>();
  const [pending, setPending] = useState<DomainGroupRequest>();
  const [retry, setRetry] = useState(false);
  const [busy, setBusy] = useState(false);
  const [loading, setLoading] = useState(true);
  const [problem, setProblem] = useState<unknown>();
  const [form] = Form.useForm<Fields>();
  const current = editor?.current;
  const sourceOptions = new Map<string, { reference: SourceReference; label: string }>();
  for (const source of sources?.sources ?? []) {
    if (source.sourceId && source.sha256 && sources?.generation) {
      const reference = { sourceId: source.sourceId, sha256: source.sha256, generation: sources.generation };
      sourceOptions.set(sourceKey(reference), { reference, label: source.sourceId });
    }
  }
  for (const source of current?.sources ?? []) {
    const key = sourceKey(source);
    if (!sourceOptions.has(key)) sourceOptions.set(key, { reference: source, label: source.sourceId + '（已选版本）' });
  }
  const unavailable = problem instanceof ControlError && [403, 404].includes(problem.status);

  function fail(error: unknown) {
    if (error instanceof ControlError && error.status === 401) onSessionExpired();
    else setProblem(error);
  }
  async function load(signal: AbortSignal) {
    setLoading(true); setProblem(undefined);
    try {
      const [catalog, snapshot] = await Promise.all([
        readDomainGroups(scope, signal),
        readDomainSources(scope, signal).catch(error => {
          if (error instanceof ControlError && [403, 404].includes(error.status)) return undefined;
          throw error;
        }),
      ]);
      if (!signal.aborted) { setRows(catalog.items ?? []); setSources(snapshot); }
    } catch (error) { if (!signal.aborted) { setRows([]); fail(error); } }
    finally { if (!signal.aborted) setLoading(false); }
  }
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load(controller.signal);
    return () => controller.abort();
  }, [tenantId, libraryId]);

  async function open(ref?: DomainGroupReference) {
    const signal = lifetime.current?.signal;
    if (!signal || busy || loading) return;
    setProblem(undefined);
    if (!ref) { setEditor({}); return; }
    setBusy(true);
    try {
      const { detail } = await readDomainGroups(scope, signal, ref);
      if (!signal.aborted && detail) setEditor({ current: detail });
    } catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setBusy(false); }
  }

  function close() {
    setEditor(undefined); setPending(undefined); setProblem(undefined); setRetry(false);
  }
  async function propose() {
    const value = await form.validateFields().catch(() => undefined);
    if (!value) return;
    const content = [...patterns(value.included, false), ...patterns(value.excluded, true)];
    const pinned = (value.sources ?? []).flatMap(key => {
      const option = sourceOptions.get(key);
      return option ? [option.reference] : [];
    });
    if (!content.some(pattern => !pattern.excluded) && !pinned.length) {
      form.setFields([{ name: 'included', errors: ['请添加至少一个域名或选择规则源'] }]); return;
    }
    const ref = current?.summary?.reference;
    setProblem(undefined);
    setPending({ ...scope, groupId: ref?.groupId, expectedRevision: ref?.revision ?? '0', name: value.name.trim(),
      operationId: crypto.randomUUID(), patterns: content, sources: pinned });
  }

  async function commit() {
    const signal = lifetime.current?.signal;
    if (!signal || !pending || !editable || busy) return;
    setBusy(true); setProblem(undefined);
    try {
      await saveDomainGroup(pending, signal);
      if (!signal.aborted) { close(); await load(signal); }
    } catch (error) {
      if (signal.aborted) return;
      if (!(error instanceof ControlError) || error.status >= 500) setRetry(true);
      else if (error.status === 409) setRetry(false);
      fail(error);
    } finally { if (!signal.aborted) setBusy(false); }
  }

  const banner = problem !== undefined && <InlineStateBanner status={retry ? 'ack_unknown' : 'unknown'}
    title={retry ? '未收到服务器确认' : problem instanceof ControlError && problem.status === 409 ?
      '此域名组已更新，请刷新后查看最新版本。' : controlMessage(problem)}>
    {retry && ACK_UNKNOWN_MESSAGE}
  </InlineStateBanner>;
  return <section className="sy-surface sy-install-detail" aria-label="域名组">
    <div className="sy-members-toolbar"><h2>域名组</h2><Space>
      <Button disabled={loading || busy || !!editor} onClick={() => lifetime.current && void load(lifetime.current.signal)}>刷新</Button>
      {editable && !unavailable && <Button type="primary" disabled={loading || busy || !!editor} onClick={() => void open()}>新建域名组</Button>}
    </Space></div>
    {!editor && banner}
    <Table<DomainGroupSummary> components={syMotionTable} className="sy-table" size="small" rowKey={row => domainGroupKey(row.reference!)}
      loading={loading} pagination={false} locale={{ emptyText: '尚未保存域名组' }} dataSource={rows} columns={[
        { title: '名称', dataIndex: 'name' }, { title: '版本', render: (_, row) => row.reference?.revision },
        { title: '域名', render: (_, row) => row.included ?? 0 }, { title: '例外', render: (_, row) => row.excluded ?? 0 },
        { title: '操作', render: (_, row) => <Button type="link" disabled={busy || !!editor} onClick={() => void open(row.reference)}>{editable ? '编辑' : '查看'}</Button> },
      ]} />
    <SyDrawerPresence>{editor && <SyDrawer rootClassName="sy-drawer" width={620} open title={current ? editable ? '编辑域名组' : '查看域名组' : '新建域名组'}
      onClose={busy || retry ? undefined : close} closable={!busy && !retry} keyboard={!busy && !retry} maskClosable={!busy && !retry}
      footer={<div className="sy-binding-footer"><Space>
        {retry ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => { close(); if (lifetime.current) void load(lifetime.current.signal); }}
          okText="放弃并关闭" cancelText="继续核对"><Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
          <Button disabled={busy} onClick={pending ? () => { setPending(undefined); setProblem(undefined); } : close}>
            {pending ? '返回修改' : editable ? '取消' : '关闭'}</Button>}
        {editable && <Button type="primary" loading={busy} onClick={() => void (pending ? commit() : propose())}>
          {retry ? '重试本次保存' : pending ? '保存新版本' : '下一步'}</Button>}
      </Space></div>}>
      <div className="sy-binding-flow">
        {editable && <Steps current={pending ? 1 : 0} size="small" items={[{ title: '配置' }, { title: '确认变更' }]} />}
        {banner}
        <SyStepPanels reviewing={!!pending} configuration={<div><Form layout="vertical" form={form} preserve={false} requiredMark={false} disabled={!editable || busy}
          initialValues={{ name: current?.summary?.name, included: toLines(current, false), excluded: toLines(current, true), sources: current?.sources?.map(sourceKey) }}>
          <Form.Item name="name" label="域名组名称" rules={[{ required: true, whitespace: true, message: '请输入名称' }]}><Input maxLength={100} /></Form.Item>
          <Form.Item name="included" label="域名" extra="每行一项。example.com 只匹配该域名，*.example.com 匹配该域名及其子域名。"><Input.TextArea rows={4} /></Form.Item>
          <Form.Item name="excluded" label="排除域名"><Input.TextArea rows={3} /></Form.Item>
          <Form.Item name="sources" label="外部规则源"><Select mode="multiple" maxTagCount="responsive" placeholder="选择已经导入的规则源"
            options={[...sourceOptions].map(([value, option]) => ({ value, label: option.label }))} optionFilterProp="label" />
          </Form.Item>
        </Form></div>}
        confirmation={pending && <div className="sy-binding-confirm-main"><dl className="sy-detail-list">
          <div><dt>域名组</dt><dd>{pending.name}</dd></div>
          <div><dt>域名</dt><dd>{pending.patterns?.filter(pattern => !pattern.excluded).length ?? 0} 项</dd></div>
          <div><dt>例外</dt><dd>{pending.patterns?.filter(pattern => pattern.excluded).length ?? 0} 项</dd></div>
          <div><dt>外部规则源</dt><dd>{pending.sources?.map(source => source.sourceId).join('、') || '—'}</dd></div>
        </dl><div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>新版本可在策略规则中选用。</span></div></div>} />
        {!!current?.summary?.reference && <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情',
          children: <HashChip label="版本摘要" value={current.summary.reference.sha256} /> }]} />}
      </div>
    </SyDrawer>}</SyDrawerPresence>
  </section>;
}
