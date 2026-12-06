import { SyDrawer, SyDrawerPresence, SyStepSlide, syMotionTable } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Form, Input, Radio, Select, Space, Steps, Table } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import { dnsRuleFileSizeError } from '../api/local-validation';
import type { components, paths } from '../api/schema.gen';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { HashChip, InlineStateBanner } from './clear-track';

type Schema = components['schemas'];
type Snapshot = Schema['switchyard.v1.DnsRuleSourceSnapshot'];
type Source = Schema['switchyard.v1.DnsRuleSourceSummary'];
type Preview = Schema['switchyard.v1.DnsRuleSourcePreview'];
type Fields = { sourceId: string; upstreamVersion: string; format: string; url?: string };
const formats = [
  { label: '域名列表', value: 'domain-list.v1' },
  { label: 'mosdns 域名列表', value: 'mosdns-domain-list.v1' },
];
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(22000)]),
}) });

function ensureOK(response: Response, error?: unknown) {
  if (!response.ok) throw Object.assign(new ControlError(response.status), {
    reason: error && typeof error === 'object' && 'reason' in error ? error.reason : undefined,
  });
}

async function fileBase64(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = '';
  for (let start = 0; start < bytes.length; start += 16384) binary += String.fromCharCode(...bytes.subarray(start, start + 16384));
  return btoa(binary);
}

export function DNSRuleSources({ tenantId, libraryId, editable, onAccessLost }: {
  tenantId: string; libraryId: string; editable: boolean; onAccessLost: (problem: ControlError) => void;
}) {
  const [snapshot, setSnapshot] = useState<Snapshot>();
  const [problem, setProblem] = useState<unknown>();
  const [changeProblem, setChangeProblem] = useState<unknown>();
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [drawer, setDrawer] = useState<{ existing?: Source }>();
  const [preview, setPreview] = useState<Preview>();
  const [retry, setRetry] = useState(false);
  const [sourceMode, setSourceMode] = useState<'upload' | 'url'>('upload');
  const [file, setFile] = useState<File>();
  const [form] = Form.useForm<Fields>();
  const lifetime = useRef<AbortController>();
  const writing = useRef(false);
  const sourceScope = { tenantId, libraryId };

  async function load(signal: AbortSignal) {
    setLoading(true); setProblem(undefined);
    try {
      const result = await client.GET('/v1/object-library/dns-sources', { params: { query: sourceScope }, signal });
      ensureOK(result.response, result.error);
      if (!result.data) throw new Error('Missing DNS source catalog');
      if (!signal.aborted) setSnapshot(result.data);
    } catch (error) {
      if (signal.aborted) return;
      setSnapshot(undefined); setProblem(error);
      if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
    } finally { if (!signal.aborted) setLoading(false); }
  }
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load(controller.signal);
    return () => controller.abort();
  }, [tenantId, libraryId]);

  function close() {
    setDrawer(undefined); setPreview(undefined); setChangeProblem(undefined); setRetry(false); setFile(undefined);
  }
  function open(existing?: Source) {
    setDrawer({ existing }); setSourceMode('upload'); setChangeProblem(undefined);
  }
  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !snapshot || !editable || writing.current) return;
    writing.current = true; setBusy(true); setChangeProblem(undefined);
    try {
      if (preview) {
        if (!preview.previewToken) return;
        const result = await client.POST('/v1/object-library/dns-sources:save', { body: {
          ...sourceScope, expectedGeneration: preview.baseGeneration ?? '0', previewToken: preview.previewToken,
        }, signal });
        ensureOK(result.response, result.error);
        if (!result.data?.generation) throw new Error('Missing saved DNS sources');
        if (!signal.aborted) { setSnapshot(result.data); close(); }
      } else {
        const fields = await form.validateFields().catch(() => undefined);
        if (!fields || sourceMode === 'upload' && !file) return;
        const result = await client.POST('/v1/object-library/dns-sources:preview', { body: {
          ...sourceScope, expectedGeneration: snapshot.generation ?? '0', sourceId: fields.sourceId.trim(),
          upstreamVersion: fields.upstreamVersion.trim(), format: fields.format,
          ...(sourceMode === 'url' ? { url: fields.url?.trim() } : { upload: await fileBase64(file!) }),
        }, signal });
        ensureOK(result.response, result.error);
        if (!result.data?.previewToken || !result.data.after) throw new Error('Invalid DNS source preview');
        if (!signal.aborted) setPreview(result.data);
      }
    } catch (error) {
      if (signal.aborted) return;
      setChangeProblem(error);
      if (error instanceof ControlError && [401, 403, 404].includes(error.status) && !('reason' in error && error.reason === 'DNS_SOURCE_PREVIEW_MISSING')) {
        close(); setSnapshot(undefined); onAccessLost(error);
      } else if (error instanceof ControlError && error.status === 409) {
        setPreview(undefined); setRetry(false); await load(signal);
      } else if (preview && (!(error instanceof ControlError) || error.status >= 500)) setRetry(true);
    } finally { writing.current = false; if (!signal.aborted) setBusy(false); }
  }

  return <section className="sy-surface sy-install-detail" aria-label="外部规则源">
    <div className="sy-members-toolbar"><h2>外部规则源</h2><Space>
      <Button disabled={loading || !!drawer} onClick={() => lifetime.current && void load(lifetime.current.signal)}>刷新</Button>
      {editable && snapshot && <Button type="primary" disabled={loading || !!drawer} onClick={() => open()}>导入规则源</Button>}
    </Space></div>
    {problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
    <Table<Source> components={syMotionTable} className="sy-table" rowKey={row => row.sourceId!} size="small" pagination={false} loading={loading} dataSource={snapshot?.sources || []}
      locale={{ emptyText: '尚未导入规则源' }} columns={[
        { title: '名称', dataIndex: 'sourceId' },
        { title: '格式', key: 'format', render: (_, row) => formats.find(format => format.value === row.format)?.label ?? '域名列表' },
        { title: '上游版本', dataIndex: 'upstreamVersion' },
        { title: '域名', key: 'count', render: (_, row) => row.included ?? 0 },
        { title: '例外', key: 'excluded', render: (_, row) => row.excluded ?? 0 },
        { title: '操作', key: 'edit', render: (_, row) => editable && <Button type="link" disabled={!!drawer} onClick={() => open(row)}>更新</Button> },
      ]} />
    <SyDrawerPresence>{drawer && <SyDrawer rootClassName="sy-drawer" open width={620} title={drawer.existing ? '更新规则源' : '导入规则源'}
      onClose={busy || retry ? undefined : close} closable={!busy && !retry} keyboard={!busy && !retry} maskClosable={!busy && !retry}
      footer={<div className="sy-binding-footer"><Space>
        {retry ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => {
          close(); if (lifetime.current) void load(lifetime.current.signal);
        }} okText="放弃并关闭" cancelText="继续核对"><Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
          <Button disabled={busy} onClick={preview ? () => { setPreview(undefined); setChangeProblem(undefined); } : close}>{preview ? '返回修改' : '取消'}</Button>}
        <Button type="primary" loading={busy} disabled={!preview && (!snapshot || loading || sourceMode === 'upload' && !file)}
          onClick={() => void submit()}>{retry ? '重试本次保存' : preview ? '保存新版本' : '预览差异'}</Button>
      </Space></div>}>
      <div className="sy-binding-flow">
        <Steps current={preview ? 1 : 0} size="small" items={[{ title: '配置' }, { title: '确认变更' }]} />
        {changeProblem !== undefined && <InlineStateBanner status={retry ? 'ack_unknown' : 'unknown'} title={retry ? '未收到服务器确认' :
          changeProblem instanceof ControlError && changeProblem.status === 409 ? '规则源已更新，请重新预览。' :
          !(changeProblem instanceof ControlError) && changeProblem instanceof Error ? changeProblem.message : controlMessage(changeProblem)}>
          {retry && ACK_UNKNOWN_MESSAGE}
        </InlineStateBanner>}
        <SyStepSlide step={preview ? 'review' : 'config'} index={Number(!!preview)}>{preview ? <>
          <dl className="sy-detail-list">
            <div><dt>名称</dt><dd>{preview.after?.sourceId}</dd></div>
            <div><dt>版本</dt><dd>{preview.before?.upstreamVersion ? `${preview.before.upstreamVersion} → ` : ''}{preview.after?.upstreamVersion}</dd></div>
            <div><dt>差异</dt><dd>新增 {preview.added ?? 0} 项 · 移除 {preview.removed ?? 0} 项</dd></div>
          </dl>
          {([{ key: 'added', title: '新增示例', items: preview.addedExamples }, { key: 'removed', title: '移除示例', items: preview.removedExamples }])
            .filter(group => group.items?.length).map(group => <section key={group.key}><h3>{group.title}</h3>
              <ul>{group.items!.map(item => <li key={`${item.kind}/${item.name}/${item.excluded}`}>{item.name}{item.excluded ? ' · 例外' : ''}</li>)}</ul>
            </section>)}
          <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>保存新版本后，设备继续使用已应用的规则。</span></div>
          <Collapse className="sy-technical" items={[{ key: 'technical', label: '技术详情',
            children: <HashChip label="更新内容摘要" value={preview.after?.sha256 ?? ''} /> }]} />
        </> : <Form form={form} layout="vertical" initialValues={{ sourceId: drawer.existing?.sourceId ?? '', format: drawer.existing?.format ?? formats[0].value }}>
          <Form.Item name="sourceId" label="规则源名称" rules={[{ required: true, whitespace: true, message: '请输入规则源名称' }]}>
            <Input disabled={!!drawer.existing || busy} maxLength={128} placeholder="例如：常用域名列表" />
          </Form.Item>
          <Form.Item name="format" label="文件格式" rules={[{ required: true, message: '请选择文件格式' }]}><Select options={formats} disabled={busy} placeholder="选择文件格式" /></Form.Item>
          <Form.Item name="upstreamVersion" label="上游版本" rules={[{ required: true, whitespace: true, message: '请填写上游版本号（如发布日期）' }]}><Input maxLength={128} disabled={busy} placeholder="例如：2026-12-01" /></Form.Item>
          {snapshot?.httpsImportAvailable && <Form.Item label="导入方式">
            <Radio.Group value={sourceMode} disabled={busy} onChange={event => setSourceMode(event.target.value)} options={[
              { value: 'upload', label: '上传文件' }, { value: 'url', label: 'HTTPS 地址' },
            ]} />
          </Form.Item>}
          {sourceMode === 'url' ? <Form.Item name="url" label="HTTPS 地址" rules={[{ required: true, type: 'url', message: '请输入以 https:// 开头的有效地址' }]}>
            <Input type="url" disabled={busy} placeholder="请输入 https:// 开头的地址" />
          </Form.Item> : <Form.Item label="规则文件" extra="支持 .txt、.list、.gz 格式，文件大小不超过 1 MB（1024 KB）。">
            <Input type="file" accept=".txt,.list,.gz,text/plain,application/gzip" disabled={busy}
              onChange={event => {
                const selected = event.target.files?.[0];
                if (selected) {
                  const sizeError = dnsRuleFileSizeError(selected.size);
                  if (sizeError) {
                    event.target.value = '';
                    setFile(undefined); setChangeProblem(new Error('规则文件超过 1 MB（1024 KB）上限，请压缩（支持 .gz）或精简后重新选择。'));
                    return;
                  }
                }
                setFile(selected);
                setChangeProblem(undefined);
                if (!form.getFieldValue('upstreamVersion') && selected) form.setFieldValue('upstreamVersion', selected.name);
              }} />
            {file && <span>{file.name}</span>}
          </Form.Item>}
        </Form>}</SyStepSlide>
      </div>
    </SyDrawer>}</SyDrawerPresence>
  </section>;
}
