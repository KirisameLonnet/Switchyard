import { Alert, Button, Form, Input, Select, Space } from 'antd';
import { useRef, useState } from 'react';

import { ControlError, controlMessage } from '../api/control';
import type { components } from '../api/schema.gen';
import { HashChip, InlineStateBanner } from './clear-track';

type Preview = components['schemas']['switchyard.v1.PFScopeRetirementPreview'];
type Work = components['schemas']['switchyard.v1.PFScopeRetirementWork'];
type Request = components['schemas']['switchyard.v1.RetirePFScopeRequest'];
type Isolation = NonNullable<Request['isolation']>;
type Fields = { confirmation: string; method: NonNullable<Isolation['method']>; location: string; time: string; password: string };

const methods: { value: Fields['method']; label: string }[] = [
  { value: 'PF_ISOLATION_METHOD_DISCONNECTED', label: '拔线' },
  { value: 'PF_ISOLATION_METHOD_POWERED_OFF', label: '关机' },
  { value: 'PF_ISOLATION_METHOD_VIRTUAL_NIC_REMOVED', label: '从虚拟化平台移除网卡' },
  { value: 'PF_ISOLATION_METHOD_OTHER', label: '其他' },
];

async function post(path: string, signal: AbortSignal, body?: object) {
  const response = await fetch(path, { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
    headers: body ? { 'Content-Type': 'application/json' } : undefined,
    body: body ? JSON.stringify(body) : undefined, signal: AbortSignal.any([signal, AbortSignal.timeout(15000)]) });
  if (!response.ok) throw new ControlError(response.status);
  return response;
}

async function confirmPassword(password: string, signal: AbortSignal) {
  const start = await post('/self-service/retirement-step-up/start', signal);
  const flow = (await start.json()) as { flowId: string; csrfToken: string; challenge: string };
  if (!flow.flowId || !flow.csrfToken || !flow.challenge) throw new Error('Invalid password verification flow');
  const path = '/self-service/retirement-step-up/finish?' + new URLSearchParams({ flow: flow.flowId });
  await post(path, signal, { password, csrf_token: flow.csrfToken, challenge: flow.challenge });
}

export function PFScopeRetirement({ preview, signal, onChange, onSessionExpired }: {
  preview: Preview; signal: AbortSignal; onChange: (work?: Work) => void; onSessionExpired: () => void;
}) {
  const [form] = Form.useForm<Fields>();
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState('');
  const started = useRef(false);
  const pending = useRef<Request>();
  const target = preview.preview;
  const work = preview.work;
  if (work) return <div className="sy-binding-flow">
    <InlineStateBanner status="stale" title="节点凭据已吊销 · 原生状态未核实">操作者声明，未经独立核验。</InlineStateBanner>
    <InlineStateBanner status={work.peerCleanupState === 'confirmed' ? 'confirmed' : 'pending'}
      title={work.peerCleanupState === 'confirmed' ? '对端收尾已签名确认' : work.peerCleanupState === 'protected' ? '对端已阻断，等待撤下转发' : '等待对端阻断并撤下转发'} />
    <Space>{work.workId && <HashChip label="退役 Work" value={work.workId} />}
      {work.peerCleanupState !== 'confirmed' && <Button onClick={() => onChange()}>刷新状态</Button>}</Space>
  </div>;
  if (!target?.canRetire || !target.planDigest || !preview.confirmationName) return null;

  async function submit(values: Fields) {
    if (started.current || signal.aborted) return;
    const isolatedAt = new Date(values.time);
    if (!Number.isFinite(isolatedAt.getTime()) || isolatedAt.getTime() > Date.now()) {
      form.setFields([{ name: 'time', errors: ['请输入已经发生的隔离时间。'] }]);
      return;
    }
    const input = pending.current ?? { retirement: { tenantId: target!.tenantId!, nodeId: target!.nodeId!, namespaceId: target!.namespaceId!,
      planDigest: target!.planDigest!, operationId: crypto.randomUUID() }, confirmationName: values.confirmation,
      isolation: { method: values.method, location: values.location.trim(), isolatedAt: isolatedAt.toISOString() } };
    started.current = true;
    setBusy(true); setProblem('');
    const password = values.password;
    form.setFieldValue('password', undefined);
    try {
      await confirmPassword(password, signal);
      pending.current = input;
      const response = await post('/v1/node-enrollment:retirePFScope', signal, input);
      const reply = (await response.json()) as Work;
      if (!reply.workId || reply.result?.nodeId !== target!.nodeId || reply.result?.tenantId !== target!.tenantId ||
        reply.result?.namespaceId !== target!.namespaceId || reply.result?.state !== 'disabled') throw new Error('Invalid retirement result');
      if (!signal.aborted) onChange(reply);
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) onSessionExpired();
      else if (error instanceof ControlError && error.status === 409) {
        pending.current = undefined;
        setProblem('引用或原生状态已变化，请重新检查。');
      } else if (error instanceof ControlError && error.status === 403) setProblem('密码验证失败或没有管理权限。');
      else setProblem(pending.current ? '未收到退役确认。再次提交会重试同一操作。' : controlMessage(error));
    } finally {
      started.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return <section className="sy-binding-flow">
    <h3>退役失联 PF</h3>
    <Alert type="warning" showIcon message="此操作永久吊销旧节点凭据。隔离记录为操作者声明，未经独立核验。" />
    {problem && <InlineStateBanner status="unknown" title={problem} />}
    <Form form={form} layout="vertical" onFinish={submit} disabled={busy}>
      <Form.Item name="confirmation" label="确认作用域" extra={preview.confirmationName} rules={[
        { required: true, message: '请输入作用域。' },
        { validator: (_rule, value) => value === preview.confirmationName ? Promise.resolve() : Promise.reject(new Error('作用域不匹配。')) },
      ]}><Input autoComplete="off" /></Form.Item>
      <Form.Item name="method" label="旧设备的物理隔离方式" rules={[{ required: true }]}><Select options={methods} /></Form.Item>
      <Form.Item name="location" label="隔离位置" rules={[{ required: true, whitespace: true }]}><Input maxLength={180} /></Form.Item>
      <Form.Item name="time" label="隔离时间" rules={[{ required: true }]}><Input type="datetime-local" /></Form.Item>
      <Form.Item name="password" label="当前密码" rules={[{ required: true }]}><Input.Password autoComplete="current-password" /></Form.Item>
      <Button type="primary" danger htmlType="submit" loading={busy}>验证密码并退役</Button>
    </Form>
  </section>;
}
