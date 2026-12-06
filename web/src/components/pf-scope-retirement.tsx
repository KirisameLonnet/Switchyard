import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Form, Input, Select } from 'antd';
import { forwardRef, useEffect, useImperativeHandle, useRef, useState } from 'react';

import { ControlError, controlMessage } from '../api/control';
import type { components } from '../api/schema.gen';
import { InlineStateBanner, type SyStatus } from './clear-track';

type Preview = components['schemas']['switchyard.v1.PFScopeRetirementPreview'];
type Work = components['schemas']['switchyard.v1.PFScopeRetirementWork'];
type Request = components['schemas']['switchyard.v1.RetirePFScopeRequest'];
type Isolation = NonNullable<Request['isolation']>;
type Fields = { confirmation: string; method: NonNullable<Isolation['method']>; location: string; time: string; password: string };

/** 强制停用子流程阶段；外层抽屉据此渲染底栏唯一主按钮并决定锁定。 */
export type PFScopePhase = 'inactive' | 'configure' | 'confirm' | 'submitting' | 'ack_unknown' | 'done';
export type PFScopeRetirementHandle = { advance(): void; submit(): void; back(): void };

const methods: { value: Fields['method']; label: string }[] = [
  { value: 'PF_ISOLATION_METHOD_DISCONNECTED', label: '拔线' },
  { value: 'PF_ISOLATION_METHOD_POWERED_OFF', label: '关机' },
  { value: 'PF_ISOLATION_METHOD_VIRTUAL_NIC_REMOVED', label: '从虚拟化平台移除网卡' },
  { value: 'PF_ISOLATION_METHOD_OTHER', label: '其他' },
];

/** 对端清理状态的用户语言（agy T-3）。 */
export function peerCleanupView(state?: string): { status: SyStatus; title: string } {
  if (state === 'confirmed') return { status: 'confirmed', title: '对端路由器已完成转发清理' };
  if (state === 'protected') return { status: 'in_progress', title: '对端已停止转发，正在清理旧规则' };
  return { status: 'pending', title: '正在等待对端路由器停止转发' };
}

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

type Props = {
  preview: Preview; signal: AbortSignal; onChange: (work?: Work) => void; onSessionExpired: () => void;
  onPhaseChange: (phase: PFScopePhase) => void;
};

export const PFScopeRetirement = forwardRef<PFScopeRetirementHandle, Props>(function PFScopeRetirement(
  { preview, signal, onChange, onSessionExpired, onPhaseChange }, ref) {
  const [form] = Form.useForm<Fields>();
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState(0);
  const [draft, setDraft] = useState<Fields>();
  const [ackPending, setAckPending] = useState(false);
  const [problem, setProblem] = useState('');
  const started = useRef(false);
  const pending = useRef<Request>();
  const target = preview.preview;
  const work = preview.work;
  const canForm = !!target?.canRetire && !!target.planDigest && !!preview.confirmationName;
  const phase: PFScopePhase = work ? 'done' : !canForm ? 'inactive'
    : busy ? 'submitting' : ackPending ? 'ack_unknown' : step === 0 ? 'configure' : 'confirm';
  useEffect(() => { onPhaseChange(phase); }, [phase]);

  useImperativeHandle(ref, () => ({
    advance: () => {
      form.validateFields().then(values => { setDraft(values as Fields); setProblem(''); setStep(1); }).catch(() => {});
    },
    submit: () => { form.submit(); },
    back: () => { setStep(0); },
  }));

  if (work) {
    const peer = peerCleanupView(work.peerCleanupState);
    return <div className="sy-binding-flow">
      <InlineStateBanner status="stale" title="旧节点已停用，设备上的现有规则无法自动核对">
        该记录由管理员手动申报，系统无法验证旧设备是否已断网。
      </InlineStateBanner>
      <InlineStateBanner status={peer.status} title={peer.title} />
      {work.peerCleanupState !== 'confirmed' && <Button onClick={() => onChange()}>刷新状态</Button>}
    </div>;
  }
  if (!canForm) return null;

  async function submit(values: Fields) {
    if (started.current || signal.aborted) return;
    let input = pending.current;
    if (!input) {
      const isolatedAt = new Date(values.time);
      if (!Number.isFinite(isolatedAt.getTime()) || isolatedAt.getTime() > Date.now()) {
        form.setFields([{ name: 'time', errors: ['请输入已经发生的隔离时间。'] }]);
        return;
      }
      input = { retirement: { tenantId: target!.tenantId!, nodeId: target!.nodeId!, namespaceId: target!.namespaceId!,
        planDigest: target!.planDigest!, operationId: crypto.randomUUID() }, confirmationName: values.confirmation,
        isolation: { method: values.method, location: values.location.trim(), isolatedAt: isolatedAt.toISOString() } };
    }
    started.current = true;
    setBusy(true); setProblem(''); setAckPending(false);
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
        setStep(0);
        setProblem('引用或原生状态已变化，请重新检查。');
      } else if (error instanceof ControlError && error.status === 403) setProblem('密码验证失败或没有管理权限。');
      else if (pending.current) setAckPending(true);
      else setProblem(controlMessage(error));
    } finally {
      started.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  return <section className="sy-binding-flow">
    {step === 0 && <h3>强制停用失联 OPNsense 节点</h3>}
    {problem && <InlineStateBanner status="unknown" title={problem} />}
    <Form form={form} layout="vertical" onFinish={submit} disabled={busy}>
      {step === 0 ? <>
        <Form.Item name="confirmation" label="输入确认标识" extra={preview.confirmationName} rules={[
          { required: true, message: '请输入确认标识。' },
          { validator: (_rule, value) => value === preview.confirmationName ? Promise.resolve() : Promise.reject(new Error('确认标识不匹配。')) },
        ]}><Input autoComplete="off" /></Form.Item>
        <Form.Item name="method" label="旧设备的物理隔离方式" rules={[{ required: true, message: '请选择隔离方式。' }]}><Select options={methods} /></Form.Item>
        <Form.Item name="location" label="隔离位置" rules={[{ required: true, whitespace: true, message: '请输入隔离位置。' }]}><Input maxLength={180} /></Form.Item>
        <Form.Item name="time" label="隔离时间" rules={[
          { required: true, message: '请输入隔离时间。' },
          { validator: (_rule, value) => {
            const isolatedAt = new Date(value);
            return Number.isFinite(isolatedAt.getTime()) && isolatedAt.getTime() <= Date.now()
              ? Promise.resolve() : Promise.reject(new Error('请输入已经发生的隔离时间。'));
          } },
        ]}><Input type="datetime-local" /></Form.Item>
        <Form.Item name="password" label="当前密码" rules={[{ required: true, message: '请输入当前密码。' }]}><Input.Password autoComplete="current-password" /></Form.Item>
      </> : <>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>
          永久吊销后旧节点凭据无法恢复；若旧设备未真正断网隔离，可能造成路由冲突或流量黑洞。
        </span></div>
        {ackPending && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">
          网络可能中断，旧节点可能已停用。重新输入密码并点击「重试本次提交」会沿用原请求，不会重复操作。
        </InlineStateBanner>}
        <dl className="sy-detail-list">
          <div><dt>确认标识</dt><dd>{draft?.confirmation}</dd></div>
          <div><dt>隔离方式</dt><dd>{methods.find(item => item.value === draft?.method)?.label}</dd></div>
          <div><dt>隔离位置</dt><dd>{draft?.location}</dd></div>
          <div><dt>隔离时间</dt><dd>{draft?.time ? new Date(draft.time).toLocaleString('zh-CN') : draft?.time}</dd></div>
        </dl>
        {ackPending && <Form.Item name="password" label="当前密码" rules={[{ required: true, message: '重新输入密码以重试本次提交。' }]}><Input.Password autoComplete="current-password" /></Form.Item>}
      </>}
    </Form>
  </section>;
});