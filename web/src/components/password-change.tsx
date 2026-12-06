import { SyDrawer, SyStepPanels } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Form, Input, Space, Steps } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { InlineStateBanner } from './clear-track';

const settingsPath = '/self-service/settings';
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
type Flow = { id: string; csrf: string };
type OryFlow = { id?: string; type?: string; state?: string; ui?: { action?: string; nodes?: { attributes?: { name?: string; value?: unknown } }[] } };

export function validateNewPassword(value: string | undefined) {
  if (!value) return Promise.reject(new Error('请输入新密码。'));
  const length = new TextEncoder().encode(value).length;
  if (length < 12) return Promise.reject(new Error('密码太短，请再输入几位。'));
  if (length > 72) return Promise.reject(new Error('密码太长，请缩短后再试。'));
  return Promise.resolve();
}

async function settingsFetch(path: string, signal: AbortSignal, init?: RequestInit) {
  return fetch(path, {
    ...init, headers: { Accept: 'application/json', ...init?.headers },
    cache: 'no-store', credentials: 'same-origin', redirect: 'error',
    signal: AbortSignal.any([signal, AbortSignal.timeout(12000)]),
  });
}

export function PasswordChange({ onClose }: { onClose: () => void }) {
  const [form] = Form.useForm<{ password: string; repeated: string }>();
  const [flow, setFlow] = useState<Flow>();
  const [step, setStep] = useState<'configure' | 'confirm' | 'recover'>('configure');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const abort = useRef<AbortController>();
  useEffect(() => {
    const controller = new AbortController();
    abort.current = controller;
    void start(controller.signal);
    return () => controller.abort();
  }, []);

  async function start(signal: AbortSignal) {
    try {
      const response = await settingsFetch(settingsPath + '/browser', signal);
      if (response.status === 401 || response.status === 403) {
        location.replace('/login');
        return;
      }
      if (!response.ok) throw new Error('settings flow unavailable');
      const value: OryFlow = await response.json();
      const csrf = value.ui?.nodes?.find(node => node.attributes?.name === 'csrf_token')?.attributes?.value;
      if (!value.id || !uuid.test(value.id) || value.type !== 'browser' || value.state !== 'show_form' ||
          value.ui?.action !== `${location.origin}${settingsPath}?flow=${value.id}` || typeof csrf !== 'string' || !csrf) {
        throw new Error('invalid settings flow');
      }
      if (!signal.aborted) setFlow({ id: value.id, csrf });
    } catch {
      if (!signal.aborted) setError('暂时无法打开改密表单，请关闭后重试。');
    }
  }

  async function submit() {
    if (busy || !flow || !abort.current) return;
    const signal = abort.current.signal;
    setBusy(true);
    setError('');
    const recovering = step === 'recover';
    try {
      const body = recovering ? undefined : JSON.stringify({ method: 'password', csrf_token: flow.csrf, password: form.getFieldValue('password') });
      const endpoint = recovering ? settingsPath + '/recover' : settingsPath;
      const response = await settingsFetch(`${endpoint}?flow=${flow.id}`, signal, {
        method: 'POST', ...(body ? { headers: { 'Content-Type': 'application/json' }, body } : {}),
      });
      if (signal.aborted) return;
      if (response.status === 204 || response.status === 401 || response.status === 403) {
        form.resetFields();
        location.replace('/login');
      } else if (response.status === 400 && !recovering) {
        setStep('configure');
        setError('无法使用这个密码，请修改后再试。');
      } else {
        form.resetFields();
        setStep('recover');
      }
    } catch {
      if (!signal.aborted) {
        form.resetFields();
        setStep('recover');
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const close = () => { form.resetFields(); onClose(); };
  const canClose = !busy && step !== 'recover';
  return <SyDrawer rootClassName="sy-drawer" title="修改密码" width={520} open onClose={canClose ? close : undefined} closable={canClose} maskClosable={canClose} keyboard={canClose}
    footer={<div className="sy-binding-footer"><Space>
      {step === 'recover' ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={close} okText="放弃并关闭" cancelText="继续核对">
        <Button disabled={busy}>放弃并关闭</Button>
      </Popconfirm> : <Button disabled={busy} onClick={step === 'confirm' ? () => setStep('configure') : close}>{step === 'confirm' ? '返回修改' : '取消'}</Button>}
      <Button type="primary" disabled={!flow} loading={busy} onClick={() => {
        if (step === 'configure') void form.validateFields().then(() => { setError(''); setStep('confirm'); }).catch(() => {});
        else void submit();
      }}>{step === 'configure' ? '下一步' : step === 'confirm' ? '确认修改' : '核对修改结果'}</Button>
    </Space></div>}>
    <div className="sy-binding-flow">
      <Steps size="small" current={step === 'configure' ? 0 : 1} items={[{ title: '配置' }, { title: '确认变更' }]} />
      {error && <InlineStateBanner status="unknown" title={error} />}
      {!flow && !error && <span role="status">正在准备改密表单…</span>}
      <SyStepPanels reviewing={step !== 'configure'} configuration={<>{flow && <div><Form form={form} layout="vertical" requiredMark={false}>
        <Form.Item name="password" label="新密码" rules={[{ validator: (_, value) => validateNewPassword(value) }]}>
          <Input.Password autoComplete="new-password" maxLength={72} />
        </Form.Item>
        <Form.Item name="repeated" label="确认新密码" dependencies={['password']} rules={[{ required: true, message: '请再次输入新密码' },
          { validator: (_, value) => !value || value === form.getFieldValue('password') ? Promise.resolve() : Promise.reject(new Error('两次输入的密码不一致。')) }]}>
          <Input.Password autoComplete="new-password" maxLength={72} />
        </Form.Item>
      </Form></div>}
      </>} confirmation={<>{step === 'confirm' && <div className="sy-governance-review"><h3>确认修改密码</h3><p>密码修改后，你需要在所有设备上重新登录。</p></div>}
      {step === 'recover' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">{ACK_UNKNOWN_MESSAGE}</InlineStateBanner>}</>} />
    </div>
  </SyDrawer>;
}
