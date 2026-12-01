import { useEffect, useState, type ReactNode } from 'react';
import { Alert, Form, Input, Modal, Spin } from 'antd';
import type { ConsoleDirectory } from '../api/console-directory';
import { controlMessage } from '../api/control';
import { AppShell, SwitchyardProvider } from './clear-track';
import '../pages/policies.css';

type Props = {
  page: 'subjects' | 'nodes' | 'policies' | 'installations';
  context?: string[];
  busy?: boolean;
  loggingOut?: boolean;
  onLogout: () => void;
  children: ReactNode;
  directory?: ConsoleDirectory;
};

export function ConsoleLayout({ context, busy, loggingOut, onLogout, children, directory }: Props) {
  const [jumpOpen, setJumpOpen] = useState(false);
  const [form] = Form.useForm<{ tenantId: string; resourceId: string; workId: string }>();
  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        form.setFieldsValue({ tenantId: context?.[0] ?? '', resourceId: '', workId: '' });
        setJumpOpen(true);
      }
    };
    window.addEventListener('keydown', handle);
    return () => window.removeEventListener('keydown', handle);
  }, [form, context?.[0]]);
  function openJump() {
    form.setFieldsValue({ tenantId: context?.[0] ?? '', resourceId: '', workId: '' });
    setJumpOpen(true);
  }
  return <SwitchyardProvider>
    <AppShell tenant={{ id: directory?.tenantId ?? context?.[0] ?? '', alias: directory?.tenants.find(t => t.tenantId === directory.tenantId)?.alias || directory?.tenantId || context?.[0] || '尚未选择租户' }}
      tenants={directory?.tenants.map(t => ({ id: t.tenantId, alias: t.alias || t.tenantId }))}
      onSwitchTenant={directory && !busy ? tenantId => location.assign(`${location.pathname}?${new URLSearchParams({ tenantId })}`) : undefined}
      scope={(context?.slice(1) ?? []).map(title => ({ title }))} user={{ name: '当前会话' }}
      onLogout={busy || loggingOut ? undefined : onLogout} onOpenJump={openJump}
      capabilities={{
        '/objects': { disabled: true, reason: '暂不可用：对象库页面尚未接入浏览器目录' },
        '/egresses': { disabled: true, reason: '暂不可用：稳定出口页面尚未接入浏览器目录' },
        '/audit': { disabled: true, reason: '暂不可用：审计页面尚未接入正式查询接口' },
        '/settings': { disabled: true, reason: '暂不可用：当前控制面尚未开放租户设置的浏览器管理接口' },
      }}>
      {directory?.loading ? <Spin tip="读取授权范围"><div style={{ minHeight: 160 }} /></Spin> : directory?.problem ?
        <Alert showIcon type="warning" message={controlMessage(directory.problem)} description="授权目录读取失败，请刷新页面重试。" /> : <>
          {directory && !directory.complete && <Alert className="policy-alert" showIcon type="warning" message="授权目录尚不完整，可见范围不代表全部资源。" />}
          {directory && !directory.tenantId && <Alert className="policy-alert" showIcon type="info" message="当前账户尚无可见授权范围。" />}
          {children}
        </>}
    </AppShell>
    <Modal title="按已知工作记录直达" open={jumpOpen} onCancel={() => setJumpOpen(false)} okText="打开工作记录"
      onOk={() => form.submit()} destroyOnClose>
      <Form form={form} layout="vertical" onFinish={fields => {
        location.assign(`/installations?${new URLSearchParams(fields)}`);
      }}>
        <Form.Item name="tenantId" label="租户 ID" rules={[{ required: true, whitespace: true, max: 1024 }]}><Input /></Form.Item>
        <Form.Item name="resourceId" label="资源 ID" rules={[{ required: true, whitespace: true, max: 1024 }]}><Input /></Form.Item>
        <Form.Item name="workId" label="工作 ID" rules={[{ required: true, pattern: /^work-[a-f0-9]{64}$/, message: '请输入完整的工作 ID。' }]}><Input /></Form.Item>
      </Form>
    </Modal>
  </SwitchyardProvider>;
}
