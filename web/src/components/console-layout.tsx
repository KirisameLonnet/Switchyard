import { useEffect, useState, type ReactNode } from 'react';
import { Form, Input, Modal } from 'antd';
import { AppShell, SwitchyardProvider } from './clear-track';
import '../pages/policies.css';

type Props = {
  page: 'subjects' | 'nodes' | 'policies' | 'installations';
  context?: string[];
  busy?: boolean;
  loggingOut?: boolean;
  onLogout: () => void;
  children: ReactNode;
};

export function ConsoleLayout({ context, busy, loggingOut, onLogout, children }: Props) {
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
    <AppShell tenant={{ id: context?.[0] ?? '', alias: context?.[0] ?? '尚未选择租户' }}
      scope={(context?.slice(1) ?? []).map(title => ({ title }))} user={{ name: '当前会话' }}
      onLogout={busy || loggingOut ? undefined : onLogout} onOpenJump={openJump}
      capabilities={{
        '/objects': { disabled: true, reason: '暂不可用：对象库页面尚未接入浏览器目录' },
        '/egresses': { disabled: true, reason: '暂不可用：稳定出口页面尚未接入浏览器目录' },
        '/audit': { disabled: true, reason: '暂不可用：审计页面尚未接入正式查询接口' },
        '/settings': { disabled: true, reason: '暂不可用：当前控制面尚未开放租户设置的浏览器管理接口' },
      }}>
      {children}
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
