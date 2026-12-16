import { useEffect, useState, type ReactNode } from 'react';
import { Form, Input, Modal, Spin } from 'antd';
import type { ConsoleDirectory } from '../api/console-directory';
import { controlMessage } from '../api/control';
import { ResourceSelect } from './resource-select';
import { AppShell, InlineStateBanner, SwitchyardProvider } from './clear-track';
import '../pages/policies.css';

type Props = {
  page: 'subjects' | 'nodes' | 'policies' | 'installations' | 'objects' | 'egresses' | 'egress-health' | 'audit' | 'site-conflicts' | 'settings';
  context?: string[];
  jumpResourceId?: string;
  busy?: boolean;
  loggingOut?: boolean;
  onLogout: () => void;
  children: ReactNode;
  directory?: ConsoleDirectory;
};

export function ConsoleLayout({ context, busy, loggingOut, onLogout, children, directory, jumpResourceId }: Props) {
  const [jumpOpen, setJumpOpen] = useState(false);
  const [jumpInput, setJumpInput] = useState<'keyboard' | 'pointer'>('pointer');
  const [form] = Form.useForm<{ tenantId: string; resourceId: string; workId: string }>();
  useEffect(() => {
    const handle = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        form.setFieldsValue({ tenantId: context?.[0] ?? '', resourceId: jumpResourceId || directory?.resources.find(r => r.operations.includes('operation.get-commit-work'))?.resourceId || '', workId: '' });
        setJumpInput('keyboard');
        setJumpOpen(true);
      }
    };
    window.addEventListener('keydown', handle);
    window.addEventListener('switchyard:find-record', openJump);
    return () => { window.removeEventListener('keydown', handle); window.removeEventListener('switchyard:find-record', openJump); };
  }, [form, context?.[0], jumpResourceId, directory]);
  function openJump() {
    setJumpInput('pointer');
    form.setFieldsValue({ tenantId: context?.[0] ?? '', resourceId: jumpResourceId || directory?.resources.find(r => r.operations.includes('operation.get-commit-work'))?.resourceId || '', workId: '' });
    setJumpOpen(true);
  }
  return <SwitchyardProvider>
    <AppShell tenant={{ id: directory?.tenantId ?? context?.[0] ?? '', alias: directory?.tenants.find(t => t.tenantId === directory.tenantId)?.alias || directory?.tenantId || context?.[0] || '尚未选择租户' }}
      tenants={directory?.tenants.map(t => ({ id: t.tenantId, alias: t.alias || t.tenantId }))}
      onSwitchTenant={directory && !busy ? tenantId => location.assign(`${location.pathname}?${new URLSearchParams({ tenantId })}`) : undefined}
      scope={(context?.slice(1) ?? []).map(title => ({ title }))} user={{ name: directory?.displayName || '当前会话' }}
      onLogout={busy || loggingOut ? undefined : onLogout} onOpenJump={openJump}
      capabilities={{}}>
      {directory?.loading ? <Spin tip="读取授权范围"><div style={{ minHeight: 160 }} /></Spin> : directory?.problem ?
        <div className="policy-alert"><InlineStateBanner status="unknown" title={controlMessage(directory.problem)}>授权目录读取失败，请刷新页面重试。</InlineStateBanner></div> : <>
          {directory && !directory.complete && <div className="policy-alert"><InlineStateBanner status="unknown" title="授权目录尚不完整，可见范围不代表全部资源。" /></div>}
          {directory && !directory.tenantId && <div className="policy-alert"><InlineStateBanner status="pending" title="当前账户尚无可见授权范围。" /></div>}
          {children}
        </>}
    </AppShell>
    <Modal rootClassName={`sy-jump-modal sy-jump-modal--${jumpInput}`} transitionName="sy-jump-motion" maskTransitionName="sy-jump-mask" title="按编号查找" open={jumpOpen} onCancel={() => setJumpOpen(false)} okText="查看记录"
      onOk={() => form.submit()} destroyOnClose>
      <Form form={form} layout="vertical" onFinish={fields => {
        location.assign(`/installations?${new URLSearchParams(fields)}`);
      }}>
        <Form.Item name="tenantId" hidden rules={[{ required: true, whitespace: true, max: 1024 }]}><Input /></Form.Item>
        <Form.Item name="resourceId" label="对象" rules={[{ required: true, message: '请选择对象' }]}><ResourceSelect resources={directory?.resources.filter(r => r.operations.includes('operation.get-commit-work')) ?? []} /></Form.Item>
        <Form.Item name="workId" label="提交编号" extra="可在提交结果或安装记录的「技术详情」中复制。" rules={[{ required: true, pattern: /^work-[a-f0-9]{64}$/, message: '请粘贴完整的提交编号。' }]}><Input placeholder="粘贴以 work- 开头的提交编号" /></Form.Item>
      </Form>
    </Modal>
  </SwitchyardProvider>;
}
