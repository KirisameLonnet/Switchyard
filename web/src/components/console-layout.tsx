import { Breadcrumb, Button, ConfigProvider, Layout, Menu } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import type { ReactNode } from 'react';
import '../pages/policies.css';

type Props = {
  page: 'subjects' | 'nodes' | 'policies' | 'installations';
  context?: string[];
  busy?: boolean;
  loggingOut?: boolean;
  onLogout: () => void;
  children: ReactNode;
};

export function ConsoleLayout({ page, context, busy, loggingOut, onLogout, children }: Props) {
  return (
    <ConfigProvider locale={zhCN} theme={{ token: { colorPrimary: '#1558a3', borderRadius: 8 } }}>
      <Layout className="policy-shell">
        <Layout.Sider theme="light" width={204} breakpoint="lg" collapsedWidth={0} className="policy-sider">
          <strong className="policy-brand">Switchyard</strong>
          <nav aria-label="管理导航">
            <Menu mode="inline" selectedKeys={[page]} items={[
              { key: 'subjects', label: <a href="/subjects">接入角色</a> },
              { key: 'nodes', label: <a href="/nodes">节点与接口</a> },
              { key: 'policies', label: <a href="/policies">策略包</a> },
              { key: 'installations', label: <a href="/installations">安装记录</a> },
            ]} />
          </nav>
        </Layout.Sider>
        <Layout>
          <Layout.Header className="policy-header">
            {context ? <Breadcrumb items={context.map(title => ({ title }))} /> : <span />}
            <Button type="text" onClick={onLogout} loading={loggingOut} disabled={busy && !loggingOut}>退出登录</Button>
          </Layout.Header>
          <Layout.Content className="policy-content">{children}</Layout.Content>
        </Layout>
      </Layout>
    </ConfigProvider>
  );
}
