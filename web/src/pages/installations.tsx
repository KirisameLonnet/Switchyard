import { useState } from 'react';
import { Alert, Button, Card } from 'antd';
import ProForm, { ProFormText } from '@ant-design/pro-form';
import { ControlError, controlMessage, getWork, logout } from '../api/control';
import type { Scope, VerifiedWork } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { WorkRecord } from '../components/work-record';

type Query = Scope & { workId: string };
type Result = { query: Query; work: VerifiedWork; stale?: boolean };

export default function InstallationsPage() {
  const [result, setResult] = useState<Result>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState<'query' | 'logout'>();
  const [initialQuery] = useState(() => {
    const params = new URLSearchParams(location.search);
    return Object.fromEntries(['tenantId', 'resourceId', 'workId'].map(key => [key, params.get(key)?.slice(0, 1024) ?? '']));
  });

  async function load(fields: Query, previous?: Result) {
    const query = { tenantId: fields.tenantId.trim(), resourceId: fields.resourceId.trim(), workId: fields.workId.trim() };
    setBusy('query');
    setProblem(undefined);
    setResult(previous);
    try {
      const work = await getWork(query, query.workId, previous?.work);
      setResult({ query, work });
    } catch (error) {
      setProblem(error);
      if (previous && !(error instanceof ControlError && [401, 403, 404].includes(error.status))) {
        setResult({ ...previous, stale: true });
      } else {
        setResult(undefined);
      }
    } finally {
      setBusy(undefined);
    }
  }

  async function exitSession() {
    setBusy('logout');
    try {
      await logout();
      location.assign('/login');
    } catch (error) {
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) setResult(undefined);
      setBusy(undefined);
    }
  }

  return (
    <ConsoleLayout page="installations" context={result && [result.query.tenantId, result.query.resourceId]}
      busy={!!busy} loggingOut={busy === 'logout'} onLogout={exitSession}>
      <h1>安装记录</h1>
      {problem !== undefined && <Alert className="policy-alert" showIcon type="warning" message={controlMessage(problem)}
        action={problem instanceof ControlError && problem.status === 401 ? <Button type="link" href="/login">重新登录</Button> : undefined} />}
      <Card className="policy-scope">
        <ProForm<Query> layout="inline" initialValues={initialQuery} onFinish={fields => load(fields)} disabled={!!busy}
          submitter={{ searchConfig: { submitText: '查询工作记录' }, resetButtonProps: false, submitButtonProps: { loading: busy === 'query' } }}>
          <ProFormText name="tenantId" label="租户 ID" rules={[{ required: true, whitespace: true, max: 1024 }]} />
          <ProFormText name="resourceId" label="策略资源 ID" rules={[{ required: true, whitespace: true, max: 1024 }]} />
          <ProFormText name="workId" label="工作 ID" rules={[{ required: true, pattern: /^work-[a-f0-9]{64}$/, message: '请输入提交生成的工作 ID。' }]} />
        </ProForm>
      </Card>
      {result && (
        <Card className="policy-work" title="工作记录" extra={<Button loading={busy === 'query'} disabled={!!busy} onClick={() => load(result.query, result)}>刷新状态</Button>}>
          <WorkRecord work={result.work} verified stale={result.stale} />
        </Card>
      )}
    </ConsoleLayout>
  );
}
