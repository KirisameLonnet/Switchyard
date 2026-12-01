import { useEffect, useState } from 'react';
import { Alert, Button, Card, Form, Space, Table } from 'antd';
import ProForm, { ProFormSelect, ProFormText } from '@ant-design/pro-form';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, getWork, listWork, logout } from '../api/control';
import type { Scope, VerifiedWork, WorkHistoryPage, WorkSummary } from '../api/control';
import { ConsoleLayout } from '../components/console-layout';
import { WorkRecord } from '../components/work-record';

type Query = Scope & { workId: string };
type Result = { query: Query; work: VerifiedWork; stale?: boolean };
type History = { scope: Scope; beforeRevision?: string; page: WorkHistoryPage };

export default function InstallationsPage() {
  const directory = useConsoleDirectory();
  const [form] = Form.useForm<Query>();
  const [result, setResult] = useState<Result>();
  const [history, setHistory] = useState<History>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState<'query' | 'history' | 'logout'>();
  const [initialQuery] = useState(() => {
    const params = new URLSearchParams(location.search);
    return Object.fromEntries(['tenantId', 'resourceId', 'workId', 'revision', 'planHash'].map(key => [key, params.get(key)?.slice(0, 1024) ?? '']));
  });
  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    form.setFieldValue('tenantId', directory.tenantId);
    if (initialQuery.resourceId && initialQuery.workId) {
      const pinned = initialQuery.revision && initialQuery.planHash ? { workId: initialQuery.workId, revision: initialQuery.revision, planHash: initialQuery.planHash } : undefined;
      void load({ tenantId: directory.tenantId, resourceId: initialQuery.resourceId, workId: initialQuery.workId }, undefined, pinned);
    }
  }, [directory]);

  async function load(fields: Query, previous?: Result, expected?: WorkSummary) {
    const query = { tenantId: fields.tenantId.trim(), resourceId: fields.resourceId.trim(), workId: fields.workId.trim() };
    setBusy('query');
    setProblem(undefined);
    setResult(previous);
    try {
      const work = await getWork(query, query.workId, previous?.work ?? expected);
      setResult({ query, work });
    } catch (error) {
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) setHistory(undefined);
      if (previous && !(error instanceof ControlError && [401, 403, 404].includes(error.status))) {
        setResult({ ...previous, stale: true });
      } else {
        setResult(undefined);
      }
    } finally {
      setBusy(undefined);
    }
  }

  async function loadHistory(fields: Scope, beforeRevision?: string) {
    const scope = { tenantId: fields.tenantId.trim(), resourceId: fields.resourceId.trim() };
    setBusy('history');
    setProblem(undefined);
    setHistory(undefined);
    setResult(undefined);
    try {
      setHistory({ scope, beforeRevision, page: await listWork(scope, beforeRevision) });
    } catch (error) {
      setProblem(error);
    } finally {
      setBusy(undefined);
    }
  }

  async function openHistory() {
    const scope = await form.validateFields(['resourceId']).catch(() => undefined);
    if (scope) await loadHistory({ tenantId: directory.tenantId, resourceId: scope.resourceId });
  }

  function openWork(scope: Scope, row: WorkSummary) {
    form.setFieldValue('workId', row.workId);
    return load({ ...scope, workId: row.workId }, undefined, row);
  }

  async function exitSession() {
    setBusy('logout');
    try {
      await logout();
      location.assign('/login');
    } catch (error) {
      setProblem(error);
      if (error instanceof ControlError && error.status === 401) {
        setResult(undefined);
        setHistory(undefined);
      }
      setBusy(undefined);
    }
  }

  const scope = result?.query ?? history?.scope;
  return (
    <ConsoleLayout directory={directory} page="installations" context={[directory.tenantId, ...(scope ? [scope.resourceId] : [])]}
      busy={!!busy} loggingOut={busy === 'logout'} onLogout={exitSession}>
      <h1>安装记录</h1>
      {problem !== undefined && <Alert className="policy-alert" showIcon type="warning" message={controlMessage(problem)}
        action={problem instanceof ControlError && problem.status === 401 ? <Button type="link" href="/login">重新登录</Button> : undefined} />}
      <Card className="policy-scope">
        <ProForm<Query> form={form} layout="inline" initialValues={initialQuery} onFinish={fields => load({ ...fields, tenantId: directory.tenantId })} disabled={!!busy}
          onValuesChange={changed => {
            setProblem(undefined);
            if ('tenantId' in changed || 'resourceId' in changed) {
              setHistory(undefined);
              form.setFieldValue('workId', '');
            }
            setResult(undefined);
          }}
          submitter={{ searchConfig: { submitText: '查询工作记录' }, resetButtonProps: false, submitButtonProps: { loading: busy === 'query' } }}>
          <ProFormSelect name="resourceId" label="资源" width={280} rules={[{ required: true }]}
            options={directory.resources.filter(r => r.operations.some(op => op === 'operation.get-commit-work' || op === 'operation.list-commit-work')).map(r => ({ label: r.alias || r.resourceId, value: r.resourceId }))} />
          <ProFormText name="workId" label="工作 ID" rules={[{ required: true, pattern: /^work-[a-f0-9]{64}$/, message: '请输入提交生成的工作 ID。' }]} />
          <Button htmlType="button" aria-label="查看历史" loading={busy === 'history'} disabled={!!busy} onClick={openHistory}>查看历史</Button>
        </ProForm>
      </Card>
      {history && (
        <Card className="policy-work" title="提交历史" extra={(
          <Space wrap>
            {history.beforeRevision && <Button disabled={!!busy} onClick={() => loadHistory(history.scope)}>查看最新</Button>}
            {history.page.nextBeforeRevision && <Button disabled={!!busy} onClick={() => loadHistory(history.scope, history.page.nextBeforeRevision)}>查看更早</Button>}
          </Space>
        )}>
          <Table<WorkSummary> size="small" tableLayout="fixed" rowKey="workId" dataSource={history.page.items} pagination={false}
            locale={{ emptyText: '没有更早的提交' }} columns={[
              { title: '提交版本', dataIndex: 'revision', width: 76 },
              { title: '工作 ID', dataIndex: 'workId', render: (id: string) => <code>{id}</code> },
              { title: '安装记录', key: 'details', width: 84, render: (_, row) => (
                <Button type="link" disabled={!!busy} aria-label={`查看版本 ${row.revision} 的安装记录`} onClick={() => openWork(history.scope, row)}>查看</Button>
              ) },
            ]} />
        </Card>
      )}
      {result && (
        <Card className="policy-work" title="工作记录" extra={<Button loading={busy === 'query'} disabled={!!busy} onClick={() => load(result.query, result)}>刷新状态</Button>}>
          <WorkRecord work={result.work} verified stale={result.stale} />
        </Card>
      )}
    </ConsoleLayout>
  );
}
