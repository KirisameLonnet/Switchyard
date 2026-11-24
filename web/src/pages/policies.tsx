import { useState } from 'react';
import { Alert, Breadcrumb, Button, Card, ConfigProvider, Descriptions, Layout, Menu, Modal, Space, Tag, Typography } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import ProForm, { ModalForm, ProFormText, ProFormTextArea } from '@ant-design/pro-form';
import ProTable from '@ant-design/pro-table';
import type { ProColumns } from '@ant-design/pro-table';
import {
  ControlError, controlMessage, encodeCandidate, getIntent, getWork, logout, previewIntent, submitIntent,
} from '../api/control';
import type { Candidate, CurrentIntent, Intent, Preview, Rule, Scope, Work } from '../api/control';
import './policies.css';

type Reviewed = { preview: Preview; candidate: Candidate; requestId: string };
type Submission = { work: Work; verified: boolean };
type RuleFields = { sources?: string; destinations?: string };
type Busy = 'load' | 'preview' | 'submit' | 'work' | 'logout';

const sorted = (rules: Rule[]) => [...rules].sort((a, b) => a.order - b.order);
const entries = (text?: string) => text?.split(/[\n,]+/).map(value => value.trim()).filter(Boolean) ?? [];
const actionText = (action: Rule['action']) => action.kind === 'block' ? '阻断' : `路由至 ${action.egress}`;

export default function PoliciesPage() {
  const [current, setCurrent] = useState<CurrentIntent>();
  const [draft, setDraft] = useState<Intent>();
  const [editor, setEditor] = useState<{ rule?: Rule }>();
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [reviewOpen, setReviewOpen] = useState(false);
  const [submission, setSubmission] = useState<Submission>();
  const [busy, setBusy] = useState<Busy>();
  const [problem, setProblem] = useState<string>();
  const [relogin, setRelogin] = useState(false);
  const dirty = !!current && !!draft && JSON.stringify(draft) !== JSON.stringify(current.intent);

  function showProblem(error: unknown) {
    setProblem(controlMessage(error));
    setRelogin(error instanceof ControlError && error.status === 401);
    if (error instanceof ControlError && error.status === 409) {
      setReviewOpen(false);
      setReviewed(undefined);
    }
  }

  async function load(scope: Scope) {
    setBusy('load');
    setProblem(undefined);
    setRelogin(false);
    setCurrent(undefined);
    setDraft(undefined);
    setSubmission(undefined);
    setReviewed(undefined);
    setReviewOpen(false);
    try {
      const loaded = await getIntent({ tenantId: scope.tenantId.trim(), resourceId: scope.resourceId.trim() });
      setCurrent(loaded);
      setDraft(loaded.intent);
    } catch (error) {
      showProblem(error);
    } finally {
      setBusy(undefined);
    }
  }

  function updateRules(rules: Rule[]) {
    if (!draft) return;
    setDraft({ ...draft, rules });
    setReviewed(undefined);
    setReviewOpen(false);
  }

  function moveRule(id: string, offset: number) {
    if (!draft) return;
    const rules = sorted(draft.rules);
    const index = rules.findIndex(rule => rule.id === id);
    const target = index + offset;
    if (index < 0 || target < 0 || target >= rules.length) return;
    [rules[index], rules[target]] = [rules[target], rules[index]];
    updateRules(rules.map((rule, order) => ({ ...rule, order: (order + 1) * 10 })));
  }

  async function editRule(fields: RuleFields) {
    if (!draft || !editor) return false;
    const original = editor.rule;
    const match = { ...original?.match };
    const sources = entries(fields.sources);
    const destinations = entries(fields.destinations);
    if (sources.length) match.sources = sources;
    else delete match.sources;
    if (destinations.length) match.destinations = destinations;
    else delete match.destinations;
    if (original) {
      updateRules(draft.rules.map(rule => rule.id === original.id ? { ...original, match } : rule));
    } else {
      const rules = sorted(draft.rules).map((rule, order) => ({ ...rule, order: (order + 1) * 10 }));
      updateRules([...rules, { id: crypto.randomUUID(), order: (rules.length + 1) * 10, match, action: { kind: 'block' } }]);
    }
    setEditor(undefined);
    return true;
  }

  async function inspectDraft() {
    if (!current || !draft || !dirty) return;
    setBusy('preview');
    setProblem(undefined);
    try {
      const candidate = await encodeCandidate(draft);
      const preview = await previewIntent(current, candidate);
      const requestId = reviewed?.candidate.digest === candidate.digest && reviewed.preview.planHash === preview.planHash
        ? reviewed.requestId : crypto.randomUUID();
      setReviewed({ preview, candidate, requestId });
      setReviewOpen(true);
    } catch (error) {
      showProblem(error);
    } finally {
      setBusy(undefined);
    }
  }

  async function commit() {
    if (!reviewed || !current || !draft) return;
    setBusy('submit');
    setProblem(undefined);
    try {
      const candidate = await encodeCandidate(draft);
      if (candidate.digest !== reviewed.candidate.digest) throw new ControlError(409);
      const work = await submitIntent(current, candidate, reviewed.requestId, reviewed.preview.planHash);
      setCurrent({ ...current, intent: draft, revision: work.revision, sha256: candidate.digest });
      setReviewed(undefined);
      setReviewOpen(false);
      setSubmission({ work, verified: false });
      const verified = await getWork(current, work);
      setSubmission({ work: verified, verified: true });
    } catch (error) {
      showProblem(error);
    } finally {
      setBusy(undefined);
    }
  }

  async function checkWork() {
    if (!current || !submission) return;
    setProblem(undefined);
    setBusy('work');
    try {
      setSubmission({ work: await getWork(current, submission.work), verified: true });
    } catch (error) {
      showProblem(error);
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
      showProblem(error);
      setBusy(undefined);
    }
  }

  const rules = sorted(draft?.rules ?? []);
  const columns: ProColumns<Rule>[] = [
    { title: '顺序', dataIndex: 'order', width: 80 },
    { title: '规则 ID', dataIndex: 'id', ellipsis: true, width: 245 },
    { title: '来源', key: 'sources', render: (_, rule) => condition(rule.match.sources, rule.match.sourceGroups) },
    { title: '目的地', key: 'destinations', render: (_, rule) => condition(rule.match.destinations, rule.match.destinationGroups) },
    { title: '动作', key: 'action', width: 175, render: (_, rule) => <Tag color={rule.action.kind === 'block' ? 'volcano' : 'blue'}>{actionText(rule.action)}</Tag> },
    {
      title: '操作', key: 'actions', width: 200,
      render: (_, rule, index) => (
        <Space size={2}>
          <Button type="link" size="small" disabled={!!busy || rule.action.kind !== 'block'} onClick={() => setEditor({ rule })}>编辑</Button>
          <Button type="link" size="small" disabled={!!busy || index === 0} onClick={() => moveRule(rule.id, -1)}>上移</Button>
          <Button type="link" size="small" disabled={!!busy || index === rules.length - 1} onClick={() => moveRule(rule.id, 1)}>下移</Button>
        </Space>
      ),
    },
  ];

  return (
    <ConfigProvider locale={zhCN} theme={{ token: { colorPrimary: '#1558a3', borderRadius: 8 } }}>
      <Layout className="policy-shell">
        <Layout.Sider theme="light" width={204} breakpoint="lg" collapsedWidth={0} className="policy-sider">
          <strong className="policy-brand">Switchyard</strong>
          <nav aria-label="管理导航">
            <Menu mode="inline" selectedKeys={['policies']} items={[{ key: 'policies', label: <a href="/policies">策略包</a> }]} />
          </nav>
        </Layout.Sider>
        <Layout>
          <Layout.Header className="policy-header">
            {current ? <Breadcrumb items={[{ title: current.tenantId }, { title: current.resourceId }]} /> : <span />}
            <Button type="text" onClick={exitSession} loading={busy === 'logout'} disabled={!!busy && busy !== 'logout'}>退出登录</Button>
          </Layout.Header>
          <Layout.Content className="policy-content">
            <h1>策略包</h1>
            {problem && <Alert className="policy-alert" showIcon type="warning" message={problem} action={relogin ? <Button type="link" href="/login">重新登录</Button> : undefined} />}
            <Card className="policy-scope">
              <ProForm<Scope> layout="inline" onFinish={load} disabled={!!busy}
                submitter={{ searchConfig: { submitText: '读取策略' }, resetButtonProps: false, submitButtonProps: { loading: busy === 'load' } }}>
                <ProFormText name="tenantId" label="租户 ID" rules={[{ required: true, whitespace: true, max: 1024 }]} />
                <ProFormText name="resourceId" label="策略资源 ID" rules={[{ required: true, whitespace: true, max: 1024 }]} />
              </ProForm>
            </Card>
            {current && draft && (
              <>
                <Descriptions className="policy-summary" items={[
                  { key: 'revision', label: '当前版本', children: <span data-testid="intent-revision">{current.revision}</span> },
                  { key: 'default', label: '默认动作', children: actionText(draft.defaultAction) },
                  { key: 'draft', label: '候选状态', children: dirty ? <Tag color="gold">有变更</Tag> : '无变更' },
                ]} />
                <ProTable<Rule> rowKey="id" columns={columns} dataSource={rules} search={false} options={false}
                  pagination={false} scroll={{ x: 940 }} locale={{ emptyText: '尚无规则' }}
                  headerTitle="规则" toolBarRender={() => [
                    <Button key="add" disabled={!!busy} onClick={() => setEditor({})}>添加阻断规则</Button>,
                    <Button key="preview" type="primary" disabled={!dirty || !!busy} loading={busy === 'preview'} onClick={inspectDraft}>预览差异</Button>,
                  ]} />
              </>
            )}
            {submission && (
              <Card className="policy-work" title="工作记录" extra={!submission.verified && <Button loading={busy === 'work'} disabled={!!busy} onClick={checkWork}>核对记录</Button>}>
                <Descriptions column={1} items={[
                  { key: 'id', label: '工作 ID', children: <Typography.Text copyable>{submission.work.workId}</Typography.Text> },
                  { key: 'revision', label: '提交版本', children: submission.work.revision },
                  { key: 'result', label: '工作状态', children: submission.verified ? '意图提交已核对' : '工作记录待核对' },
                  { key: 'install', label: '节点状态', children: '安装未确认' },
                ]} />
              </Card>
            )}
          </Layout.Content>
        </Layout>
      </Layout>
      {editor && (
        <ModalForm<RuleFields> key={editor.rule?.id ?? 'new'} open title={editor.rule ? '编辑阻断规则' : '添加阻断规则'}
          initialValues={{ sources: editor.rule?.match.sources?.join('\n'), destinations: editor.rule?.match.destinations?.join('\n') }}
          submitter={{ searchConfig: { submitText: '保存规则' } }}
          onFinish={editRule} onOpenChange={open => { if (!open) setEditor(undefined); }}>
          <ProFormTextArea name="sources" label="来源 IP/CIDR" placeholder="每行一项，留空表示不限" />
          <ProFormTextArea name="destinations" label="目的 IP/CIDR" placeholder="每行一项，留空表示不限" />
        </ModalForm>
      )}
      <Modal title="差异预览" open={reviewOpen} onCancel={() => setReviewOpen(false)}
        okText="提交意图" cancelText="继续编辑" onOk={commit} confirmLoading={busy === 'submit'} width={650}>
        {reviewed && current && (
          <>
            {problem && <Alert showIcon type="warning" message={problem} />}
            <Descriptions size="small" column={1} items={[
              { key: 'tenant', label: '租户', children: current.tenantId },
              { key: 'resource', label: '策略资源', children: current.resourceId },
              { key: 'revision', label: '基线版本', children: reviewed.preview.baselineRevision },
            ]} />
            <Difference preview={reviewed.preview} />
          </>
        )}
      </Modal>
    </ConfigProvider>
  );
}

function condition(addresses?: string[], groups?: { tenantId: string; groupId: string }[]) {
  if (!addresses?.length && !groups?.length) return '不限';
  return [...(addresses ?? []), ...(groups ?? []).map(group => group.groupId)].join('、');
}

function Difference({ preview }: { preview: Preview }) {
  const changes = preview.difference;
  const orderChanged = JSON.stringify(changes?.baselineOrder ?? []) !== JSON.stringify(changes?.candidateOrder ?? []);
  const labels: Record<string, string> = { added: '新增', removed: '移除', modified: '修改', changed: '修改' };
  return (
    <div className="policy-difference">
      {preview.planHash && <Descriptions size="small" column={1} items={[
        { key: 'plan', label: '计划摘要', children: <Typography.Text code copyable>{preview.planHash}</Typography.Text> },
      ]} />}
      <TrafficImpact impact={changes?.policyImpact} />
      {orderChanged && <p>规则顺序已变化。</p>}
      {!!changes?.defaultChanged && <p>默认动作已变化。</p>}
      {!!changes?.rules?.length ? <ul>{changes.rules.map(item => (
        <li key={item.ruleId}>
          <strong>{labels[item.kind ?? ''] ?? '变化'}</strong> <code>{item.ruleId}</code>
          {item.before && <div>原规则　{ruleSummary(item.before)}</div>}
          {item.after && <div>候选规则　{ruleSummary(item.after)}</div>}
        </li>
      ))}</ul> : <p>没有检测到规则字段变化。</p>}
    </div>
  );
}

function TrafficImpact({ impact }: { impact: NonNullable<Preview['difference']>['policyImpact'] }) {
  const witness = impact?.firstChange;
  const action = (value?: NonNullable<typeof witness>['baseline']) => value?.action?.kind === 'block'
    ? '阻断'
    : [value?.action?.egress, ...(value?.action?.alternatives ?? [])].filter(Boolean).join(' → ');
  return (
    <>
      {impact?.status === 'complete'
        ? <p>{witness ? '检测到策略流量行为变化。' : '在已建模的报文字段中，流量行为无变化。'}</p>
        : <Alert showIcon type="warning" message={impact?.status === 'limit-exceeded'
          ? '流量比较超过计算上限。'
          : impact?.status === 'indeterminate' ? '部分流量行为无法确定。' : '流量行为尚未核对。'} />}
      {witness && (
        <Descriptions size="small" column={1} items={[
          { key: 'flow', label: '受影响示例', children:
            <span>{witness.source} → {witness.destination} · 协议 {witness.protocol}{witness.destinationPort !== undefined && ` · 目的端口 ${witness.destinationPort}`}</span> },
          { key: 'before', label: '原动作', children: action(witness.baseline) },
          { key: 'after', label: '候选动作', children: action(witness.candidate) },
        ]} />
      )}
    </>
  );
}

type PreviewRule = NonNullable<NonNullable<NonNullable<Preview['difference']>['rules']>[number]['after']>;

function ruleSummary(rule: PreviewRule): string {
  const action = rule.action?.kind === 'block' ? '阻断' : `路由至 ${rule.action?.egress ?? '未知出口'}`;
  const source = rule.match?.sources?.join('、') || '不限';
  const destination = rule.match?.destinations?.join('、') || '不限';
  return `顺序 ${rule.order ?? '未知'} · 来源 ${source} · 目的 ${destination} · ${action}`;
}
