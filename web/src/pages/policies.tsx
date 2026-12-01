import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Descriptions, Drawer, Empty, Popconfirm, Space, Table, Tag, Typography } from 'antd';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, encodeCandidate, getIntent, getWork, logout, previewIntent, submitIntent, type Candidate, type CurrentIntent, type Intent, type Preview, type Rule, type Scope, type VerifiedWork, type Work } from '../api/control';
import { listEgressCandidates } from '../api/egress-target';
import { ConsoleLayout } from '../components/console-layout';
import { ResourceSelect } from '../components/resource-select';
import { PolicyRuleEditor, type RuleChoice } from '../components/policy-rule-editor';
import { HashChip, InlineStateBanner, PlanHashFooter, SemanticDiffCard, type PlanState, type RuleMove } from '../components/clear-track';
import { WorkRecord } from '../components/work-record';

type Reviewed = { preview: Preview; candidate: Candidate; requestId: string; baseline: CurrentIntent; draft: Intent };
const sorted = (rules: Rule[]) => [...rules].sort((a, b) => a.order - b.order);
const condition = (values?: string[], groups?: { groupId: string }[]) => [...(values ?? []), ...(groups ?? []).map(g => g.groupId)].join('、') || '不限';
const actionText = (action: Rule['action']) => action.kind === 'block' ? '阻断' : `转发至 ${action.egress}`;
export default function PoliciesPage() {
  const directory = useConsoleDirectory();
  const [current, setCurrent] = useState<CurrentIntent>();
  const [draft, setDraft] = useState<Intent>();
  const [selectedId, setSelectedId] = useState('');
  const [editor, setEditor] = useState<{ rule?: Rule }>();
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [reviewOpen, setReviewOpen] = useState(false);
  const [state, setState] = useState<PlanState>('none');
  const [submission, setSubmission] = useState<{ work: Work; verified?: VerifiedWork; stale?: boolean }>();
  const [busy, setBusy] = useState<'load' | 'preview' | 'submit' | 'work' | 'logout'>();
  const [problem, setProblem] = useState<unknown>();
  const [exits, setExits] = useState<RuleChoice[]>([]);
  const request = useRef<AbortController>();
  const drag = useRef<string>();
  const dirty = !!current && !!draft && JSON.stringify(draft) !== JSON.stringify(current.intent);
  const locked = !!busy || state === 'ack_unknown';
  const policies = directory.resources.filter(r => r.kind === 'policy' && r.revision && r.revision !== '0');
  const editable = directory.resources.find(r => r.resourceId === selectedId)?.operations.includes('commit-intent');
  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const id = new URLSearchParams(location.search).get('resourceId') || policies[0]?.resourceId;
    if (id) void load({ tenantId: directory.tenantId, resourceId: id });
    return () => request.current?.abort();
  }, [directory]);
  function fail(error: unknown) {
    setProblem(error);
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
      setCurrent(undefined); setDraft(undefined); setReviewed(undefined); setEditor(undefined); setSubmission(undefined); setReviewOpen(false); setExits([]);
      if (error.status === 401) location.replace('/login');
    }
  }
  async function load(scope: Scope) {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setBusy('load'); setProblem(undefined); setSelectedId(scope.resourceId); setCurrent(undefined); setDraft(undefined); setSubmission(undefined); setReviewed(undefined); setReviewOpen(false); setState('none'); setExits([]);
    try {
      const result = await getIntent(scope, abort.signal);
      if (abort.signal.aborted) return;
      setCurrent(result); setDraft(result.intent);
      if (directory.resources.find(r => r.resourceId === scope.resourceId)?.operations.includes('inventory.list-egresses')) {
        const catalog = await listEgressCandidates(scope.tenantId, scope.resourceId, abort.signal);
        if (!abort.signal.aborted) setExits([...new Map(catalog.candidates.map(c => [c.egressId!, { value: c.egressId!, label: `${c.nodeId} · ${c.nativeInterfaceReference} · ${c.gateway || c.egressId}` }])).values()]);
      }
    } catch (error) { if (!abort.signal.aborted) fail(error); }
    finally { if (!abort.signal.aborted) setBusy(undefined); }
  }
  function updateRules(rules: Rule[]) { if (!draft || locked) return; setDraft({ ...draft, rules }); setState('expired'); setReviewed(undefined); }
  function moveRule(id: string, offset: number) {
    if (!draft) return;
    const rows = sorted(draft.rules), index = rows.findIndex(r => r.id === id), target = index + offset;
    if (index < 0 || target < 0 || target >= rows.length) return;
    const [moving] = rows.splice(index, 1); rows.splice(target, 0, moving);
    updateRules(rows.map((rule, i) => ({ ...rule, order: (i + 1) * 10 })));
  }
  async function rebase() {
    if (!current) throw new Error('Missing policy scope');
    const result = await getIntent({ tenantId: current.tenantId, resourceId: current.resourceId }, request.current?.signal);
    if (!request.current?.signal.aborted) setCurrent(result);
    return result;
  }
  async function inspectDraft() {
    if (!current || !draft || !dirty || locked) return;
    setBusy('preview'); setProblem(undefined);
    try {
      const baseline = state === 'conflict409' ? await rebase() : current;
      const candidate = await encodeCandidate(draft), preview = await previewIntent(baseline, candidate);
      if (request.current?.signal.aborted) return;
      setReviewed({ preview, candidate, requestId: crypto.randomUUID(), baseline, draft }); setState('fresh'); setReviewOpen(true);
    } catch (error) {
      if (error instanceof ControlError && error.status === 409) { setState('conflict409'); try { await rebase(); } catch (next) { fail(next); } }
      else fail(error);
    } finally { setBusy(undefined); }
  }
  async function commit() {
    if (!reviewed || busy || !['fresh', 'ack_unknown'].includes(state)) return;
    const original = reviewed; setBusy('submit'); setProblem(undefined); setState('submitting');
    try {
      const work = await submitIntent(original.baseline, original.candidate, original.requestId, original.preview.planHash);
      setCurrent({ ...original.baseline, intent: original.draft, revision: work.revision, sha256: original.candidate.digest }); setDraft(original.draft);
      setState('none'); setReviewOpen(false); setReviewed(undefined); setSubmission({ work });
      try { const verified = await getWork(original.baseline, work.workId, work); setSubmission({ work, verified }); } catch (error) { fail(error); }
    } catch (error) {
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setState(error.status === 409 ? 'conflict409' : 'expired');
        if (error.status === 409) { try { await rebase(); } catch (next) { fail(next); } } else fail(error);
      } else setState('ack_unknown');
    } finally { setBusy(undefined); }
  }
  async function checkWork() {
    if (!current || !submission) return;
    setBusy('work'); setProblem(undefined);
    try { const verified = await getWork(current, submission.work.workId, submission.work); setSubmission({ work: submission.work, verified }); }
    catch (error) { if (!(error instanceof ControlError && [401, 403, 404].includes(error.status))) setSubmission({ ...submission, stale: true }); fail(error); }
    finally { setBusy(undefined); }
  }
  const rules = sorted(draft?.rules ?? []);
  const groups: RuleChoice[] = [...new Set([...(draft?.addressGroups ?? []).flatMap(g => g && typeof g === 'object' && 'id' in g && typeof g.id === 'string' ? [g.id] : []), ...rules.flatMap(r => [...(r.match.sourceGroups ?? []), ...(r.match.destinationGroups ?? [])].map(g => g.groupId))])].map(id => ({ value: id, label: id }));
  function closeReview() { setReviewOpen(false); }
  return <ConsoleLayout directory={directory} page="policies" context={[directory.tenantId, ...(current ? [policies.find(r => r.resourceId === current.resourceId)?.alias || current.resourceId] : [])]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(fail)}>
    <h1>策略包</h1>
    {problem !== undefined && !reviewOpen && <InlineStateBanner status="unknown" title={state === 'conflict409' ? '最新策略读取失败，请重试。' : controlMessage(problem)} />}
    {state === 'conflict409' && !reviewOpen && <InlineStateBanner status="stale" title="策略已更新，你的修改已保留" actions={<Button onClick={() => void inspectDraft()}>重新预览</Button>} />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters"><ResourceSelect resources={policies} value={selectedId || undefined} onChange={id => { if (!locked) void load({ tenantId: directory.tenantId, resourceId: id }); }} />
        <Button disabled={locked || !selectedId} loading={busy === 'load'} onClick={() => void load({ tenantId: directory.tenantId, resourceId: selectedId })}>刷新</Button>
        {current && <span>版本 <span data-testid="intent-revision">{current.revision}</span></span>}
      </div>
      {current && draft ? <>
        {dirty && <div className="sy-policy-draft"><span>有未保存的修改</span><Space><Button disabled={locked} onClick={() => { setDraft(current.intent); setState('none'); }}>放弃修改</Button><Button type="primary" disabled={locked} loading={busy === 'preview'} onClick={() => void inspectDraft()}>预览变更</Button></Space></div>}
        <div className="sy-toolbar sy-policy-actions"><span>默认：{actionText(draft.defaultAction)}</span>{editable && <Button disabled={locked} onClick={() => setEditor({})}>添加规则</Button>}</div>
        <Table<Rule> className="sy-table" rowKey="id" dataSource={rules} pagination={false} size="small" scroll={{ x: 850 }} locale={{ emptyText: '尚无规则' }}
          rowClassName={r => JSON.stringify(current.intent.rules.find(before => before.id === r.id)) !== JSON.stringify(r) ? 'sy-rule-changed' : ''}
          onRow={r => ({ draggable: editable && !locked, onDragStart: () => { drag.current = r.id; }, onDragOver: e => e.preventDefault(), onDrop: e => { e.preventDefault(); if (drag.current) moveRule(drag.current, rules.findIndex(x => x.id === r.id) - rules.findIndex(x => x.id === drag.current)); drag.current = undefined; } })}
          columns={[
            { title: '顺序', key: 'order', width: 64, render: (_, r, i) => i + 1 },
            { title: '来源', key: 'source', render: (_, r) => <>{r.match.negateSources === true && <span className="sy-neg" aria-label="取反">¬</span>}{condition(r.match.sources, r.match.sourceGroups)}</> },
            { title: '目的', key: 'destination', render: (_, r) => <>{r.match.negateDestinations === true && <span className="sy-neg" aria-label="取反">¬</span>}{condition(r.match.destinations, r.match.destinationGroups)}</> },
            { title: '处理方式', key: 'action', render: (_, r) => r.action.kind === 'block' ? '阻断' : exits.find(e => e.value === r.action.egress)?.label || actionText(r.action) },
            { title: '附加条件', key: 'preserved', render: (_, r) => { const n = Object.keys(r.match).filter(k => !['sources','destinations','sourceGroups','destinationGroups'].includes(k)).length; return n ? <Tag>含 {n} 项附加条件</Tag> : '—'; } },
            { title: '操作', key: 'actions', width: 220, render: (_, r, i) => <Space size={0}><Button type="link" disabled={locked || !editable} onClick={() => setEditor({ rule: r })}>编辑</Button><Button type="text" aria-label="上移" disabled={locked || !editable || i === 0} onClick={() => moveRule(r.id, -1)}>↑</Button><Button type="text" aria-label="下移" disabled={locked || !editable || i === rules.length - 1} onClick={() => moveRule(r.id, 1)}>↓</Button><Popconfirm title="删除这条规则？" onConfirm={() => updateRules(rules.filter(x => x.id !== r.id))}><Button type="link" disabled={locked || !editable}>删除</Button></Popconfirm></Space> },
          ]} />
      </> : !busy && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无可查看的策略包" />}
    </div>
    {current && submission && <section className="sy-surface sy-install-detail"><div className="sy-install-detail-heading"><h2>提交结果</h2><Button disabled={locked} onClick={() => void checkWork()}>刷新状态</Button></div><WorkRecord work={submission.verified ?? submission.work} verified={!!submission.verified} stale={submission.stale} resourceId={current.resourceId} /><Button type="link" href={`/installations?${new URLSearchParams({ tenantId: current.tenantId, resourceId: current.resourceId, workId: submission.work.workId, revision: submission.work.revision, ...(submission.work.planHash ? { planHash: submission.work.planHash } : {}) })}`}>查看安装记录</Button></section>}
    {editor && current && <PolicyRuleEditor rule={editor.rule} tenantId={current.tenantId} groups={groups} exits={exits} onClose={() => setEditor(undefined)} onSave={rule => { updateRules(editor.rule ? rules.map(r => r.id === rule.id ? rule : r) : [...rules, { ...rule, order: (rules.length + 1) * 10 }]); setEditor(undefined); }} />}
    <Drawer rootClassName="sy-drawer" title="确认变更" open={reviewOpen} width={680} onClose={closeReview} closable={!locked} keyboard={!locked} maskClosable={!locked}
      footer={<PlanHashFooter state={state} stage="confirm" previewDisabled={locked} previewLoading={busy === 'preview' || busy === 'submit' && state === 'conflict409'} submitLabel="确认并下发" onPreview={() => void inspectDraft()} onSubmit={() => void commit()} onRetrySameKey={() => void commit()} onCancel={closeReview} onBack={closeReview} onAbandon={() => { setState('expired'); setReviewed(undefined); closeReview(); }} />}>
      {reviewed && <div className="sy-binding-flow sy-policy-confirm-flow">
        {state === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
        {state === 'conflict409' && <InlineStateBanner status="stale" title="策略已更新，你的修改已保留" />}
        {problem !== undefined && <InlineStateBanner status="unknown" title={state === 'conflict409' ? '最新策略读取失败，请重试。' : controlMessage(problem)} />}
        <div className="sy-policy-confirm-main"><Difference preview={reviewed.preview} /></div>
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <><Descriptions column={1} size="small" items={[{ key: 'plan', label: 'PlanHash', children: reviewed.preview.planHash ? <HashChip value={reviewed.preview.planHash} label="PlanHash" /> : '仅保存配置' }, { key: 'request', label: '排障请求号', children: <HashChip value={reviewed.requestId} label="排障请求号" /> }]} /><Typography.Paragraph copyable={{ text: JSON.stringify({ preview: reviewed.preview, draft: reviewed.draft }, null, 2) }}><pre className="sy-request-json">{JSON.stringify({ preview: reviewed.preview, draft: reviewed.draft }, null, 2)}</pre></Typography.Paragraph></> }]} />
      </div>}
    </Drawer>
  </ConsoleLayout>;
}
function Difference({ preview }: { preview: Preview }) {
  const diff = preview.difference, impact = diff?.policyImpact, witness = impact?.firstChange;
  const before = diff?.baselineOrder ?? [], after = diff?.candidateOrder ?? [];
  const moves: RuleMove[] = (diff?.rules ?? []).map(change => ({ ruleId: change.ruleId!, op: change.kind === 'added' ? 'added' : change.kind === 'removed' ? 'removed' : 'modified', summary: `${change.after?.action?.kind === 'block' || change.before?.action?.kind === 'block' ? '阻断规则' : '转发规则'} · ${change.after?.match?.sources?.join('、') || change.before?.match?.sources?.join('、') || '不限来源'}` }));
  after.forEach((id, index) => { const old = before.indexOf(id); if (old >= 0 && old !== index && !moves.some(m => m.ruleId === id)) moves.push({ ruleId: id, op: old > index ? 'up' : 'down', from: old + 1, to: index + 1, summary: `第 ${old + 1} 条规则移至第 ${index + 1} 条` }); });
  const outcome = (v: NonNullable<typeof witness>['baseline']) => {
    return v?.action ? { action: v.action.kind === 'block' ? '阻断' : '转发', egress: v.action.egress, fallback: v.action.alternatives?.join(' / ') } : null;
  };
  return <><SemanticDiffCard moves={moves} flows={witness ? [{ src: witness.source!, dst: witness.destination!, proto: ({ 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' } as Record<number, string>)[witness.protocol!] || `协议 ${witness.protocol}`, port: witness.destinationPort === undefined ? undefined : String(witness.destinationPort), before: outcome(witness.baseline), after: outcome(witness.candidate) }] : []} verdict={impact?.status === 'complete' ? { kind: 'ok' } : { kind: 'undecidable', reason: impact?.status === 'limit-exceeded' ? '流量比较超过计算上限' : '部分条件无法判定' }} />{impact?.status === 'complete' && !witness && <div className="sy-binding-impact"><InfoCircleOutlined /><span>本次修改不会改变现有流量的转发或阻断结果。</span></div>}{diff?.defaultChanged && <div className="sy-binding-impact"><InfoCircleOutlined /><span>默认处理方式已变化。</span></div>}</>;
}
