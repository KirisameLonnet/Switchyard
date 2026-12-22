import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { ArrowRightOutlined } from '@ant-design/icons';
import { Button, Collapse, Form, Select, Space, Spin, Table } from 'antd';
import { ControlError, controlMessage, getIntent, listWork, type CurrentIntent, type Rule, type Scope, type WorkSummary } from '../api/control';
import { domainGroupKey } from '../api/domain-groups';
import { portRangeText } from '../api/service-group';
import { HashChip, InlineStateBanner } from './clear-track';
import { PolicyConditionSummary } from './policy-condition-summary';
import { protocolLabel, type DomainChoice, type RuleChoice } from './policy-rule-editor';

type Choice = { from?: string; to: string };
type Content = { choice: Choice; from?: CurrentIntent; to: CurrentIntent };
type OrderedRule = { rule: Rule; position: number };
type RuleChange = { id: string; from?: OrderedRule; to?: OrderedRule; label?: string };

const stableJSON = (value: unknown) => JSON.stringify(value, (_, item: unknown) =>
  item !== null && typeof item === 'object' && !Array.isArray(item)
    ? Object.fromEntries(Object.entries(item).sort(([left], [right]) => left.localeCompare(right))) : item);

function orderedRules(intent: CurrentIntent) {
  return [...intent.intent.rules].sort((a, b) => a.order - b.order).map((rule, index) => ({ rule, position: index + 1 }));
}

function differences(from: CurrentIntent | undefined, to: CurrentIntent): RuleChange[] {
  const next = orderedRules(to);
  if (!from) return next.map(value => ({ id: value.rule.id, to: value }));
  const previous = new Map(orderedRules(from).map(value => [value.rule.id, value]));
  const nextIDs = new Set(next.map(value => value.rule.id));
  const commonBefore = new Map([...previous.keys()].filter(id => nextIDs.has(id)).map((id, index) => [id, index]));
  const commonAfter = new Map(next.filter(value => previous.has(value.rule.id)).map((value, index) => [value.rule.id, index]));
  const result: RuleChange[] = [];
  for (const item of next) {
    const id = item.rule.id;
    const old = previous.get(id);
    previous.delete(id);
    const edited = !!old && (stableJSON(old.rule.match) !== stableJSON(item.rule.match) ||
      stableJSON(old.rule.action) !== stableJSON(item.rule.action));
    if (!old || edited || commonBefore.get(id) !== commonAfter.get(id)) {
      result.push({ id, from: old, to: item, label: !old ? '新增' : edited ? '修改' : '顺序调整' });
    }
  }
  for (const [id, item] of previous) result.push({ id, from: item, label: '移除' });
  return result;
}

export function PolicyHistory({ scope, name, exits, domains, canReadWork, onClose }: {
  scope: Scope; name: string; exits: RuleChoice[]; domains: DomainChoice[]; canReadWork: boolean; onClose: () => void;
}) {
  const [rows, setRows] = useState<WorkSummary[]>([]);
  const [next, setNext] = useState<string>();
  const [choice, setChoice] = useState<Choice>();
  const [content, setContent] = useState<Content>();
  const [problem, setProblem] = useState<unknown>();
  const [loadingPage, setLoadingPage] = useState(false);
  const pageRequest = useRef<AbortController>();
  const contentRequest = useRef<AbortController>();
  const current = content?.choice === choice ? content : undefined;
  const selected = rows.find(row => row.revision === choice?.to);

  function fail(error: unknown) {
    setProblem(error);
    if (!(error instanceof ControlError) || ![401, 403, 404].includes(error.status)) return;
    contentRequest.current?.abort();
    pageRequest.current?.abort();
    setRows([]); setNext(undefined); setChoice(undefined); setContent(undefined);
    setLoadingPage(false);
    if (error.status === 401) location.replace('/login');
  }
  async function loadPage(before?: string) {
    pageRequest.current?.abort();
    const abort = new AbortController(); pageRequest.current = abort;
    setLoadingPage(true);
    setProblem(undefined);
    if (!before) {
      contentRequest.current?.abort();
      setRows([]); setNext(undefined); setChoice(undefined); setContent(undefined);
    }
    try {
      const page = await listWork(scope, before, abort.signal);
      if (abort.signal.aborted) return;
      setRows(old => before ? [...old, ...page.items] : page.items);
      setNext(page.nextBeforeRevision);
      if (!before && page.items.length) setChoice({ from: page.items[1]?.revision, to: page.items[0].revision });
    } catch (error) { if (!abort.signal.aborted) fail(error); }
    finally { if (!abort.signal.aborted) setLoadingPage(false); }
  }
  useEffect(() => {
    void loadPage();
    return () => { pageRequest.current?.abort(); contentRequest.current?.abort(); };
  }, [scope.tenantId, scope.resourceId]);
  useEffect(() => {
    if (!choice) return;
    const abort = new AbortController(); contentRequest.current = abort;
    setProblem(undefined);
    Promise.all([
      choice.from ? getIntent(scope, abort.signal, choice.from) : undefined,
      getIntent(scope, abort.signal, choice.to),
    ]).then(([from, to]) => {
      if (!abort.signal.aborted) setContent({ choice, from, to });
    }).catch(error => { if (!abort.signal.aborted) fail(error); });
    return () => abort.abort();
  }, [scope.tenantId, scope.resourceId, choice]);

  const options = rows.map(row => ({ value: row.revision, label: `版本 ${row.revision}` }));
  const exit = (id?: string) => exits.find(choice => choice.value === id)?.label;
  const action = (value: Rule['action']) => value.kind === 'block' ? '阻断' : exit(value.egress) ?? '指定出口';
  function showRule(item?: OrderedRule) {
    if (!item) return '—';
    const { match } = item.rule;
    const source = [...(match.sources ?? []), ...(match.sourceGroups ?? []).map(group => group.groupId)];
    const destinations = [...(match.destinations ?? []), ...(match.destinationGroups ?? []).map(group => group.groupId),
      ...(match.destinationDomainGroups ?? []).map(ref => domains.find(group => group.value === domainGroupKey(ref))?.label ?? `域名组 · 版本 ${ref.revision}`)];
    const protocols = (match.serviceGroup?.definition.protocols ?? match.protocols ?? []).map(protocolLabel);
    const ports = (match.serviceGroup?.definition.destinationPorts ?? match.destinationPorts ?? []).map(portRangeText);
    return <div>
      <strong>{item.position}. {action(item.rule.action)}</strong>
      {!!source.length && <div>来源{match.negateSources ? '排除' : ''} <PolicyConditionSummary items={source} /></div>}
      {!!destinations.length && <div>目的{match.negateDestinations ? '排除' : ''} <PolicyConditionSummary items={destinations} /></div>}
      {match.serviceGroup && <div>{match.serviceGroup.definition.name} · 版本 {match.serviceGroup.revision}</div>}
      {!!protocols.length && <div>协议{match.negateProtocols ? '排除' : ''} {protocols.join('、')}</div>}
      {!!ports.length && <div>端口{match.negateDestinationPorts ? '排除' : ''} {ports.join('、')}</div>}
      {!!item.rule.action.alternatives?.length && <div>备选 {item.rule.action.alternatives.map(id => exit(id) ?? '指定出口').join(' → ')}</div>}
    </div>;
  }
  const changedGroups = current?.from && stableJSON(current.from.intent.addressGroups) !== stableJSON(current.to.intent.addressGroups);
  const installURL = selected && `/installations?${new URLSearchParams({ ...scope, workId: selected.workId, revision: selected.revision,
    ...(selected.planHash ? { planHash: selected.planHash } : {}) })}`;
  return <SyDrawer rootClassName="sy-drawer" title="版本记录" width={860} open onClose={onClose}
    footer={<div className="sy-binding-footer"><Button onClick={onClose}>关闭</Button></div>}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><strong>{name}</strong>
        <Button type="text" loading={loadingPage} onClick={() => void loadPage()}>刷新</Button></div>
      {problem !== undefined && <InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'}
        title={controlMessage(problem)} />}
      {choice && <Form component="div" layout="vertical">
        <Space wrap align="end">
          {options.length > 1 && <Form.Item label="起始版本" htmlFor="policy-history-from">
            <Select id="policy-history-from" aria-label="起始版本" style={{ width: 178 }}
              value={choice.from} options={options.filter(option => option.value !== choice.to)} allowClear placeholder="选择要对比的版本"
              onChange={from => setChoice({ ...choice, from })} />
          </Form.Item>}
          <Form.Item label={choice.from ? '对比版本' : '查看版本'} htmlFor="policy-history-to">
            <Select id="policy-history-to" aria-label={choice.from ? '对比版本' : '查看版本'} style={{ width: 178 }}
              value={choice.to} options={options.filter(option => option.value !== choice.from)}
              onChange={to => setChoice({ ...choice, to })} />
          </Form.Item>
          {next && <Form.Item><Button loading={loadingPage} onClick={() => void loadPage(next)}>加载更早版本</Button></Form.Item>}
        </Space>
      </Form>}
      {!problem && !choice && (loadingPage ? <Spin /> : <span>暂无已发布版本</span>)}
      {choice && !current && problem === undefined && <Spin />}
      {current && <>
        {current.from ? <div className="sy-binding-compare" aria-label="默认处理方式对比">
          <section><span>版本 {current.from.revision}</span><strong>{action(current.from.intent.defaultAction)}</strong><span>默认处理方式</span></section>
          <span className="sy-binding-compare-arrow" aria-hidden><ArrowRightOutlined /></span>
          <section><span>版本 {current.to.revision}</span><strong>{action(current.to.intent.defaultAction)}</strong><span>默认处理方式</span></section>
        </div> : <div className="sy-binding-identity"><strong>默认 {action(current.to.intent.defaultAction)}</strong></div>}
        <Table<RuleChange> className="sy-table" size="small" rowKey="id" pagination={false} dataSource={differences(current.from, current.to)}
          columns={current.from ? [
            { title: `版本 ${current.from.revision}`, key: 'from', render: (_, row) => showRule(row.from) },
            { title: `版本 ${current.to.revision}`, key: 'to', render: (_, row) => showRule(row.to) },
            { title: '变更', width: 96, dataIndex: 'label' },
          ] : [{ title: '规则', key: 'to', render: (_, row) => showRule(row.to) }]}
          locale={{ emptyText: current.from ? '规则保持一致' : '此版本没有规则' }} />
        {changedGroups && <InlineStateBanner status="config_only" title="策略内的地址组有变化" />}
        {canReadWork && installURL && <Button type="link" href={installURL}>查看安装记录</Button>}
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <>
          {[current.from, current.to].flatMap(version => version ? [<section key={version.revision}>
            <div>版本 {version.revision} <HashChip value={version.sha256} label="配置摘要" /></div>
            <pre className="sy-request-json">{JSON.stringify(version.intent, null, 2)}</pre>
          </section>] : [])}
        </> }]} />
      </>}
    </div>
  </SyDrawer>;
}
