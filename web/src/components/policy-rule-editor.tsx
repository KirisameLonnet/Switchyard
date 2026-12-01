import { useState } from 'react';
import { Button, Collapse, Drawer, Form, Input, Segmented, Select, Space, Steps } from 'antd';
import type { Rule } from '../api/control';
import { HashChip } from './clear-track';
export type RuleChoice = { value: string; label: string };
type Fields = { sources: string; destinations: string; sourceGroups: string[]; destinationGroups: string[]; action: 'block' | 'route'; egress?: string; alternatives?: string[] };
const entries = (v?: string) => v?.split(/[\n,]+/).map(x => x.trim()).filter(Boolean) ?? [];
export function PolicyRuleEditor({ rule, tenantId, groups, exits, onSave, onClose }: { rule?: Rule; tenantId: string; groups: RuleChoice[]; exits: RuleChoice[]; onSave: (rule: Rule) => void; onClose: () => void }) {
  const [form] = Form.useForm<Fields>();
  const [candidate, setCandidate] = useState<Rule>();
  const action = Form.useWatch('action', form);
  const oldExit = rule?.action.egress;
  const choices = oldExit && !exits.some(c => c.value === oldExit) ? [...exits, { value: oldExit, label: oldExit }] : exits;
  async function next() {
    const fields = await form.validateFields();
    const match = { ...rule?.match };
    for (const key of ['sources', 'destinations'] as const) { const values = entries(fields[key]); if (values.length) match[key] = values; else delete match[key]; }
    for (const key of ['sourceGroups', 'destinationGroups'] as const) { if (fields[key]?.length) match[key] = fields[key].map(groupId => ({ tenantId, groupId })); else delete match[key]; }
    const result: Rule = { ...rule, id: rule?.id || crypto.randomUUID(), order: rule?.order ?? 0, match,
      action: fields.action === 'block' ? { ...rule?.action, kind: 'block' } : { ...rule?.action, kind: 'route', egress: fields.egress, alternatives: fields.alternatives } };
    if (fields.action === 'block') { delete result.action.egress; delete result.action.alternatives; }
    setCandidate(result);
  }
  return <Drawer rootClassName="sy-drawer" title={rule ? '编辑规则' : '添加规则'} width={680} open onClose={onClose} footer={<div className="sy-binding-footer"><span /><Space><Button onClick={candidate ? () => setCandidate(undefined) : onClose}>{candidate ? '← 返回修改' : '取消'}</Button><Button type="primary" onClick={candidate ? () => onSave(candidate) : () => void next()}>{candidate ? '保存到草稿' : '确认规则 →'}</Button></Space></div>}>
    <div className="sy-binding-flow"><Steps size="small" current={candidate ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />
      <div hidden={!!candidate}><Form form={form} layout="vertical" requiredMark={false} initialValues={{ sources: rule?.match.sources?.join('\n'), destinations: rule?.match.destinations?.join('\n'), sourceGroups: rule?.match.sourceGroups?.map(g => g.groupId) ?? [], destinationGroups: rule?.match.destinationGroups?.map(g => g.groupId) ?? [], action: rule?.action.kind || 'block', egress: oldExit, alternatives: rule?.action.alternatives }}>
        <Form.Item name="sources" label="来源地址"><Input.TextArea rows={2} placeholder="每行一个地址或网段，留空表示不限" /></Form.Item>
        <Form.Item name="destinations" label="目的地址"><Input.TextArea rows={2} placeholder="每行一个地址或网段，留空表示不限" /></Form.Item>
        <Form.Item name="action" label="处理方式"><Segmented options={[{ value: 'block', label: '阻断' }, { value: 'route', label: '指定出口', disabled: !choices.length }]} /></Form.Item>
        {action === 'route' && <Form.Item name="egress" label="出口" rules={[{ required: true, message: '请选择出口' }]}><Select showSearch optionFilterProp="label" options={choices} /></Form.Item>}
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'optional', label: '地址组与备选出口', children: <>
          <Form.Item name="sourceGroups" label="来源地址组"><Select mode="multiple" options={groups} /></Form.Item>
          <Form.Item name="destinationGroups" label="目的地址组"><Select mode="multiple" options={groups} /></Form.Item>
          {action === 'route' && <Form.Item name="alternatives" label="备选出口"><Select mode="multiple" options={choices} /></Form.Item>}
        </> }]} />
      </Form></div>
      {candidate && <div className="sy-binding-confirm-main"><dl className="sy-detail-list">
        <div><dt>来源</dt><dd>{[...(candidate.match.sources ?? []), ...(candidate.match.sourceGroups ?? []).map(g => g.groupId)].join('、') || '不限'}</dd></div>
        <div><dt>目的</dt><dd>{[...(candidate.match.destinations ?? []), ...(candidate.match.destinationGroups ?? []).map(g => g.groupId)].join('、') || '不限'}</dd></div>
        <div><dt>处理方式</dt><dd>{candidate.action.kind === 'block' ? '阻断' : choices.find(c => c.value === candidate.action.egress)?.label || candidate.action.egress}</dd></div>
      </dl></div>}
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <><p>{rule && <HashChip label="Rule ID" value={rule.id} />}</p><pre className="sy-request-json">{JSON.stringify(candidate || rule, null, 2)}</pre></> }]} />
    </div>
  </Drawer>;
}
