import { useEffect, useState } from 'react';
import { Button, Collapse, Form, Input, Select, Space } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage } from '../api/control';
import { readRegisteredSubjects, registeredEgresses, registeredSubjectName } from '../api/object-selection-group';
import { InlineStateBanner } from './clear-track';

export type SelectionGroupFields = { id: string; name: string; members: string[] };
type Choice = { value: string; label: string };
const required = [{ required: true, whitespace: true, message: '请输入分组名称' }];
const membersRequired = [{ required: true, type: 'array' as const, min: 1, message: '至少选择一名成员' }];

function RoleMembers({ value = [], onChange, options, disabled }: {
  value?: string[]; onChange?: (value: string[]) => void;
  options: { label: string; options: Choice[] }[]; disabled: boolean;
}) {
  const missing = value.filter(key => !options.some(node => node.options.some(row => row.value === key)));
  return <Select mode="multiple" aria-label="已登记设备" disabled={disabled} value={value} onChange={onChange}
    placeholder="按节点选择已登记设备" showSearch optionFilterProp="label" maxTagCount="responsive"
    options={[...options, ...(missing.length ? [{ label: '不可用', options: missing.map(key => ({ value: key, label: '不可用设备' })) }] : [])]} />;
}

function OrderedEgresses({ value = [], onChange, options, disabled }: {
  value?: string[]; onChange?: (value: string[]) => void; options: Choice[]; disabled: boolean;
}) {
  function move(from: number, offset: number) {
    const order = [...value];
    const to = from + offset;
    [order[from], order[to]] = [order[to], order[from]];
    onChange?.(order);
  }
  return <div className="sy-binding-flow">
    {value.length > 0 && <dl className="sy-detail-list">{value.map((id, index) => <div key={id}>
      <dt>{index === 0 ? '主出口' : `备选 ${index}`}</dt><dd>
        <Space wrap>{options.find(option => option.value === id)?.label || '不可用出口'}
          {!disabled && <Space.Compact>
            <Button size="small" aria-label="上移出口" disabled={index === 0} onClick={() => move(index, -1)}>↑</Button>
            <Button size="small" aria-label="下移出口" disabled={index === value.length - 1} onClick={() => move(index, 1)}>↓</Button>
            <Button size="small" onClick={() => onChange?.(value.filter(member => member !== id))}>移除</Button>
          </Space.Compact>}
        </Space>
      </dd>
    </div>)}</dl>}
    {!disabled && <Select<string | null> aria-label="添加稳定出口" value={null} showSearch optionFilterProp="label" placeholder="选择稳定出口"
      options={options.filter(option => !value.includes(option.value))} onChange={id => { if (id) onChange?.([...value, id]); }} />}
  </div>;
}

export function ObjectSelectionGroups({ tenantId, resources, disabled }: { tenantId: string; resources: ConsoleResource[]; disabled: boolean }) {
  const [expanded, setExpanded] = useState<string[]>([]);
  const [roles, setRoles] = useState<Map<string, Choice[]>>(new Map());
  const [problem, setProblem] = useState<unknown>();
  const roleOpen = expanded.includes('role');
  const nodes = resources.filter(row => row.kind === 'node' && row.operations.includes('inventory.list-subjects'));
  useEffect(() => {
    if (!roleOpen) return;
    const abort = new AbortController();
    setProblem(undefined);
    void readRegisteredSubjects(tenantId, nodes.map(node => node.resourceId), abort.signal).then(rows => {
      if (abort.signal.aborted) return;
      const groups = new Map<string, Choice[]>();
      for (const [value, row] of rows) {
        const node = row.nodeId!;
        const options = groups.get(node) ?? [];
        options.push({ value, label: `${registeredSubjectName(row)} · ${nodes.find(record => record.resourceId === node)?.alias || node} · ${row.ingressPointId}` });
        groups.set(node, options);
      }
      setRoles(groups);
    }).catch(error => {
      if (abort.signal.aborted) return;
      if (error instanceof ControlError && error.status === 401) location.replace('/login');
      else setProblem(error);
    });
    return () => abort.abort();
  }, [tenantId, resources, roleOpen]);
  const roleOptions = nodes.flatMap(node => roles.get(node.resourceId)?.length ? [{
    label: node.alias || node.resourceId, options: roles.get(node.resourceId)!,
  }] : []);
  const exits = registeredEgresses(resources).map(row => ({ value: row.egressId!, label: row.alias || '未命名稳定出口' }));
  return <Collapse className="sy-binding-details" onChange={setExpanded} items={(['role', 'egress'] as const).map(kind => {
    const role = kind === 'role';
    const label = role ? '设备分组' : '出口分组';
    return { key: kind, label, forceRender: true, children: <>
      {role && problem !== undefined && <InlineStateBanner status="unknown" title={controlMessage(problem)} />}
      <Form.List name={role ? 'roleGroups' : 'egressGroups'}>{(groups, {add,remove}) => <>
        {groups.map(group => <div className="sy-object-group" key={group.key}>
          <Form.Item name={[group.name, 'id']} hidden><Input /></Form.Item>
          <div className="sy-object-group-heading">
            <Form.Item name={[group.name, 'name']} label={`${label}名称`} rules={required}><Input maxLength={120} /></Form.Item>
            {!disabled && <Button type="text" onClick={() => remove(group.name)}>删除分组</Button>}
          </div>
          <Form.Item name={[group.name, 'members']} label={role ? '设备成员' : '出口顺序'} rules={membersRequired}>
            {role ? <RoleMembers options={roleOptions} disabled={disabled} /> : <OrderedEgresses options={exits} disabled={disabled} />}
          </Form.Item>
        </div>)}
        {!groups.length && disabled && <div>尚未设置{label}</div>}
        {!disabled && <Button onClick={() => add({ id: crypto.randomUUID(), name: '', members: [] })}>添加{label}</Button>}
      </>}</Form.List>
    </> };
  })} />;
}
