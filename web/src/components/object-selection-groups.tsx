import { useEffect, useState } from 'react';
import { Button, Select, Space } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError } from '../api/control';
import { readRegisteredSubjects, registeredSubjectName } from '../api/object-selection-group';

type Choice = { value: string; label: string };

export function RoleMembers({ value = [], onChange, options, disabled }: {
  value?: string[]; onChange?: (value: string[]) => void;
  options: { label: string; options: Choice[] }[]; disabled?: boolean;
}) {
  const missing = value.filter(key => !options.some(node => node.options.some(row => row.value === key)));
  return <Select mode="multiple" aria-label="已登记设备" disabled={disabled} value={value} onChange={onChange}
    placeholder="按节点选择已登记设备" showSearch optionFilterProp="label" maxTagCount="responsive"
    options={[...options, ...(missing.length ? [{ label: '不可用', options: missing.map(key => ({ value: key, label: '不可用设备' })) }] : [])]} />;
}

export function OrderedEgresses({ value = [], onChange, options, disabled }: {
  value?: string[]; onChange?: (value: string[]) => void; options: Choice[]; disabled?: boolean;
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

/** Registered devices grouped by node. Loading starts once the choices are needed. */
export function useRoleOptions(tenantId: string, resources: ConsoleResource[], needed: boolean) {
  const [roles, setRoles] = useState<Map<string, Choice[]>>(new Map());
  const [problem, setProblem] = useState<unknown>();
  const nodes = resources.filter(row => row.kind === 'node' && row.operations.includes('inventory.list-subjects'));
  useEffect(() => {
    if (!needed) return;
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
  }, [tenantId, resources, needed]);
  return { problem, options: nodes.flatMap(node => roles.get(node.resourceId)?.length ? [{
    label: node.alias || node.resourceId, options: roles.get(node.resourceId)!,
  }] : []) };
}
