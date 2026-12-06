import { Select } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import { resourceGroup, resourceLabel } from '../api/resource-label';

export function ResourceSelect({ resources, value, onChange, label = '对象' }: {
  resources: ConsoleResource[]; value?: string; onChange?: (value: string) => void; label?: string;
}) {
  const groups = [...new Set(resources.map(resourceGroup))];
  return <Select className="sy-resource-select" aria-label={label} placeholder={`选择${label}`} showSearch optionFilterProp="label" value={value} onChange={onChange}
    options={groups.map(group => ({ label: group, options: resources.filter(r => resourceGroup(r) === group).map(r => ({ label: resourceLabel(r, resources), value: r.resourceId, title: r.resourceId })) }))} />;
}
