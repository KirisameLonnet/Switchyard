import type { AddressGroupChange } from '../api/address-group';
import { PolicyConditionSummary } from './policy-condition-summary';

const kinds = { added: '新增', removed: '删除', changed: '修改' };

export function AddressGroupChanges({ changes }: { changes: AddressGroupChange[] }) {
  return <dl className="sy-detail-list">{changes.map(change => <div key={change.id}>
    <dt>{kinds[change.kind]}地址组</dt>
    <dd><strong>{change.id}</strong>
      {!!change.added.length && <div>加入 <PolicyConditionSummary items={change.added} /></div>}
      {!!change.removed.length && <div>移除 <PolicyConditionSummary items={change.removed} /></div>}
    </dd>
  </div>)}</dl>;
}
