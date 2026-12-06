import { Button } from 'antd';
import type { ConsoleResource } from '../api/console-directory';
import type { components } from '../api/schema.gen';
import { InlineStateBanner } from './clear-track';

export type EgressReferences = components['schemas']['switchyard.v1.EgressReferences'];

export function EgressReferenceList({ tenantId, resources, references, loading, failed, onRefresh }: {
  tenantId: string; resources: ConsoleResource[]; references?: EgressReferences;
  loading: boolean; failed: boolean; onRefresh: () => void;
}) {
  const resourceName = (id?: string) => resources.find(row => row.resourceId === id)?.alias;
  const revisionLabel = (label: string, rev?: string) => rev && rev !== '0' ? `${label} ${rev}` : undefined;
  return <section aria-label="出口引用" className="sy-binding-flow">
    <h3>出口引用</h3>
    {loading && <div role="status">正在核对引用…</div>}
    {failed && <InlineStateBanner status="unknown" title="暂时无法核对出口引用"
      actions={<Button onClick={onRefresh}>重新核对</Button>} />}
    {references && (!references.inUse ? <div>暂无策略或设备引用</div> : <>
      <InlineStateBanner status="pending" title="此出口仍有引用">
        {references.policies?.some(row => row.publishedRevision && row.publishedRevision !== '0')
          ? '从策略中移除此出口后，请发布新版本。' : references.policies?.length ? '修改或归档引用此出口的草稿。' : ''}
        {references.devices?.length ? '为这些设备更换策略或解绑。' : ''}
      </InlineStateBanner>
      <dl className="sy-detail-list">
        {references.policies?.map(row => <div key={row.resourceId}>
          <dt>{[revisionLabel('已发布版本', row.publishedRevision), revisionLabel('草稿版本', row.draftRevision)].filter(Boolean).join(' · ')}</dt>
          <dd><Button type="link" href={'/policies?' + new URLSearchParams({ tenantId, resourceId: row.resourceId ?? '' })}>
            {resourceName(row.resourceId) || row.name || (row.resourceId ? `未命名策略 · …${row.resourceId.slice(-6)}` : '未命名策略')}
          </Button></dd>
        </div>)}
        {references.devices?.map(row => <div key={`${row.nodeId}/${row.ingressPointId}/${row.subjectId}`}>
          <dt>{resourceName(row.nodeId) || (row.nodeId ? `节点 · …${row.nodeId.slice(-8)}` : '未知节点')} · {row.ingressPointId}</dt>
          <dd><Button type="link" href={'/subjects?' + new URLSearchParams({ tenantId, nodeId: row.nodeId ?? '', roleId: row.subjectId ?? '',
            show: 'policy', ...(row.name && { search: row.name }) })}>
            {row.name || '查看设备策略'}
          </Button></dd>
        </div>)}
      </dl>
      {references.hasHiddenReferences && <div>还有其他引用。请联系有权查看这些资源的同事。</div>}
    </>)}
  </section>;
}
