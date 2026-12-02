import { useEffect, useState } from 'react';
import { Button } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import type { components, paths } from '../api/schema.gen';
import { InlineStateBanner } from './clear-track';

const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
}) });
type References = components['schemas']['switchyard.v1.ObjectLibraryReferences'];

export function ObjectLibraryReferenceList({ tenantId, libraryId, resources, refreshKey = 0, onAccessLost }: {
  tenantId: string; libraryId: string; resources: ConsoleResource[];
  refreshKey?: number; onAccessLost: (error: ControlError) => void;
}) {
  const [attempt, setAttempt] = useState(0);
  const [references, setReferences] = useState<References>();
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    const abort = new AbortController();
    setReferences(undefined); setFailed(false);
    void client.GET('/v1/object-library/references', { params: { query: { tenantId, libraryId } }, signal: abort.signal })
      .then(({ data, response }) => {
        if (!response.ok) throw new ControlError(response.status);
        if (!data || data.tenantId !== tenantId || data.libraryId !== libraryId) throw new Error('Unexpected library references');
        if (!abort.signal.aborted) setReferences(data);
      }).catch(error => {
        if (abort.signal.aborted) return;
        if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
        else setFailed(true);
      });
    return () => abort.abort();
  }, [tenantId, libraryId, refreshKey, attempt]);

  const policies = references?.policies ?? [];
  const devices = references?.devices ?? [];
  const name = (id?: string) => resources.find(row => row.resourceId === id)?.alias;
  return <section className="sy-binding-flow" aria-label="对象库引用">
    {!references && !failed && <div role="status">正在核对引用…</div>}
    {failed && <InlineStateBanner status="unknown" title="暂时无法核对对象库引用"
      actions={<Button onClick={() => setAttempt(value => value + 1)}>重新核对</Button>} />}
    {references && !policies.length && !devices.length && !references.hasHiddenReferences && <div>暂无策略或设备引用</div>}
    {(policies.length > 0 || devices.length > 0) && <dl className="sy-detail-list">
      {policies.map(row => <div key={row.resourceId}>
        <dt>{[row.draftRevision && row.draftRevision !== '0' ? '草稿' : '', row.publishedRevision && row.publishedRevision !== '0' ? '已发布' : ''].filter(Boolean).join(' · ')}</dt>
        <dd><Button type="link" href={'/policies?' + new URLSearchParams({ tenantId, resourceId: row.resourceId ?? '' })}>
          {name(row.resourceId) || row.name || '查看策略包'}
        </Button></dd>
      </div>)}
      {devices.map(row => <div key={JSON.stringify([row.nodeId, row.ingressPointId, row.subjectId])}>
        <dt>{name(row.nodeId) || '接入设备'}</dt>
        <dd><Button type="link" href={'/subjects?' + new URLSearchParams({ tenantId, nodeId: row.nodeId ?? '', roleId: row.subjectId ?? '',
          ingressPointId: row.ingressPointId ?? '', show: 'policy' })}>{row.name || '查看设备策略'}</Button></dd>
      </div>)}
    </dl>}
    {references?.hasHiddenReferences && <InlineStateBanner status="unknown" title="存在你无权查看的引用对象，请联系租户管理员核对处理。" />}
  </section>;
}
