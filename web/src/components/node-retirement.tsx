import { useEffect, useState } from 'react';
import { Button, Collapse, Drawer, Popconfirm, Space, Steps } from 'antd';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { CatalogItem } from '../api/inventory';
import type { components, paths } from '../api/schema.gen';
import { HashChip, InlineStateBanner } from './clear-track';

type Node = NonNullable<CatalogItem['node']>;
type Preview = components['schemas']['switchyard.v1.NodeRetirementPreview'];
type Request = components['schemas']['switchyard.v1.RetireNodeRequest'];
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(14000)]),
}) });
const blockerText: Record<string, string> = {
  'operator-managed': '此节点通过控制器配置接入，请联系平台管理员。',
  'not-enrolled': '未找到此节点的接入记录。',
  'authority-changed': '节点的接入身份已变更，请刷新后核对。',
  'native-history': '设备有下发历史，尚未核对设备侧清理。',
  'resource-references': '仍有策略或出口引用此节点。',
  'registered-roles': '此节点仍有已登记设备。',
  'references-unverified': '目前无法核对全部引用。',
  'already-disabled': '此节点已停用。',
};

export function NodeRetirement({ node, onClose, onSessionExpired }: {
  node: Node; onClose: (changed: boolean) => void; onSessionExpired: () => void;
}) {
  const scope = { tenantId: node.tenantId!, nodeId: node.nodeId!, namespaceId: node.namespaceId! };
  const [preview, setPreview] = useState<Preview>();
  const [request, setRequest] = useState<Request>();
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState(false);
  const [done, setDone] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [abort] = useState(() => new AbortController());
  useEffect(() => () => abort.abort(), [abort]);
  const { signal } = abort;
  function fail(error: unknown) {
    if (error instanceof ControlError && error.status === 401) onSessionExpired();
    else setProblem(error);
  }
  async function check() {
    if (busy) return;
    setBusy(true); setProblem(undefined); setPreview(undefined); setRequest(undefined);
    try {
      const { data, response } = await client.POST('/v1/node-enrollment:previewRetirement', { body: scope, signal });
      if (!response.ok) throw new ControlError(response.status);
      if (data?.tenantId !== scope.tenantId || data.nodeId !== scope.nodeId || data.namespaceId !== scope.namespaceId ||
        (data.canRetire && !data.planDigest)) throw new Error('Invalid retirement preview');
      if (!signal.aborted) setPreview(data);
    } catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setBusy(false); }
  }
  async function confirm() {
    if (!preview?.canRetire || !preview.planDigest || busy) return;
    const input = request ?? { ...scope, planDigest: preview.planDigest, operationId: crypto.randomUUID() };
    setRequest(input); setBusy(true); setProblem(undefined);
    try {
      const { data, response } = await client.POST('/v1/node-enrollment:retire', { body: input, signal });
      if (!response.ok) throw new ControlError(response.status);
      if (data?.tenantId !== scope.tenantId || data.nodeId !== scope.nodeId || data.namespaceId !== scope.namespaceId ||
        data.state !== 'disabled' || data.cleanupState !== 'not-verified') throw new Error('Invalid retirement receipt');
      if (!signal.aborted) { setDone(true); setRetry(false); }
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && error.status === 409) {
        setPreview(undefined); setRequest(undefined); setRetry(false);
      } else if (!(error instanceof ControlError) || error.status >= 500) setRetry(true);
      fail(error);
    } finally { if (!signal.aborted) setBusy(false); }
  }
  return <Drawer rootClassName="sy-drawer" open width={560} title="退出节点管理" onClose={() => onClose(done)}
    closable={!busy && !retry} keyboard={!busy && !retry} maskClosable={!busy && !retry}
    footer={<div className="sy-binding-footer"><Space>
      {retry ? <Popconfirm title="节点可能已经停用，关闭后请刷新核对。" onConfirm={() => onClose(true)} okText="关闭" cancelText="继续查看">
        <Button disabled={busy}>放弃并关闭</Button></Popconfirm> : <Button disabled={busy} onClick={() => onClose(done)}>
        {done ? '返回节点列表' : '取消'}</Button>}
      {!done && (!preview?.canRetire ?
        <Button type="primary" loading={busy} onClick={() => void check()}>{preview ? '重新检查' : '检查是否可退出'}</Button> :
        <Button type="primary" danger loading={busy} onClick={() => void confirm()}>{retry ? '重试本次提交' : '确认退出管理'}</Button>)}
    </Space></div>}>
    <div className="sy-binding-flow">
      <Steps size="small" current={preview || done ? 1 : 0} items={[{ title: '检查引用' }, { title: '确认退出' }]} />
      <div className="sy-binding-identity"><strong>{node.alias || node.nodeId}</strong></div>
      {problem !== undefined && <InlineStateBanner status={retry ? 'ack_unknown' : 'unknown'} title={retry ? '未收到服务器确认' :
        problem instanceof ControlError && problem.status === 409 ? '节点或引用已变化，请重新检查。' : controlMessage(problem)} />}
      {done ? <InlineStateBanner status="confirmed" title="已停用，设备侧清理未核对">
        平台已撤销该节点的连接身份。设备上的服务及原有规则请在设备侧核对。
      </InlineStateBanner> : preview?.canRetire ?
        <div className="sy-binding-impact">退出后该节点将停止向平台上报，也无法再接收新策略。</div> : preview &&
        <InlineStateBanner status="unsupported" title="此节点暂时无法退出">
          <ul>{preview.blockers?.map(blocker => <li key={blocker.reason}>{blockerText[blocker.reason ?? ''] ?? '需要先核对节点状态。'}
            {blocker.count ? `（${blocker.count} 项）` : ''}</li>)}</ul>
        </InlineStateBanner>}
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'details', label: '技术详情',
        children: <HashChip label="节点标识" value={scope.nodeId} /> }]} />
    </div>
  </Drawer>;
}
