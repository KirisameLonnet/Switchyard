import { SyDrawer } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Space, Steps } from 'antd';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { CatalogItem } from '../api/inventory';
import type { components, paths } from '../api/schema.gen';
import { HashChip, InlineStateBanner, StatusBadge } from './clear-track';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { PFScopeRetirement, type PFScopeRetirementHandle, type PFScopePhase } from './pf-scope-retirement';

type Node = NonNullable<CatalogItem['node']>;
type Preview = components['schemas']['switchyard.v1.NodeRetirementPreview'];
type Request = components['schemas']['switchyard.v1.RetireNodeRequest'];
type Reference = components['schemas']['switchyard.v1.NodeRetirementReference'];
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(14000)]),
}) });
const blockerText: Record<string, string> = {
  'operator-managed': '此节点通过控制器配置接入，请联系平台管理员。',
  'not-enrolled': '未找到此节点的接入记录。',
  'authority-changed': '节点的接入身份已变更，请刷新后核对。',
  'references-unverified': '目前无法核对全部引用。',
  'already-disabled': '此节点已停用。',
};
const platforms: Record<string, string> = { linux: 'Linux', openwrt: 'OpenWrt', opnsense: 'OPNsense' };

export function NodeRetirement({ node, fresh, onClose, onSessionExpired }: {
  node: Node; fresh?: boolean; onClose: (changed: boolean) => void; onSessionExpired: () => void;
}) {
  const scope = { tenantId: node.tenantId!, nodeId: node.nodeId!, namespaceId: node.namespaceId! };
  const [preview, setPreview] = useState<Preview>();
  const [pfPreview, setPFPreview] = useState<components['schemas']['switchyard.v1.PFScopeRetirementPreview']>();
  const [request, setRequest] = useState<Request>();
  const [busy, setBusy] = useState(false);
  const [retry, setRetry] = useState(false);
  const [done, setDone] = useState(false);
  const [problem, setProblem] = useState<unknown>();
  const [pfPhase, setPfPhase] = useState<PFScopePhase>('inactive');
  const pfRef = useRef<PFScopeRetirementHandle>(null);
  const session = useRef<AbortController>();
  useEffect(() => {
    const controller = new AbortController();
    session.current = controller;
    void check(controller.signal);
    return () => controller.abort();
  }, []);
  function fail(error: unknown) {
    if (error instanceof ControlError && error.status === 401) onSessionExpired();
    else setProblem(error);
  }
  async function check(signal = session.current?.signal) {
    if (busy || !signal || signal.aborted) return;
    setBusy(true); setProblem(undefined); setPreview(undefined); setPFPreview(undefined); setRequest(undefined);
    try {
      const { data, response } = await client.POST('/v1/node-enrollment:previewRetirement', { body: scope, signal });
      if (!response.ok) throw new ControlError(response.status);
      if (data?.tenantId !== scope.tenantId || data.nodeId !== scope.nodeId || data.namespaceId !== scope.namespaceId ||
        (data.canRetire && !data.planDigest)) throw new Error('Invalid retirement preview');
      if (!signal.aborted) setPreview(data);
      if (node.platform === 'opnsense' && !data.canRetire && data.blockers?.some(item => item.reason === 'native-history' || item.reason === 'already-disabled')) {
        const pf = await client.POST('/v1/node-enrollment:previewPFScopeRetirement', { body: scope, signal });
        if (!signal.aborted && pf.response.ok && pf.data) setPFPreview(pf.data);
      }
    } catch (error) { if (!signal.aborted) fail(error); }
    finally { if (!signal.aborted) setBusy(false); }
  }
  async function confirm() {
    const signal = session.current?.signal;
    if (!preview?.canRetire || !preview.planDigest || busy || !signal || signal.aborted) return;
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
  function referenceURL(reference: Reference) {
    const scopeQuery = { tenantId: scope.tenantId };
    switch (reference.kind) {
      case 'device': return '/subjects?' + new URLSearchParams({ ...scopeQuery, nodeId: scope.nodeId, roleId: reference.id!, search: reference.name! });
      case 'egress': return '/egresses?' + new URLSearchParams({ ...scopeQuery, egressId: reference.id! });
      case 'object-library': return '/objects?' + new URLSearchParams({ ...scopeQuery, libraryId: reference.id! });
      case 'policy': return '/policies?' + new URLSearchParams({ ...scopeQuery, resourceId: reference.id! });
    }
  }
  const blockers = preview?.blockers ?? [];
  const cleanup = blockers.some(item => item.reason === 'native-history');
  const references = blockers.filter(item => item.reason === 'registered-roles' || item.reason === 'resource-references');
  const system = blockers.filter(item => item.reason && blockerText[item.reason]);
  const step = preview?.canRetire || done ? 2 : cleanup && !references.length && !system.length ? 1 : 0;
  const allowRecheck = !system.some(item => item.reason === 'operator-managed' || item.reason === 'already-disabled' || item.reason === 'not-enrolled');
  const pfActive = !!pfPreview && pfPhase !== 'inactive' && pfPhase !== 'done';
  const pfDone = !!pfPreview && pfPhase === 'done';
  const pfLocked = pfPhase === 'submitting' || pfPhase === 'ack_unknown';
  const pfStep = pfPhase === 'configure' ? 0 : 1;
  const installation = '/installations?' + new URLSearchParams({ tenantId: scope.tenantId });
  const subjectsURL = '/subjects?' + new URLSearchParams({ tenantId: scope.tenantId, nodeId: scope.nodeId });
  const policiesURL = '/policies?' + new URLSearchParams({ tenantId: scope.tenantId });
  return <SyDrawer rootClassName="sy-drawer" open width={620} title="退出节点管理" onClose={() => onClose(done || !!pfPreview?.work)}
    closable={!busy && !retry && !pfLocked} keyboard={!busy && !retry && !pfLocked} maskClosable={!busy && !retry && !pfLocked}
  footer={<div className="sy-binding-footer"><Space>
    {pfDone ? <Button type="primary" onClick={() => onClose(true)}>完成</Button> :
    pfActive ? <>
      {pfPhase === 'ack_unknown' ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）"
        onConfirm={() => onClose(true)} okText="放弃并关闭" cancelText="继续核对">
        <Button>放弃并关闭</Button></Popconfirm> :
        <Button disabled={busy || pfPhase === 'submitting'} onClick={() => onClose(done || !!pfPreview?.work)}>取消</Button>}
      {pfPhase === 'confirm' && <Button disabled={busy} onClick={() => pfRef.current?.back()}>返回修改</Button>}
      <Button type="primary" danger disabled={busy} loading={pfPhase === 'submitting'}
        onClick={() => pfPhase === 'configure' ? pfRef.current?.advance() : pfRef.current?.submit()}>
        {pfPhase === 'configure' ? '下一步' : pfPhase === 'ack_unknown' ? '重试本次提交' : '确认永久停用'}</Button>
    </> : <>
      {retry ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）"
        onConfirm={() => onClose(true)} okText="放弃并关闭" cancelText="继续核对">
        <Button disabled={busy}>放弃并关闭</Button></Popconfirm> :
        <Button disabled={busy} onClick={() => onClose(done || !!pfPreview?.work)}>
          {done ? '返回节点列表' : '取消'}</Button>}
      {!done && preview?.canRetire &&
        <Button type="primary" danger loading={busy} onClick={() => void confirm()}>{retry ? '重试本次提交' : '确认退出管理'}</Button>}
      {!done && !preview?.canRetire && step === 0 && allowRecheck &&
        <Button type="primary" loading={busy} onClick={() => void check()}>重新检查引用</Button>}
      {!done && step === 1 && <>
        {allowRecheck && <Button loading={busy} onClick={() => void check()}>重新检查</Button>}
        <Button type="primary" href={installation}>查看安装记录</Button>
      </>}
    </>}
  </Space></div>}>
    <div className="sy-binding-flow">
      <div className="sy-binding-identity"><div><strong>{node.alias || node.nodeId}</strong>
        {node.platform && <span>{platforms[node.platform] ?? node.platform}</span>}</div>
        {fresh !== undefined && <StatusBadge status={fresh ? 'confirmed' : 'stale'} label={fresh ? '在线' : '采集已过期'} />}</div>
      {pfActive ? <Steps size="small" current={pfStep} items={[{ title: '填写隔离声明' }, { title: '确认永久停用' }]} /> :
      !pfDone ? <Steps size="small" current={step} items={[{ title: '解除业务引用' }, { title: '收回节点规则' }, { title: '确认退出' }]} /> : null}
      {busy && !preview && <InlineStateBanner status="in_progress" title="正在检查节点引用" />}
      {problem !== undefined && <InlineStateBanner status={retry ? 'ack_unknown' : 'unknown'} title={retry ? '未收到服务器确认' :
        problem instanceof ControlError && problem.status === 409 ? '节点或引用已变化，请重新检查。' : controlMessage(problem)}>
        {retry && ACK_UNKNOWN_MESSAGE}</InlineStateBanner>}
      {pfActive || pfDone ? null : done ? <InlineStateBanner status="stale" title="已停用 · 节点侧清理未核对" /> : preview?.canRetire ?
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>撤销节点连接身份后，节点将停止上报和接收策略。历史记录仍可查看。</span></div> : <>
          {system.map(item => <InlineStateBanner key={item.reason} status="unsupported" title={blockerText[item.reason ?? '']} />)}
          {references.map(group => <section key={group.reason}>
            <h3>{group.reason === 'registered-roles' ? '已登记设备' : '策略、出口和对象引用'}</h3>
            {!!group.references?.length ? <ul>{group.references.map(ref => <li key={ref.kind + ref.id!}>
              <a href={referenceURL(ref)} target="_blank" rel="noreferrer">{ref.name}</a>
            </li>)}</ul> : <InlineStateBanner status="pending" title="请联系租户管理员核对引用" />}
            {group.reason === 'registered-roles' && !!group.references?.length &&
              <Button type="link" href={'/subjects?' + new URLSearchParams({ tenantId: scope.tenantId, nodeId: scope.nodeId })}
                target="_blank" rel="noreferrer">查看该节点的设备</Button>}
          </section>)}
          {step === 1 && <InlineStateBanner status="stale" title={fresh === false ? '节点采集已过期，暂时无法核对节点规则' : '收回节点规则后才能退出'}
            actions={<Space size={8}>
              <Button size="small" href={subjectsURL} target="_blank" rel="noreferrer">前往接入角色解绑/撤下</Button>
              <Button size="small" href={policiesURL} target="_blank" rel="noreferrer">前往策略包撤下</Button>
            </Space>}>
            <div>请先在「接入角色」或「策略包」中解绑或撤下仍下发到该节点的策略，并在安装记录中确认节点已清空规则，再返回重新检查。</div>
            <ol style={{ margin: '8px 0 0', paddingLeft: 18 }}>
              <li>在<a href={subjectsURL} target="_blank" rel="noreferrer">接入角色</a>为该节点设备执行「恢复直连（解绑策略）」或「恢复直连（撤下策略）」，或在<a href={policiesURL} target="_blank" rel="noreferrer">策略包</a>移除该节点规则并重新发布。</li>
              <li>打开<a href={installation} target="_blank" rel="noreferrer">安装记录</a>，核对最新撤下或变更已由该节点确认、规则已清空。</li>
              <li>返回此处点击「重新检查」确认可退出。</li>
            </ol>
          </InlineStateBanner>}
        </>}
      {pfPreview && session.current && <PFScopeRetirement ref={pfRef} preview={pfPreview} signal={session.current.signal} onSessionExpired={onSessionExpired}
        onPhaseChange={setPfPhase}
        onChange={work => work ? setPFPreview({ ...pfPreview, work }) : void check()} />}
      <Collapse className="sy-binding-details" size="small" items={[{ key: 'details', label: '技术详情',
        children: <Space direction="vertical" size={8}>
          <HashChip label="节点标识" value={scope.nodeId} />
          {pfPreview?.work?.workId && <HashChip label="退役记录编号" value={pfPreview.work.workId} />}
        </Space> }]} />
    </div>
  </SyDrawer>;
}
