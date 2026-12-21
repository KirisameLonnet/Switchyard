import { SyDrawer, SyStepSlide } from './motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Form, Input, Select, Space, Steps } from 'antd';
import { InfoCircleOutlined } from '@ant-design/icons';
import { SyPopconfirm as Popconfirm } from './popup-motion';
import createClient from 'openapi-fetch';
import { ControlError, controlMessage } from '../api/control';
import type { ConsoleResource } from '../api/console-directory';
import { listDevicePolicyEgresses } from '../api/device-policy';
import { egressUnavailableTargets, resolveInitialEgressNodeId } from '../api/egress-onboarding';
import { readInventoryRows, type ObservedInterface } from '../api/inventory';
import type { components, paths } from '../api/schema.gen';
import { ACK_UNKNOWN_MESSAGE } from './ack-unknown';
import { InlineStateBanner } from './clear-track';
import { EgressReferenceList, type EgressReferences } from './egress-references';
import { sameConfirmedEgressInterfaceEvidence } from './interface-confirmation-state';

type Schema = components['schemas'];
type Registration = Schema['switchyard.v1.EgressRegistration'];
type Selection = Schema['switchyard.v1.EgressRegistrationSelection'];
type Draft = { name?: string; selection?: Selection; archive?: boolean };
class EgressInUse extends ControlError {}
const client = createClient<paths>({ fetch: request => fetch(request, {
  cache: 'no-store', credentials: 'same-origin', redirect: 'error',
  signal: AbortSignal.any([request.signal, AbortSignal.timeout(15000)]),
}) });

function readResponse(data: Registration | undefined, response: Response, tenantId: string, resourceId?: string, problem?: unknown) {
  if (response.status === 409 && problem && typeof problem === 'object' && 'reason' in problem && problem.reason === 'EGRESS_IN_USE') {
    throw new EgressInUse(response.status);
  }
  if (!response.ok) throw new ControlError(response.status);
  if (!data?.resourceId || !data.revision || data.tenantId !== tenantId ||
      resourceId && resourceId !== data.resourceId || data.effect !== 'configuration-only-no-native-change') {
    throw new Error('Unexpected egress registration');
  }
  return data;
}
const keyFor = (row: ObservedInterface) => `${row.observation?.namespaceId}/${row.observation?.ingressPointId}/${row.interface?.interfaceId}`;
const familyName = (family?: string) => family === 'ipv4' ? 'IPv4' : family === 'ipv6' ? 'IPv6' : '未知地址族';
const confirmed = (row: ObservedInterface) => row.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED' &&
  row.freshness === 'INVENTORY_FRESHNESS_FRESH';

export function EgressRegistrationDrawer({ tenantId, selected, initialNodeId, resources, editable, onClose, onAccessLost }: {
  tenantId: string; selected?: ConsoleResource; initialNodeId?: string; resources: ConsoleResource[]; editable: boolean;
  onClose: (updated: boolean) => void; onAccessLost: (error: ControlError) => void;
}) {
  const [existing, setExisting] = useState<Registration>();
  const [name, setName] = useState('');
  const [selectSource, setSelectSource] = useState(!selected);
  const nodes = resources.filter(resource => resource.operations.includes('inventory.list-interfaces'));
  const [nodeId, setNodeId] = useState(() => resolveInitialEgressNodeId(nodes, initialNodeId));
  const [interfaceKey, setInterfaceKey] = useState<string>();
  const [interfaces, setInterfaces] = useState<ObservedInterface[]>([]);
  const [pathIds, setPathIds] = useState<string[]>([]);
  const [review, setReview] = useState<Draft>();
  const [problem, setProblem] = useState<unknown>();
  const [unconfirmed, setUnconfirmed] = useState(false);
  const [usable, setUsable] = useState<boolean>();
  const [loading, setLoading] = useState(!!selected);
  const [loadingSource, setLoadingSource] = useState(false);
  const [references, setReferences] = useState<EgressReferences>();
  const [referenceStatus, setReferenceStatus] = useState<'loading' | 'failed'>();
  const [referenceRefresh, setReferenceRefresh] = useState(0);
  const [busy, setBusy] = useState(false);
  const [operationId, setOperationId] = useState(() => crypto.randomUUID());
  const active = useRef<AbortController>();
  const saving = useRef(false);

  function showError(error: unknown) {
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
    else setProblem(error);
  }
  useEffect(() => {
    const abort = new AbortController();
    active.current = abort;
    if (selected) {
      void client.GET('/v1/egress-registration', { params: { query: { tenantId, resourceId: selected.resourceId } }, signal: abort.signal }).then(result => {
        const data = readResponse(result.data, result.response, tenantId, selected.resourceId);
        if (!abort.signal.aborted) { setExisting(data); setName(data.name ?? ''); }
      }).catch(error => { if (!abort.signal.aborted) showError(error); }).finally(() => { if (!abort.signal.aborted) setLoading(false); });
    }
    return () => abort.abort();
  }, [tenantId, selected?.resourceId]);
  useEffect(() => {
    if (!selected || !existing?.revision) return;
    const abort = new AbortController();
    setReferences(undefined); setReferenceStatus('loading');
    void client.GET('/v1/egress-registration/references', { params: { query: { tenantId, resourceId: selected.resourceId } }, signal: abort.signal })
      .then(({ data, response }) => {
        if (!response.ok) throw new ControlError(response.status);
        if (!data || data.tenantId !== tenantId || data.resourceId !== selected.resourceId || data.revision !== existing.revision) throw new Error('Unexpected egress references');
        if (!abort.signal.aborted) { setReferences(data); setReferenceStatus(undefined); }
      }).catch(error => {
        if (abort.signal.aborted) return;
        if (error instanceof ControlError && [401, 403, 404].includes(error.status)) onAccessLost(error);
        else setReferenceStatus('failed');
      });
    return () => abort.abort();
  }, [tenantId, selected?.resourceId, existing?.revision, referenceRefresh]);
  useEffect(() => {
    const ref = existing?.selection?.interface;
    if (!existing?.egressId || !ref?.nodeId || !ref.namespaceId) return;
    const controller = new AbortController();
    setUsable(undefined);
    void listDevicePolicyEgresses(tenantId, ref.nodeId, ref.namespaceId, controller.signal).then(exits => {
      if (!controller.signal.aborted) setUsable(exits.some(exit => exit.egressId === existing.egressId));
    }).catch(error => {
      if (!controller.signal.aborted && error instanceof ControlError && error.status === 401) onAccessLost(error);
    });
    return () => controller.abort();
  }, [tenantId, existing]);
  useEffect(() => {
    setInterfaceKey(undefined); setInterfaces([]); setPathIds([]);
    if (!selectSource || !nodeId) return;
    const abort = new AbortController();
    setLoadingSource(true);
    void readInventoryRows({ kind: 'interfaces', tenantId, nodeId }, abort.signal).then(rows => {
      if (abort.signal.aborted) return;
      const candidates = rows.flatMap(item => item.observedInterface?.egressPaths?.some(path => path.observationId) ?
        [item.observedInterface] : []);
      setInterfaces(candidates);
      const selectable = candidates.filter(confirmed);
      if (selectable.length === 1) choose(selectable[0]);
    }).catch(error => { if (!abort.signal.aborted) showError(error); }).finally(() => { if (!abort.signal.aborted) setLoadingSource(false); });
    return () => abort.abort();
  }, [tenantId, nodeId, selectSource]);

  function choose(row?: ObservedInterface) {
    setInterfaceKey(row ? keyFor(row) : undefined);
    const paths = row?.egressPaths ?? [];
    setPathIds(paths.filter(path => path.family && path.observationId &&
      paths.filter(alternative => alternative.family === path.family).length === 1).map(path => path.observationId!));
  }
  const current = interfaces.find(row => keyFor(row) === interfaceKey);
  const selectedPaths = current?.egressPaths?.filter(path => pathIds.includes(path.observationId ?? '')) ?? [];
  const changed = !selected || name.trim() !== (existing?.name ?? '') || selectSource;
  const canReview = editable && changed && !!name.trim() && (!selectSource || !!current && confirmed(current) && pathIds.length !== 0);

  function reviewDraft() {
    if (!canReview) return;
    const observation = current?.observation;
    const confirmation = current?.identityResolution?.confirmation;
    const iface = current?.interface;
    if (selectSource && (!observation?.nodeId || !observation.namespaceId || !observation.ingressPointId || !observation.sourceKey ||
        !observation.sourceKind || !observation.observationSha256 || !confirmation?.revision || !iface?.interfaceId)) return;
    setProblem(undefined);
    setReview({ name: name.trim(), ...(selectSource && {
      selection: { interface: { nodeId: observation!.nodeId!, namespaceId: observation!.namespaceId!, ingressPointId: observation!.ingressPointId!,
        sourceKind: observation!.sourceKind!, sourceKey: observation!.sourceKey!, interfaceId: iface!.interfaceId! },
      observationSha256: observation!.observationSha256!, confirmationRevision: confirmation!.revision!, pathIds },
    }) });
  }

  async function save() {
    const signal = active.current?.signal;
    if (!signal || !review || saving.current || !editable) return;
    saving.current = true; setBusy(true); setProblem(undefined);
    let activeReview = review;
    let activeOperationId = operationId;
    let activeRow = current;
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          if (selected && existing) {
            const result = await client.POST('/v1/egress-registration:update', { body: {
              tenantId, resourceId: selected.resourceId, expectedRevision: existing.revision!, ...activeReview,
            }, signal });
            readResponse(result.data, result.response, tenantId, selected.resourceId, result.error);
          } else if (activeReview.name && activeReview.selection) {
            const result = await client.POST('/v1/egress-registrations', { body: {
              tenantId, operationId: activeOperationId, name: activeReview.name, selection: activeReview.selection,
            }, signal });
            readResponse(result.data, result.response, tenantId);
          } else return;
          if (!signal.aborted) onClose(true);
          return;
        } catch (error) {
          if (signal.aborted) return;
          if (error instanceof EgressInUse) {
            setReview(undefined); setSelectSource(false); setUnconfirmed(false); setProblem(error);
            setReferences(undefined); setReferenceRefresh(value => value + 1);
            return;
          }
          if (error instanceof ControlError && error.status === 409 && unconfirmed && selected && existing) {
            try {
              const result = await client.GET('/v1/egress-registration', { params: { query: { tenantId, resourceId: selected.resourceId } }, signal });
              const actual = readResponse(result.data, result.response, tenantId, selected.resourceId);
              const matchesPath = !activeReview.selection || JSON.stringify(actual.selection?.pathIds?.slice().sort()) === JSON.stringify(activeReview.selection.pathIds.slice().sort());
              if (BigInt(actual.revision!) === BigInt(existing.revision!) + 1n && matchesPath &&
                  (activeReview.archive ? actual.archived : actual.name === activeReview.name)) { onClose(true); return; }
            } catch (refreshError) { showError(refreshError); return; }
          }
          if (!unconfirmed && attempt < 2 && error instanceof ControlError && error.status === 409 && activeReview.selection && activeRow) {
            let freshRow: ObservedInterface | undefined;
            try {
              const rows = await readInventoryRows({
                kind: 'interfaces',
                tenantId,
                nodeId: activeReview.selection.interface.nodeId,
                namespaceId: activeReview.selection.interface.namespaceId,
              }, signal);
              if (signal.aborted) return;
              freshRow = rows.flatMap(item => item.observedInterface ? [item.observedInterface] : [])
                .find(candidate => sameConfirmedEgressInterfaceEvidence(activeRow!, candidate, activeReview.selection!.pathIds));
            } catch (refreshError) {
              if (signal.aborted) return;
              if (refreshError instanceof ControlError && [401, 403, 404].includes(refreshError.status)) {
                showError(refreshError);
                return;
              }
            }
            if (freshRow) {
              activeReview = {
                ...activeReview,
                selection: { ...activeReview.selection, observationSha256: freshRow.observation!.observationSha256! },
              };
              if (!selected) {
                activeOperationId = crypto.randomUUID();
                setOperationId(activeOperationId);
              }
              activeRow = freshRow;
              setReview(activeReview);
              setInterfaces(prev => prev.map(row => keyFor(row) === keyFor(freshRow!) ? freshRow! : row));
              continue;
            }
          }
          showError(error);
          setUnconfirmed(!(error instanceof ControlError) || error.status >= 500);
          return;
        }
      }
    } finally { saving.current = false; if (!signal.aborted) setBusy(false); }
  }

  const nodeName = nodes.find(resource => resource.resourceId === nodeId)?.alias || nodeId;
  const unavailableTargets = egressUnavailableTargets(tenantId, existing?.selection?.interface?.nodeId, existing?.egressId);
  return <SyDrawer rootClassName="sy-drawer" open width={580} title={selected ? '稳定出口详情' : '新建稳定出口'}
    onClose={busy || unconfirmed ? undefined : () => onClose(false)} closable={!busy && !unconfirmed} maskClosable={!busy && !unconfirmed} keyboard={!busy && !unconfirmed}
    footer={<div className="sy-binding-footer"><Space>
      {unconfirmed ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" onConfirm={() => onClose(true)} okText="放弃并关闭" cancelText="继续核对">
        <Button disabled={busy}>放弃并关闭</Button>
      </Popconfirm> : <Button disabled={busy} onClick={review ? () => {
        setReview(undefined); setProblem(undefined); setOperationId(crypto.randomUUID());
      } : () => onClose(false)}>{review ? '返回修改' : '关闭'}</Button>}
      {editable && <Button type="primary" danger={!!review?.archive} loading={busy} disabled={loading || (!review && !canReview)} onClick={() => {
        if (review) void save(); else reviewDraft();
      }}>{unconfirmed ? '重试本次提交' : review?.archive ? '确认归档' : review ? '保存配置' : '预览变更'}</Button>}
    </Space></div>}>
    <div className="sy-binding-flow">
      {editable && <Steps size="small" current={review ? 1 : 0} items={[{ title: '配置' }, { title: '确认变更' }]} />}
      {problem !== undefined && <InlineStateBanner status={unconfirmed ? 'ack_unknown' : 'unknown'} title={unconfirmed ? '未收到服务器确认' :
        problem instanceof EgressInUse ? '出口已有引用，请查看下方的策略和设备。' :
        problem instanceof ControlError && problem.status === 409 ? '出口或接口已更新，请重新打开后再试。' : controlMessage(problem)}>
        {unconfirmed && ACK_UNKNOWN_MESSAGE}
      </InlineStateBanner>}
      <SyStepSlide step={review ? 'review' : 'config'} index={Number(!!review)}>{review ? <>
        <dl className="sy-detail-list">
          <div><dt>出口</dt><dd>{review.name || existing?.name}</dd></div>
          {review.selection && <div><dt>来源</dt><dd>{nodeName} · {current?.interface?.nativeName}</dd></div>}
          {review.selection && <div><dt>地址族</dt><dd>{selectedPaths.map(path => familyName(path.family)).join(' / ')}</dd></div>}
        </dl>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>{review.archive
          ? `归档后将从稳定出口列表隐藏「${review.name || existing?.name || '此出口'}」，新策略无法再选用此出口。历史版本与审计记录仍可查询，设备现有连接不受影响。`
          : '保存出口配置，设备当前的上网路径保持原样。'}</span></div>
      </> : <Form layout="vertical">
        <Form.Item label="出口名称"><Input value={name} onChange={event => setName(event.target.value)} disabled={!editable || loading} maxLength={128} /></Form.Item>
        {!selectSource && existing && <>
          <dl className="sy-detail-list">
            <div><dt>所在节点</dt><dd>{nodes.find(resource => resource.resourceId === existing.selection?.interface?.nodeId)?.alias || existing.selection?.interface?.nodeId}</dd></div>
            <div><dt>出口接口</dt><dd>{existing.nativeName}</dd></div>
            <div><dt>地址族</dt><dd>{existing.observedPaths?.map(path => familyName(path.family)).join(' / ')}</dd></div>
            <div><dt>策略可用性</dt><dd>{usable === true ? '可用于该节点的策略' : usable === false ? <>
              暂不能在本节点策略中直接选用：若用于本节点设备，请先确认节点已完成首次配置核对（<a href={unavailableTargets.nodeCheckURL}>前往设备策略核对</a>）；若用于其他节点经此出口上网，请使用<a href={unavailableTargets.crossSiteURL}>跨站路径核对</a>。
            </> : '尚未核对'}</dd></div>
          </dl>
          {editable && <Space><Button disabled={!references || !!references.inUse} onClick={() => setSelectSource(true)}>更换来源</Button>
            <Button disabled={!references || !!references.inUse} onClick={() => setReview({ archive: true })}>归档</Button></Space>}
        </>}
        {selectSource && <>
          <Form.Item label="所在节点"><Select value={nodeId || undefined} onChange={setNodeId} options={nodes.map(resource =>
            ({ value: resource.resourceId, label: resource.alias || resource.resourceId }))} /></Form.Item>
          <Form.Item label="出口接口"><Select value={interfaceKey} loading={loadingSource} onChange={value => choose(interfaces.find(row => keyFor(row) === value))}
            options={interfaces.map(row => {
              const label = row.interface?.nativeDescription || row.interface?.nativeName || '未命名接口';
              return { value: keyFor(row), label: confirmed(row) ? label : `${label} · 待确认`, disabled: !confirmed(row) };
            })} /></Form.Item>
          {nodeId && !loadingSource && !interfaces.some(confirmed) && <div className="sy-binding-impact">
            <InfoCircleOutlined aria-hidden />
            <span>{interfaces.length ? '该节点的出口接口尚未确认，确认后才可登记为稳定出口。' : '该节点暂未采集到可用出口接口，请先检查节点采集状态并确认接口。'}
              {' '}<a href={'/nodes?' + new URLSearchParams({ tenantId, nodeId })}>查看并确认接口</a></span>
          </div>}
          {current && <Form.Item label="可用地址族"><Select mode="multiple" value={pathIds} onChange={values => {
            const kept = new Map<string, string>();
            for (const id of values) {
              const path = current.egressPaths?.find(candidate => candidate.observationId === id);
              if (path?.family) kept.set(path.family, id);
            }
            setPathIds([...kept.values()]);
          }} options={(current.egressPaths ?? []).map(path => ({
            label: `${familyName(path.family)}${current.egressPaths?.filter(candidate => candidate.family === path.family).length && current.egressPaths.filter(candidate => candidate.family === path.family).length > 1 && path.gateway ? ' · ' + path.gateway : ''}`, value: path.observationId,
          }))} /></Form.Item>}
        </>}
      </Form>}
      {selected && existing && !review && !selectSource && <EgressReferenceList tenantId={tenantId} resources={resources}
        references={references} loading={referenceStatus === 'loading'} failed={referenceStatus === 'failed'}
        onRefresh={() => setReferenceRefresh(value => value + 1)} />}</SyStepSlide>
    </div>
  </SyDrawer>;
}
