import { SyDrawer, SyDrawerPresence, SyEmptyDataSwap, SyStepSlide, SyTabs } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { Button, Collapse, Descriptions, Dropdown, Empty, Input, Modal, Select, Space, Table, Tooltip } from 'antd';
import { InfoCircleOutlined, SearchOutlined } from '@ant-design/icons';
import type { ColumnsType } from 'antd/es/table';
import { useConsoleDirectory, type ConsoleResource } from '../api/console-directory';
import { ControlError, logout } from '../api/control';
import { egressCreateURL } from '../api/egress-onboarding';
import { confirmInterface, confirmationRequest, inventoryMessage, listInventory, readInventoryRows } from '../api/inventory';
import type { CatalogItem, CatalogKind, CatalogPage, ConfirmationRequest, InventoryQuery, ObservedInterface } from '../api/inventory';
import { nodeLabel } from '../api/resource-label';
import { ConsoleLayout } from '../components/console-layout';
import { BindingWorkbench } from '../components/binding-workbench';
import { DiscoveredClients } from '../components/discovered-clients';
import { sameObservedInterfaceIdentity } from '../components/interface-confirmation-state';
import { NodeEnrollment } from '../components/node-enrollment';
import { NativePolicyImport } from '../components/native-policy-import';
import { NodeRetirement } from '../components/node-retirement';
import { NodeTopology } from '../components/node-topology';
import { TopologyPathCheck } from '../components/topology-path-check';
import { DNSDiagnostic } from '../components/dns-diagnostic';
import { RoleAliasEditor } from '../components/role-alias-editor';
import { DevicePolicyWorkbench } from '../components/device-policy-workbench';
import { DevicePolicyBatch } from '../components/device-policy-batch';
import { deviceSubject, openDevicePolicy, publishedExitName } from '../api/device-policy';
import { TrafficDiagnosticDrawer, type TrafficContext } from '../components/traffic-diagnostic';
import { CursorPager, FloatingBatchBar, HashChip, InlineStateBanner, PathRibbon, StatusBadge } from '../components/clear-track';
import { bindingStatus, getBindings, roleSubject, subjectKey, type BindingSummary } from '../api/role-binding';

export const FIRST_USE_ONBOARDING_STEPS = [
  '① 接入节点：前往「节点与接口」接入路由器节点。',
  '② 确认接口并登记稳定出口：确认节点接口对应关系，并将外网接口登记为稳定出口。',
  '③ 登记设备并设置策略：回到本页登记发现的设备，再设置上网策略。',
] as const;

export function hasTenantNodes(resources: Pick<ConsoleResource, 'kind' | 'operations'>[]): boolean {
  return resources.some(resource =>
    resource.kind === 'node' ||
    resource.operations.includes('inventory.list-subjects') ||
    resource.operations.includes('inventory.list-interfaces'),
  );
}

export function collectInterfaceNamespaces(items: CatalogItem[], previous: string[] = []): string[] {
  const namespaces = new Set(previous.map(item => item.trim()).filter(Boolean));
  for (const item of items) {
    const namespace = item.observedInterface?.observation?.namespaceId?.trim();
    if (namespace) namespaces.add(namespace);
  }
  return [...namespaces].sort((first, second) => first.localeCompare(second));
}

export function shouldShowNamespaceFilter(namespaces: string[], activeFilter: string): boolean {
  return namespaces.length > 1 || activeFilter.trim().length > 0;
}

export const BATCH_SELECTION_MUTEX_TOOLTIP = '普通终端设备与聚合设备（整接口）需分别批量配置，不可混选。';

export function describeBatchSelectionConstraint(items: CatalogItem[], selectedRoles: CatalogItem[]): {
  hasMixedTypes: boolean;
  selectedKind?: 'device' | 'aggregate';
  tooltip: string;
  banner?: string;
} {
  let hasDevice = false;
  let hasAggregate = false;
  for (const item of items) {
    if (!item.subject) continue;
    if (item.subject.registeredClient) hasDevice = true;
    else hasAggregate = true;
  }
  const hasMixedTypes = hasDevice && hasAggregate;
  if (!selectedRoles.length) {
    return { hasMixedTypes, tooltip: BATCH_SELECTION_MUTEX_TOOLTIP };
  }
  const selectedKind = selectedRoles[0]?.subject?.registeredClient ? 'device' : 'aggregate';
  if (!hasMixedTypes) {
    return { hasMixedTypes: false, selectedKind, tooltip: BATCH_SELECTION_MUTEX_TOOLTIP };
  }
  const banner = selectedKind === 'device'
    ? '已选普通终端设备；聚合设备（整接口）使用独立的接口绑定流程，需分别批量配置，不可混选。'
    : '已选聚合设备（整接口）；普通终端设备使用独立的设备策略流程，需分别批量配置，不可混选。';
  return { hasMixedTypes: true, selectedKind, tooltip: BATCH_SELECTION_MUTEX_TOOLTIP, banner };
}

export type InventoryEmptyState = {
  description: string;
  action?: { kind: 'clear-search' | 'enroll' | 'discovered' | 'clear-namespace' | 'refresh' | 'nodes'; label: string };
};

export function describeInventoryEmptyState(input: {
  kind: CatalogKind;
  complete: boolean;
  search?: string;
  namespaceFilter?: string;
  canEnroll?: boolean;
  hasNode?: boolean;
}): InventoryEmptyState {
  if (!input.complete) {
    return {
      description: '暂未采集到完整记录，请稍后刷新查看。',
      action: { kind: 'refresh', label: '刷新' },
    };
  }
  if (input.kind === 'nodes') {
    const query = input.search?.trim();
    if (query) {
      return {
        description: `没有匹配「${query}」的节点。`,
        action: { kind: 'clear-search', label: '清空搜索' },
      };
    }
    return input.canEnroll
      ? {
        description: '当前租户尚未接入节点。接入路由器节点后，即可采集接口、登记稳定出口并为设备设置上网策略。',
        action: { kind: 'enroll', label: '接入节点' },
      }
      : {
        description: '当前租户尚未接入节点。请联系管理员先接入节点后再查看。',
      };
  }
  if (input.kind === 'subjects') {
    const query = input.search?.trim();
    if (query) {
      return {
        description: `没有匹配「${query}」的已登记设备。`,
        action: { kind: 'clear-search', label: '清空搜索' },
      };
    }
    return {
      description: '当前节点暂无已登记设备。请先在「发现的设备」中登记终端设备，再为其设置上网策略。',
      action: { kind: 'discovered', label: '前往发现的设备' },
    };
  }
  if (!input.hasNode) {
    return {
      description: '当前租户尚未接入可查看接口的节点。请先接入节点，待节点采集接口后再确认对应关系。',
      action: { kind: 'nodes', label: '查看节点列表' },
    };
  }
  const ns = input.namespaceFilter?.trim();
  if (ns) {
    return {
      description: `命名空间「${ns}」下暂无接口记录。`,
      action: { kind: 'clear-namespace', label: '清除命名空间筛选' },
    };
  }
  return {
    description: '当前节点尚未采集到接口记录。请确认节点在线运行并完成首次采集后刷新查看。',
    action: { kind: 'refresh', label: '刷新接口' },
  };
}

type Fields = { tenantId: string; nodeId?: string; namespaceId?: string; ingressPointId?: string; query?: string };
type Result = { query: InventoryQuery; page: CatalogPage; token?: string; previousTokens: (string | undefined)[]; stale?: boolean };
type Consent = { row: ObservedInterface; request: ConfirmationRequest; problem?: unknown; state: 'review' | 'unknown' | 'failed' };
const fresh = 'INVENTORY_FRESHNESS_FRESH';
const identityLabels: Record<string, string> = {
  INVENTORY_IDENTITY_STATE_UNOBSERVED: '暂未采集', INVENTORY_IDENTITY_STATE_MISSING: '接口已缺失', INVENTORY_IDENTITY_STATE_STALE: '需重新确认',
  INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION: '待确认', INVENTORY_IDENTITY_STATE_CONFIRMED: '已确认',
};
const managementLabels: Record<string, string> = { MANAGEMENT_STATE_UNMANAGED: '未接管', MANAGEMENT_STATE_MANAGED: '已接管' };
const sourceLabels: Record<string, string> = { INVENTORY_SOURCE_KIND_LINUX_NETLINK: 'Linux netlink', INVENTORY_SOURCE_KIND_OPENWRT_NETIFD: 'OpenWrt netifd', INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD: 'OPNsense configd' };
const linkLabels: Record<string, string> = { INVENTORY_LINK_STATE_UP: '已连通', INVENTORY_LINK_STATE_DOWN: '未连通' };
const formatFamilies = (families?: string[]) => families?.map(family => family === 'ipv4' ? 'IPv4' : family === 'ipv6' ? 'IPv6' : family).join(' / ') || '未知';
const value = (text?: string) => text || '未知';
const label = (labels: Record<string, string>, key?: string, fallback = '未知') => key && Object.hasOwn(labels, key) ? labels[key] : fallback;
const scopeURL = (route: string, tenantId?: string, nodeId?: string) => `${route}?${new URLSearchParams({ tenantId: tenantId ?? '', ...(nodeId ? { nodeId } : {}) })}`;

export default function InventoryPage() {
  const directory = useConsoleDirectory();
  const roles = location.pathname === '/subjects';
  const [subjectTab, setSubjectTab] = useState('registered');
  const [auxiliary, setAuxiliary] = useState(() => {
    const view = new URLSearchParams(location.search).get('view');
    return view === 'dns' || view === 'links' ? view : '';
  });
  const [kind, setKind] = useState<CatalogKind>(() => roles ? 'subjects' : new URLSearchParams(location.search).get('nodeId') ? 'interfaces' : 'nodes');
  const [nodeFilter, setNodeFilter] = useState('');
  const [namespaceFilter, setNamespaceFilter] = useState('');
  const [observedNamespaces, setObservedNamespaces] = useState<string[]>([]);
  const [nodeSearch, setNodeSearch] = useState('');
  const [enrolling, setEnrolling] = useState(false);
  const [nativeNode, setNativeNode] = useState<CatalogItem['node']>();
  const [retiring, setRetiring] = useState<CatalogItem['node']>();
  const [nodeObservations, setNodeObservations] = useState<Record<string, { source?: string; at?: string; fresh: boolean }>>({});
  const [result, setResult] = useState<Result>();
  const [problem, setProblem] = useState<unknown>();
  const [busy, setBusy] = useState<'load' | 'confirm' | 'logout'>();
  const [selected, setSelected] = useState<ObservedInterface>();
  const [consent, setConsent] = useState<Consent>();
  const [notice, setNotice] = useState<string>();
  const [confirmedNodeId, setConfirmedNodeId] = useState<string>();
  const [bindings, setBindings] = useState<BindingSummary[]>([]);
  const [selectedRoles, setSelectedRoles] = useState<CatalogItem[]>([]);
  const [workbench, setWorkbench] = useState<CatalogItem[]>();
  const [deviceBatch, setDeviceBatch] = useState<NonNullable<CatalogItem['subject']>[]>();
  const [devicePolicy, setDevicePolicy] = useState<CatalogItem['subject']>();
  const [traffic, setTraffic] = useState<TrafficContext>();
  const [renaming, setRenaming] = useState<CatalogItem['subject']>();
  const [roleNode, setRoleNode] = useState('');
  const [roleSearch, setRoleSearch] = useState(() => new URLSearchParams(location.search).get('search')?.slice(0, 256) ?? '');
  const [clock, setClock] = useState(Date.now());
  const sequence = useRef(0);
  const request = useRef<AbortController>();
  const roleSearchTimer = useRef<ReturnType<typeof setTimeout>>();
  const openFromLink = useRef(new URLSearchParams(location.search).get('show') === 'policy');
  const [initial] = useState(() => {
    const params = new URLSearchParams(location.search);
    return Object.fromEntries(['tenantId', 'nodeId', 'roleId', 'ingressPointId', 'applyPolicyId', 'subjectId', 'source', 'policyId', 'egressId']
      .map(key => [key, params.get(key)?.slice(0, 1024) ?? '']));
  });
  useEffect(() => {
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => { clearInterval(timer); clearTimeout(roleSearchTimer.current); sequence.current++; request.current?.abort(); };
  }, []);
  useEffect(() => {
    if ((roles && subjectTab === 'discovered') || (!roles && auxiliary)) return;
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const operation = kind === 'subjects' ? 'inventory.list-subjects' : 'inventory.list-interfaces';
    const nodes = directory.resources.filter(r => r.operations.includes(operation));
    const nodeId = nodeFilter || initial.nodeId || nodes[0]?.resourceId || '';
    setNodeFilter(nodeId);
    if (roles) setRoleNode(nodeId);
    if (kind === 'nodes' || nodeId) void search({ tenantId: directory.tenantId, nodeId });
  }, [directory, kind, subjectTab, auxiliary]);

  useEffect(() => {
    if (!result || result.query.kind !== 'nodes') return;
    const controller = new AbortController();
    setNodeObservations({});
    void Promise.allSettled(result.page.items.flatMap(({ node }) =>
      node?.nodeId && directory.resources.some(resource => resource.resourceId === node.nodeId && resource.operations.includes('inventory.list-interfaces')) ?
        [listInventory({ tenantId: result.query.tenantId, kind: 'interfaces', nodeId: node.nodeId, namespaceId: node.namespaceId }, controller.signal).then(page => {
          const observations = page.items.flatMap(item => item.observedInterface ? [item.observedInterface] : []);
          const latest = observations.sort((first, second) => Date.parse(second.observation?.observedAt ?? '') - Date.parse(first.observation?.observedAt ?? ''))[0];
          if (!controller.signal.aborted) setNodeObservations(previous => ({ ...previous, [node.nodeId!]: {
            source: latest?.observation?.sourceKind, at: latest?.observation?.observedAt,
            fresh: latest?.freshness === fresh,
          } }));
        })] : []));
    return () => controller.abort();
  }, [result, directory.resources]);

  function clear() {
    clearTimeout(roleSearchTimer.current);
    sequence.current++;
    request.current?.abort();
    setBindings([]); setSelectedRoles([]); setWorkbench(undefined); setDevicePolicy(undefined); setDeviceBatch(undefined); setRenaming(undefined); setTraffic(undefined);
    setResult(undefined); setSelected(undefined); setConsent(undefined); setProblem(undefined); setNotice(undefined); setConfirmedNodeId(undefined); setBusy(undefined); setEnrolling(false); setNativeNode(undefined); setRetiring(undefined);
  }

  function nextRequest() {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    return { controller, current: ++sequence.current };
  }

  async function load(query: InventoryQuery, token?: string, previousTokens: (string | undefined)[] = [], previous?: Result) {
    const { controller, current } = nextRequest();
    setBusy('load'); setProblem(undefined); setSelected(undefined); setResult(previous);
    setBindings([]); setSelectedRoles([]);
    try {
      const page = await listInventory(query, controller.signal, token);
      if (current !== sequence.current) return;
      if (token && previous && page.snapshotHash !== previous.page.snapshotHash) throw new ControlError(409);
      setResult({ query, token, previousTokens, page });
      if (query.kind === 'interfaces') {
        setObservedNamespaces(prev => collectInterfaceNamespaces(page.items, query.nodeId === previous?.query.nodeId ? prev : []));
      }
      setBusy(undefined);
      if (query.kind === 'subjects' && openFromLink.current && initial.roleId) {
        const matches = (item: CatalogItem) => item.subject?.subjectId === initial.roleId &&
          (!initial.ingressPointId || item.subject?.ingressPointId === initial.ingressPointId);
        const row = page.items.find(matches) ?? (await readInventoryRows({ ...query, search: undefined,
          ingressPointId: initial.ingressPointId || undefined }, controller.signal)).find(matches);
        if (current !== sequence.current) return;
        openFromLink.current = false;
        if (row) openRole(row);
        else setNotice('没有找到此接入角色。');
      }
      const aggregate = query.kind === 'subjects' ? page.items : [];
      if (aggregate.length) {
        try {
          const summaries = await getBindings(aggregate.map(roleSubject), controller.signal, aggregate.some(row => row.subject?.registeredClient));
          if (current === sequence.current) setBindings(summaries);
        } catch (error) {
          if (current !== sequence.current) return;
          if (error instanceof ControlError && error.status === 401) throw error;
        }
      }
    } catch (error) {
      if (current !== sequence.current) return;
      setProblem(error);
      // A failed refresh retains a labelled last observation. Losing access,
      // scope, or snapshot continuity removes protected rows immediately.
      setResult(previous && !token && !(error instanceof ControlError && [400, 401, 403, 404, 409].includes(error.status)) ? { ...previous, stale: true } : undefined);
    } finally { if (current === sequence.current) setBusy(undefined); }
  }

  function search(fields: Fields) {
    const query: InventoryQuery = { tenantId: directory.tenantId, kind,
      ...(kind !== 'nodes' ? { nodeId: fields.nodeId?.trim() } : {}),
      ...(kind === 'interfaces' && fields.namespaceId?.trim() ? { namespaceId: fields.namespaceId.trim() } : {}),
      ...(kind === 'subjects' && fields.ingressPointId?.trim() ? { ingressPointId: fields.ingressPointId.trim() } : {}),
      ...(kind === 'subjects' && (fields.query ?? roleSearch).trim() ? { search: (fields.query ?? roleSearch).trim() } : {}),
    };
    setNotice(undefined);
    setConfirmedNodeId(undefined);
    return load(query);
  }

  function openNode(row: CatalogItem) {
    clear(); setNodeFilter(row.node?.nodeId ?? ''); setNamespaceFilter(''); setObservedNamespaces([]); setKind('interfaces');
  }

  function openRole(row: CatalogItem) {
    if (row.subject?.registeredClient) setDevicePolicy(row.subject);
    else setWorkbench([row]);
  }

  async function openRoleTraffic(row: CatalogItem, summary?: BindingSummary) {
    if (!row.subject) return;
    const { controller, current } = nextRequest();
    setProblem(undefined); setBusy('load');
    try {
      const subject = deviceSubject(row.subject);
      const identity = { tenantId: subject.tenantId, nodeId: subject.nodeId, roleId: subject.subjectId, ingressPointId: subject.ingressPointId,
        deviceName: row.subject.alias || row.subject.observedName || row.subject.observedAddresses?.[0] || '接入设备',
        nodeName: nodeLabel(directory.resources, subject.nodeId) };
      if (summary?.devicePolicy?.managed) {
        const policy = await openDevicePolicy(subject, controller.signal);
        const install = policy.installation;
        if (current !== sequence.current) return;
        if ((policy.binding?.managed || policy.mesh?.paths?.paths?.length) && policy.namespaceId && install?.resourceId && install.workId && install.revision) {
          setTraffic({ ...identity, namespaceId: policy.namespaceId, resourceId: install.resourceId, workId: install.workId, revision: install.revision });
          return;
        }
      } else if (summary?.current?.binding.managed && summary?.work?.bindingInstallation?.namespaceId) {
        setTraffic({ ...identity, namespaceId: summary.work.bindingInstallation.namespaceId, resourceId: summary.current.resourceId,
          workId: summary.work.workId, revision: summary.work.revision });
        return;
      }
      setNotice('当前设备还没有可查询的策略版本。');
    } catch (error) { if (current === sequence.current) roleEditorAccessLost(error); }
    finally { if (current === sequence.current) setBusy(undefined); }
  }

  function closeRoleEditor() {
    setDevicePolicy(undefined);
    setDeviceBatch(undefined);
    setWorkbench(undefined);
    if (result) void load(result.query, result.token, result.previousTokens, result);
  }

  function roleEditorAccessLost(error: unknown) {
    if (error instanceof ControlError && error.status === 401) { clear(); location.replace('/login'); return; }
    setDevicePolicy(undefined);
    setWorkbench(undefined);
    setTraffic(undefined);
    setProblem(error);
  }

  function review(row: ObservedInterface) {
    try { setConsent({ row, request: confirmationRequest(row, crypto.randomUUID()), state: 'review' }); }
    catch (error) { setProblem(error); }
  }

  async function commitConfirmation() {
    if (!consent || !result) return;
    const original = consent, previous = result;
    const { controller, current } = nextRequest(); setBusy('confirm');
    let activeRow = original.row;
    let activeRequest = original.request;
    try {
      for (let attempt = 0; ; attempt++) {
        try {
          await confirmInterface(activeRequest, controller.signal);
          if (current !== sequence.current) return;
          setConsent(undefined); setSelected(undefined);
          setNotice('已保存接口确认');
          setConfirmedNodeId(original.request.nodeId);
          await load(previous.query);
          return;
        } catch (error) {
          if (current !== sequence.current) return;
          if (original.state === 'review' && attempt < 2 && error instanceof ControlError && error.status === 409) {
            let freshRow: ObservedInterface | undefined;
            try {
              const rows = await readInventoryRows({
                kind: 'interfaces',
                tenantId: activeRequest.tenantId,
                nodeId: activeRequest.nodeId,
                namespaceId: activeRequest.namespaceId,
              }, controller.signal);
              if (current !== sequence.current) return;
              freshRow = rows.flatMap(item => item.observedInterface ? [item.observedInterface] : [])
                .find(candidate => sameObservedInterfaceIdentity(activeRow, candidate));
            } catch (refreshError) {
              if (current !== sequence.current) return;
              if (refreshError instanceof ControlError && [401, 403].includes(refreshError.status)) {
                setConsent(undefined); setResult(undefined); setSelected(undefined); setProblem(refreshError);
                return;
              }
            }
            if (freshRow) {
              const nextReq = confirmationRequest(freshRow, crypto.randomUUID());
              activeRow = freshRow; activeRequest = nextReq;
              setSelected(prev => prev?.interface?.interfaceId === freshRow.interface?.interfaceId ? freshRow : prev);
              setConsent({ row: freshRow, request: nextReq, state: 'review' });
              continue;
            }
          }
          const rejected = error instanceof ControlError && [400, 401, 403, 409, 412].includes(error.status);
          if (error instanceof ControlError && [401, 403].includes(error.status)) {
            setConsent(undefined); setResult(undefined); setSelected(undefined); setProblem(error);
          } else { setConsent({ row: activeRow, request: activeRequest, problem: error, state: rejected ? 'failed' : 'unknown' }); }
          return;
        }
      }
    } finally { if (current === sequence.current) setBusy(undefined); }
  }

  async function exitSession() {
    const { current } = nextRequest(); setBusy('logout');
    try { await logout(); location.assign('/login'); }
    catch (error) { if (current === sequence.current) { setProblem(error); setResult(undefined); setSelected(undefined); setConsent(undefined); setBusy(undefined); } }
  }

  const expired = !!result && (result.stale || clock - result.page.fetchedAt > 120000);
  const rowExpired = (row: ObservedInterface) => expired || row.freshness !== fresh || clock - Date.parse(row.observation?.observedAt ?? '') >= 120000;
  const canConfirm = (row: ObservedInterface) => !rowExpired(row) && !!row.observation?.nativeVersion && ['INVENTORY_IDENTITY_STATE_REQUIRES_CONFIRMATION', 'INVENTORY_IDENTITY_STATE_STALE'].includes(row.identityResolution?.state ?? '');
  const canRetire = directory.resources.some(resource => resource.resourceId === directory.tenantId && resource.operations.includes('manage-tenant'));
  const platforms: Record<string, string> = {
    linux: 'Linux', openwrt: 'OpenWrt', opnsense: 'OPNsense',
    INVENTORY_SOURCE_KIND_LINUX_NETLINK: 'Linux', INVENTORY_SOURCE_KIND_OPENWRT_NETIFD: 'OpenWrt',
    INVENTORY_SOURCE_KIND_OPNSENSE_CONFIGD: 'OPNsense',
  };
  const columns: ColumnsType<CatalogItem> = kind === 'nodes' ? [
    { title: '节点', key: 'node', render: (_, row) => {
      const node = row.node;
      const duplicate = node?.alias && result?.page.items.some(item => item.id !== row.id && item.node?.alias === node.alias);
      return <span className="sy-ident__alias">{value(node?.alias || node?.nodeId)}{duplicate && <small className="sy-node-discriminator"> {node?.nodeId?.slice(-8)}</small>}</span>;
    } },
    { title: '系统', key: 'platform', render: (_, row) => label(platforms, row.node?.platform || nodeObservations[row.node?.nodeId ?? '']?.source, '待采集') },
    { title: '采集状态', key: 'connection', render: (_, row) => {
      const observation = nodeObservations[row.node?.nodeId ?? ''];
      if (row.node?.connectionState === 'credential-expired') return <StatusBadge status="stale" label="连接证书过期" />;
      if (!observation?.at) return <StatusBadge status="unknown" label="待采集" />;
      const current = observation.fresh && clock - Date.parse(observation.at) < 120000;
      return <StatusBadge status={current ? 'confirmed' : 'stale'} label={current ? '采集正常' : '采集已过期'} />;
    } },
    { title: '最近采集', key: 'collected', render: (_, row) => {
      const at = nodeObservations[row.node?.nodeId ?? '']?.at;
      return at ? new Date(at).toLocaleString('zh-CN', { hour12: false }) : '—';
    } },
    { title: '操作', key: 'actions', render: (_, row) => {
      const options = [
        ...(row.node?.nodeId && directory.resources.some(r => r.resourceId === row.node?.nodeId && r.operations.includes('inventory.get-observation')) ?
          [{ key: 'original', label: '原有配置' }] : []),
        ...(canRetire ? [{ key: 'retire', label: '退出管理', danger: true }] : []),
      ];
      return <Space size={12}>
        <Button type="link" onClick={() => openNode(row)}>查看接口</Button>
        <a href={scopeURL('/subjects', result?.query.tenantId, row.node?.nodeId)}>查看角色</a>
        {options.length > 0 && <Dropdown trigger={['click']} menu={{ items: options, onClick: ({ key }) => {
          if (key === 'original') setNativeNode(row.node); else setRetiring(row.node);
        } }}><Button type="text">更多</Button></Dropdown>}
      </Space>;
    } },
  ] : kind === 'subjects' ? [
    { title: '设备', key: 'identity', render: (_, row) => <span className="sy-ident__alias">
      {row.subject?.alias || row.subject?.observedName || row.subject?.observedAddresses?.[0] || '未设置名称'}
    </span> },
    { title: 'IP 地址', key: 'addresses', render: (_, row) => {
      const addresses = row.subject?.observedAddresses ?? [];
      return addresses.length ? <span title={addresses.join('、')}>{addresses[0].split('/')[0]}{addresses.length > 1 ? ` +${addresses.length - 1}` : ''}</span> : '—';
    } },
    { title: '接入路径', key: 'path', render: (_, row) => {
      const summary = bindings.find(binding => subjectKey(binding.subject) === subjectKey(roleSubject(row)));
      const policy = summary?.current?.binding.policy;
      const name = nodeLabel(directory.resources, row.subject?.nodeId ?? '');
      if (row.subject?.registeredClient) {
        const point = row.subject.ingressPointId;
        const ingress = point === 'wireguard' ? 'WireGuard' : point === 'node' ? '' : point || '';
        const chosen = summary?.devicePolicy;
        const alias = chosen?.managed && directory.resources.find(resource => resource.resourceId === chosen.policyResourceId)?.alias;
        const exits = [...new Set(chosen?.meshPaths?.paths?.map(path => publishedExitName(path.egressId, directory.resources)))];
        return <div className="sy-device-path">
          <PathRibbon node={{ alias: name }} accessPoint={{ alias: ingress }}
            policy={chosen?.managed ? { alias: alias || '已设置策略', version: '版本 ' + chosen.policyRevision } : null}
            install={chosen ? bindingStatus(summary) : undefined} />
          {exits.length > 0 && <span className="sy-device-path__exits">{exits.join(' · ')}</span>}
        </div>;
      }
      return <PathRibbon node={{ alias: name }} accessPoint={{ alias: row.subject?.ingressPointId ?? '' }}
        policy={policy ? { alias: directory.resources.find(resource => resource.resourceId === policy.resourceId)?.alias || policy.resourceId, version: '版本 ' + policy.revision } : null} policyUnknown={!summary?.current} install={bindingStatus(summary)} />;
    } },
    { title: '', key: 'workbench', width: 178, render: (_, row) => {
      const summary = bindings.find(item => subjectKey(item.subject) === subjectKey(roleSubject(row)));
      const binding = summary?.current;
      const canRename = directory.resources.some(resource => resource.resourceId === row.subject?.nodeId && resource.operations.includes('inventory.rename-subject'));
      const device = summary?.devicePolicy;
      const canInspect = device?.managed && (!device.meshManaged || !!device.installationPhase &&
        device.installationPhase !== 'ROUTED_INSTALLATION_PHASE_UNSPECIFIED') || binding?.binding.managed && !!summary?.work;
      const items = [...(canInspect ? [{ key: 'traffic', label: '排查去向' }] : []), ...(canRename ? [{ key: 'rename', label: '修改名称' }] : [])];
      return <Space>
        <Button size="small" disabled={!!busy} onClick={() => openRole(row)}>{row.subject?.registeredClient ?
          '设置上网策略' : binding?.binding.managed ? '管理绑定' : '绑定策略'}</Button>
        {items.length > 0 && <Dropdown trigger={['click']} menu={{ items, onClick: ({ key }) => {
          if (key === 'traffic') void openRoleTraffic(row, summary); else setRenaming(row.subject);
        } }}>
          <Button size="small" type="text" disabled={!!busy}>更多</Button>
        </Dropdown>}
      </Space>;
    } },
  ] : [
    { title: '接口名称', key: 'name', render: (_, row) => row.observedInterface?.interface?.nativeName },
    { title: '说明', key: 'description', render: (_, row) => row.observedInterface?.interface?.nativeDescription || '—' },
    { title: '接入点', key: 'point', render: (_, row) => row.observedInterface?.observation?.ingressPointId },
    { title: 'IP 类型', key: 'families', render: (_, row) => formatFamilies(row.observedInterface?.interface?.addressFamilies) },
    { title: '采集状态', key: 'freshness', render: (_, row) => <StatusBadge status={rowExpired(row.observedInterface!) ? 'stale' : 'confirmed'} label={rowExpired(row.observedInterface!) ? '已过期' : '正常'} /> },
    { title: '确认状态', key: 'identity', render: (_, row) => rowExpired(row.observedInterface!) ? '需重新确认' : label(identityLabels, row.observedInterface?.identityResolution?.state, '状态未知') },
    { title: '操作', key: 'details', render: (_, row) => <Button type="link" disabled={!!busy} aria-label={`查看接口 ${row.observedInterface?.interface?.nativeName}`} onClick={() => setSelected(row.observedInterface)}>查看</Button> },
  ];

  const batchUsesNewPolicy = !!selectedRoles[0]?.subject?.registeredClient;
  const canEnroll = directory.resources.some(resource => resource.resourceId === directory.tenantId && resource.operations.includes('nodes.enroll'));
  const hasNodes = hasTenantNodes(directory.resources);
  const showFirstUseOnboarding = roles && !directory.loading && !directory.problem && !hasNodes;
  const showNoInterfaceNode = kind === 'interfaces' && !directory.loading && !directory.problem && !nodeFilter && !result;
  const showNamespaceFilter = kind === 'interfaces' && shouldShowNamespaceFilter(observedNamespaces, namespaceFilter);
  const visibleItems = result?.page.items.filter(row => kind !== 'nodes' || !nodeSearch.trim() || [row.node?.alias, row.node?.nodeId, row.node?.namespaceId].some(value => value?.toLocaleLowerCase().includes(nodeSearch.trim().toLocaleLowerCase()))) ?? [];
  const batchConstraint = kind === 'subjects' ? describeBatchSelectionConstraint(visibleItems, selectedRoles) : undefined;
  const renderEmptyState = (state: InventoryEmptyState) => <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE} description={state.description}>
    {state.action?.kind === 'clear-search' && <Button onClick={() => {
      if (kind === 'nodes') setNodeSearch('');
      else { clear(); setRoleSearch(''); void search({ tenantId: directory.tenantId, nodeId: roleNode, query: '' }); }
    }}>{state.action.label}</Button>}
    {state.action?.kind === 'enroll' && <Button onClick={() => setEnrolling(true)}>{state.action.label}</Button>}
    {state.action?.kind === 'discovered' && <Button onClick={() => { clear(); setSubjectTab('discovered'); }}>{state.action.label}</Button>}
    {state.action?.kind === 'clear-namespace' && <Button onClick={() => { setNamespaceFilter(''); clear(); void search({ tenantId: directory.tenantId, nodeId: nodeFilter }); }}>{state.action.label}</Button>}
    {state.action?.kind === 'refresh' && <Button onClick={() => void search({ tenantId: directory.tenantId, nodeId: kind === 'subjects' ? roleNode : nodeFilter, namespaceId: namespaceFilter })}>{state.action.label}</Button>}
    {state.action?.kind === 'nodes' && <Button onClick={() => { clear(); setKind('nodes'); }}>{state.action.label}</Button>}
  </Empty>;
  function openBatch() {
    if (batchUsesNewPolicy) setDeviceBatch(selectedRoles.flatMap(({ subject }) => subject ? [subject] : []));
    else setWorkbench(selectedRoles);
  }
  const roleTabs = roles && <SyTabs activeKey={subjectTab} onChange={key => { clear(); setSubjectTab(key); }} items={[{ key: 'registered', label: '已登记设备' }, { key: 'discovered', label: '发现的设备' }]} />;
  const discovered = roles && subjectTab === 'discovered';
  const activeTab = roles ? subjectTab : auxiliary || kind;
  const tabIndex = (roles ? ['registered', 'discovered'] : ['nodes', 'interfaces', 'links', 'dns']).indexOf(activeTab);
  const scopeNode = result?.query.nodeId;
  return <ConsoleLayout directory={directory} page={roles ? 'subjects' : 'nodes'} context={[directory.tenantId, ...(!discovered && scopeNode ? [nodeLabel(directory.resources, scopeNode)] : [])]}
    busy={!discovered && (!!busy || !!workbench || !!devicePolicy || !!deviceBatch)} loggingOut={busy === 'logout'} onLogout={exitSession}>
    <h1>{roles ? '接入角色' : '节点与接口'}</h1>
    {roleTabs}
    {!roles && <SyTabs activeKey={auxiliary || kind} onChange={key => {
      clear();
      if (key === 'links' || key === 'dns') setAuxiliary(key);
      else { setAuxiliary(''); setKind(key as CatalogKind); }
    }} items={[{ key: 'nodes', label: '节点' }, { key: 'interfaces', label: '接口' }, { key: 'links', label: '既有链路' }, { key: 'dns', label: 'DNS 排查' }]} />}
    <SyStepSlide kind="tab" step={activeTab} index={tabIndex}>
    {discovered ? !directory.loading && !directory.problem && <DiscoveredClients key={directory.tenantId} tenantId={directory.tenantId} nodes={directory.resources} /> : <>
    {!roles && auxiliary && !directory.loading && !directory.problem && (auxiliary === 'links' ?
      <div key={directory.tenantId}>
        <NodeTopology tenantId={directory.tenantId} nodes={directory.resources}
          onOpenInterfaces={() => { clear(); setAuxiliary(''); setKind('interfaces'); }}
          onOpenNodes={() => { clear(); setAuxiliary(''); setKind('nodes'); }} />
        <TopologyPathCheck tenantId={directory.tenantId} resources={directory.resources}
          initialNode={!initial.tenantId || directory.tenantId === initial.tenantId ? initial.nodeId : undefined}
          initialSubject={directory.tenantId === initial.tenantId ? initial.subjectId : undefined}
          initialSource={directory.tenantId === initial.tenantId ? initial.source : undefined}
          initialPolicy={directory.tenantId === initial.tenantId ? initial.policyId : undefined}
          initialEgress={directory.tenantId === initial.tenantId ? initial.egressId : undefined} />
      </div> :
      <DNSDiagnostic key={directory.tenantId} tenantId={directory.tenantId} resources={directory.resources} initialNode={initial.nodeId} />)}
    {(!auxiliary || roles) && <>
    {problem !== undefined && <div className="policy-alert"><InlineStateBanner status={problem instanceof ControlError && problem.status === 403 ? 'forbidden' : 'unknown'} title={inventoryMessage(problem)} actions={problem instanceof ControlError && problem.status === 401 ? <Button type="link" href="/login">重新登录</Button> : undefined} /></div>}
    {notice && <div className="policy-alert"><InlineStateBanner status="confirmed" title={notice}
      actions={confirmedNodeId ? <Button type="link" href={egressCreateURL(directory.tenantId, confirmedNodeId)}>设为稳定出口</Button> : undefined} /></div>}
    <div className="sy-surface"><div className="sy-toolbar">
      {roles ? <div className="sy-role-filters">
        <Select aria-label="节点" value={roleNode || undefined} disabled={!!workbench} options={directory.resources.filter(resource => resource.operations.includes('inventory.list-subjects')).map(resource => ({ value: resource.resourceId, label: resource.alias || resource.resourceId }))}
          onChange={nodeId => { clear(); setRoleNode(nodeId); setNodeFilter(nodeId); setRoleSearch(''); void search({ tenantId: directory.tenantId, nodeId, query: '' }); }} />
        <Input aria-label="搜索设备名称或 IP" placeholder="搜索设备名称或 IP" prefix={<SearchOutlined />} allowClear value={roleSearch} disabled={!!workbench || !!renaming}
          onChange={event => {
            const query = event.target.value;
            if (query.trim() !== roleSearch.trim()) {
              clear();
              roleSearchTimer.current = setTimeout(() => void search({ tenantId: directory.tenantId, nodeId: roleNode, query }), 275);
            }
            setRoleSearch(query);
          }} />
        <Button aria-label="刷新" disabled={!roleNode || !!busy || !!workbench} loading={busy === 'load'} onClick={() => void search({ tenantId: directory.tenantId, nodeId: roleNode })}>刷新</Button>
      </div> : <div className="sy-role-filters">
        {kind === 'nodes' ? <Input aria-label="搜索节点" placeholder="搜索本页节点、命名空间" prefix={<SearchOutlined />} allowClear value={nodeSearch}
          onChange={event => setNodeSearch(event.target.value)} /> : <>
          <Select aria-label="节点" value={nodeFilter || undefined} disabled={!!consent}
            options={directory.resources.filter(r => r.operations.includes('inventory.list-interfaces')).map(r => ({ label: r.alias || r.resourceId, value: r.resourceId }))}
            onChange={nodeId => { clear(); setNodeFilter(nodeId); setNamespaceFilter(''); setObservedNamespaces([]); void search({ tenantId: directory.tenantId, nodeId }); }} />
          {showNamespaceFilter && <Select aria-label="按命名空间筛选" placeholder="全部命名空间" allowClear showSearch value={namespaceFilter || undefined} disabled={!!consent}
            options={observedNamespaces.map(ns => ({ label: ns, value: ns }))}
            onChange={next => { const value = next ?? ''; setNamespaceFilter(value); clear(); void search({ tenantId: directory.tenantId, nodeId: nodeFilter, namespaceId: value }); }} />}
        </>}
        <Button aria-label="刷新" loading={busy === 'load'} disabled={!!busy || !!consent || (kind === 'interfaces' && !nodeFilter)}
          onClick={() => result && (result.query.namespaceId ?? '') === namespaceFilter.trim() ? void load(result.query, undefined, [], result) : void search({ tenantId: directory.tenantId, nodeId: nodeFilter, namespaceId: namespaceFilter })}>刷新</Button>
        {kind === 'nodes' && canEnroll &&
          <Button type="primary" onClick={() => setEnrolling(true)}>接入节点</Button>}
      </div>}
    </div>
    <SyEmptyDataSwap hasData={!!result?.page.items.length}>{showFirstUseOnboarding ? <Empty className="sy-install-empty" image={Empty.PRESENTED_IMAGE_SIMPLE}
      description={<div style={{ textAlign: 'left', maxWidth: 460, margin: '0 auto' }}>
        <div style={{ marginBottom: 8 }}>当前租户尚未接入节点，请按以下顺序完成首次配置：</div>
        <ol style={{ margin: '0 0 12px', paddingLeft: 20 }}>
          {FIRST_USE_ONBOARDING_STEPS.map(step => <li key={step} style={{ marginBottom: 4 }}>{step}</li>)}
        </ol>
      </div>}>
      <Button type="primary" href={scopeURL('/nodes', directory.tenantId)}>前往接入节点</Button>
    </Empty> : showNoInterfaceNode ? renderEmptyState(describeInventoryEmptyState({ kind: 'interfaces', complete: true, hasNode: false })) : result && <>
      {kind === 'interfaces' && expired && <div className="sy-install-message"><InlineStateBanner status="stale" title="接口采集信息已过期，当前显示上次结果，刷新后才能确认接口。" /></div>}
      {!result.page.complete && <div className="sy-install-message"><InlineStateBanner status="unknown" title="采集尚不完整，当前列表不代表全部范围。" /></div>}
      {batchConstraint?.banner && <div className="sy-install-message"><div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>{batchConstraint.banner}</span></div></div>}
      <Table<CatalogItem> className="sy-table" size="small" rowKey="id" dataSource={visibleItems} columns={columns} pagination={false} scroll={{ x: 850 }} loading={busy === 'load'}
        rowClassName={roles || kind === 'nodes' ? 'sy-role-row' : undefined} onRow={roles || kind === 'nodes' ? row => ({ tabIndex: 0, onClick: event => { if (!busy && event.currentTarget.contains(event.target as Node) && !(event.target as HTMLElement).closest('button,a,input,.ant-checkbox-wrapper')) roles ? openRole(row) : openNode(row); }, onKeyDown: event => { if (!busy && event.target === event.currentTarget && event.key === 'Enter') roles ? openRole(row) : openNode(row); } }) : undefined}
        rowSelection={kind === 'subjects' ?
          { selectedRowKeys: selectedRoles.map(row => row.id!), onChange: (_, rows) => setSelectedRoles(rows.filter(row => !!row.subject?.registeredClient === !!rows[0]?.subject?.registeredClient)),
            getCheckboxProps: row => {
              const typeMismatch = selectedRoles.length > 0 && !!row.subject?.registeredClient !== batchUsesNewPolicy;
              return {
                disabled: !!busy || !!workbench || !!deviceBatch || typeMismatch,
                title: typeMismatch ? batchConstraint?.tooltip : undefined,
              };
            },
            renderCell: (_checked, record, _index, originNode) => {
              const typeMismatch = selectedRoles.length > 0 && !!record.subject?.registeredClient !== batchUsesNewPolicy;
              return typeMismatch ? <Tooltip title={batchConstraint?.tooltip}><span>{originNode}</span></Tooltip> : originNode;
            } } : undefined}
        locale={{ emptyText: renderEmptyState(describeInventoryEmptyState({
          kind,
          complete: result.page.complete,
          search: kind === 'nodes' ? nodeSearch : roleSearch,
          namespaceFilter,
          canEnroll,
          hasNode: !!nodeFilter,
        })) }} />
      <CursorPager pageSize={8} pageSizeOptions={[8]} onPageSize={() => {}} sortHint={`本页 ${result.page.items.length} 条`}
        hasPrev={!busy && !consent && !workbench && result.previousTokens.length > 0} hasNext={!busy && !consent && !workbench && !!result.page.nextPageToken}
        onPrev={() => void load(result.query, result.previousTokens.at(-1), result.previousTokens.slice(0, -1), result)}
        onNext={() => void load(result.query, result.page.nextPageToken, [...result.previousTokens, result.token], result)} />
    </>}</SyEmptyDataSwap>
    </div>
    </>}
    </>}
    </SyStepSlide>
    {!discovered && <>
    <SyDrawerPresence>{retiring && <NodeRetirement node={retiring} fresh={nodeObservations[retiring.nodeId ?? '']?.fresh} onSessionExpired={() => { clear(); location.replace('/login'); }}
      onClose={refresh => { setRetiring(undefined); if (refresh) { setNotice('已更新节点状态'); void search({ tenantId: directory.tenantId }); } }} />}</SyDrawerPresence>
    <SyDrawerPresence>{nativeNode && <NativePolicyImport tenantId={directory.tenantId} fixedNode={nativeNode} resources={directory.resources}
      onClose={() => setNativeNode(undefined)} onAccessLost={() => { clear(); location.replace('/login'); }} />}</SyDrawerPresence>
    <SyDrawerPresence>{enrolling && <NodeEnrollment key={directory.tenantId} tenantId={directory.tenantId}
      onClose={refresh => { setEnrolling(false); if (refresh) void search({ tenantId: directory.tenantId }); }}
      onAccessLost={error => { clear(); setProblem(error); if (error.status === 401) location.replace('/login'); }} />}</SyDrawerPresence>
    {roles && <FloatingBatchBar count={workbench || devicePolicy || deviceBatch || renaming || traffic ? 0 : selectedRoles.length} onClear={() => setSelectedRoles([])}><Button type="primary" disabled={!!busy} onClick={openBatch}>{batchUsesNewPolicy ? '设置上网策略' : '绑定策略'}</Button></FloatingBatchBar>}
    <SyDrawerPresence>{renaming && <RoleAliasEditor subject={renaming} onAccessLost={error => {
      clear(); setProblem(error); if (error.status === 401) location.replace('/login');
    }} onClose={reload => {
      setRenaming(undefined);
      if (reload && result) void load(result.query);
    }} />}</SyDrawerPresence>
    <SyDrawerPresence>{workbench && <BindingWorkbench roles={workbench} resources={directory.resources} onClose={closeRoleEditor} onAccessLost={roleEditorAccessLost} />}</SyDrawerPresence>
    <SyDrawerPresence>{deviceBatch && <DevicePolicyBatch items={deviceBatch} resources={directory.resources} onClose={closeRoleEditor} />}</SyDrawerPresence>
    <SyDrawerPresence>{devicePolicy && <DevicePolicyWorkbench item={devicePolicy} preferredPolicyId={initial.applyPolicyId || undefined} resources={directory.resources} onClose={closeRoleEditor} onAccessLost={roleEditorAccessLost} />}</SyDrawerPresence>
    <SyDrawerPresence>{traffic && <TrafficDiagnosticDrawer context={traffic} resources={directory.resources} onClose={() => setTraffic(undefined)} onAccessLost={roleEditorAccessLost} />}</SyDrawerPresence>
    <SyDrawer rootClassName="sy-drawer" title="接口详情" width={620} open={!!selected} onClose={() => setSelected(undefined)} extra={selected && <Space>
      {selected.identityResolution?.state === 'INVENTORY_IDENTITY_STATE_CONFIRMED' && !rowExpired(selected) && selected.observation?.nodeId &&
        <Button href={egressCreateURL(directory.tenantId, selected.observation.nodeId)}>设为稳定出口</Button>}
      <Button type="primary" disabled={!!busy || !canConfirm(selected)} onClick={() => review(selected)}>确认此接口</Button>
    </Space>}>
      {selected && <div className="sy-binding-flow">
        <div className="sy-binding-identity">
          <strong>{selected.interface?.nativeName}</strong>
          <StatusBadge status={rowExpired(selected) ? 'stale' : 'confirmed'} label={rowExpired(selected) ? '采集已过期' : '采集正常'} />
        </div>
        <dl className="sy-detail-list">
          <div><dt>说明</dt><dd>{selected.interface?.nativeDescription || '未设置'}</dd></div>
          <div><dt>所属节点</dt><dd>{selected.observation?.nodeId ? nodeLabel(directory.resources, selected.observation.nodeId) : '未知'}</dd></div>
          <div><dt>命名空间</dt><dd>{selected.observation?.namespaceId || '未知'}</dd></div>
          <div><dt>接入点</dt><dd>{selected.observation?.ingressPointId || '未知'}</dd></div>
          <div><dt>IP 类型</dt><dd>{formatFamilies(selected.interface?.addressFamilies)}</dd></div>
          <div><dt>链路状态</dt><dd>{label(linkLabels, selected.interface?.link, '链路未知')}</dd></div>
          <div><dt>MTU</dt><dd>{selected.interface?.mtu || '未知'}</dd></div>
          <div><dt>最近采集</dt><dd>{selected.observation?.observedAt ? new Date(selected.observation.observedAt).toLocaleString('zh-CN', { hour12: false }) : '未知'}</dd></div>
          <div><dt>确认状态</dt><dd>{rowExpired(selected) ? '需重新确认' : label(identityLabels, selected.identityResolution?.state, '状态未知')}</dd></div>
        </dl>
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[
          { key: 'id', label: '接口 ID', children: selected.interface?.interfaceId ? <HashChip value={selected.interface.interfaceId} label="接口 ID" /> : '—' },
          { key: 'config', label: '配置引用', children: selected.interface?.nativeConfigId || '未提供' },
          { key: 'source', label: '采集来源', children: `${label(sourceLabels, selected.observation?.sourceKind)} / ${value(selected.observation?.sourceKey)}` },
          { key: 'version', label: '设备版本', children: value(selected.observation?.nativeVersion) },
          { key: 'revision', label: '确认版本', children: selected.identityResolution?.confirmation?.revision ? `版本 ${selected.identityResolution.confirmation.revision}` : '尚未确认' },
          { key: 'management', label: '接管状态', children: label(managementLabels, selected.interface?.managementState) },
          { key: 'visibility', label: '角色可见', children: label({ INVENTORY_VISIBILITY_INDIVIDUAL: '逐角色', INVENTORY_VISIBILITY_AGGREGATE: '聚合入口' }, selected.observation?.visibility) },
        ]} /> }]} />
      </div>}
    </SyDrawer>
    <Modal rootClassName="sy-motion-modal" title="确认接口对应关系" open={!!consent} closable={busy !== 'confirm' && consent?.state !== 'unknown'} maskClosable={false}
      cancelButtonProps={{ disabled: busy === 'confirm' || consent?.state === 'unknown' }} cancelText="取消" onCancel={() => {
        const failed = consent?.state === 'failed';
        setConsent(undefined);
        if (failed && result) {
          setSelected(undefined);
          void load(result.query);
        }
      }}
      okText={consent?.state === 'unknown' ? '重试本次确认' : '确认并保存'} okButtonProps={{ disabled: consent?.state === 'failed' }} confirmLoading={busy === 'confirm'} onOk={commitConfirmation}>
      {consent && <div className="sy-binding-flow">
        <dl className="sy-detail-list">
          <div><dt>接口名称</dt><dd>{consent.row.interface?.nativeName}</dd></div>
          <div><dt>采集时间</dt><dd>{consent.row.observation?.observedAt ? new Date(consent.row.observation.observedAt).toLocaleString('zh-CN', { hour12: false }) : '未知'}</dd></div>
          <div><dt>确认版本</dt><dd>{consent.request.expectedRevision === '0' ? '首次确认' : `版本 ${consent.request.expectedRevision}`}</dd></div>
        </dl>
        <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden /><span>确认后，系统才会信任此接口标识，允许将其登记为稳定出口或用于设备策略绑定。此操作仅记录接口对应关系，不会修改路由器配置；接口重建、重启或版本变化后需重新确认。</span></div>
        {consent.state === 'unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次确认也许已经生效。重试会沿用原请求，不会重复确认。</InlineStateBanner>}
        {consent.problem !== undefined && <InlineStateBanner status="unknown" title={consent.problem instanceof ControlError && consent.problem.status === 409 ? '接口采集信息已变化，请关闭并核对最新状态后再确认。' : inventoryMessage(consent.problem)} />}
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[{ key: 'id', label: '接口 ID', children: <HashChip value={consent.request.interfaceId} label="接口 ID" /> }]} /> }]} />
      </div>}
    </Modal>
    </>}
  </ConsoleLayout>;
}
