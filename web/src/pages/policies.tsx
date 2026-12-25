import { SyDrawer, SyDrawerPresence, SyEmptyDataSwap, SyPresenceBar, SyStepSlide, syMotionTable } from '../components/motion-primitives';
import { useEffect, useRef, useState } from 'react';
import { InfoCircleOutlined } from '@ant-design/icons';
import { Button, Collapse, Descriptions, Dropdown, Empty, Form, Input, Space, Steps, Table, Tag, Typography } from 'antd';
import { SyPopconfirm as Popconfirm } from '../components/popup-motion';
import { useConsoleDirectory } from '../api/console-directory';
import { ControlError, controlMessage, encodeCandidate, getIntent, getWork, logout, preparePolicy, previewIntent, submitIntent, type Candidate, type CurrentIntent, type Intent, type Preview, type Rule, type Scope, type VerifiedWork, type Work } from '../api/control';
import { listEgressCandidates } from '../api/egress-target';
import { domainGroupKey, readDomainGroups } from '../api/domain-groups';
import { getLibrary } from '../api/object-library';
import { addressGroupChanges, addressGroupLibrary, containingGroups, linkGroups, localGroups, outdatedGroups, pickProblem, pruneLinkedGroups, ruleGroupIds,
  type AddressGroupLibrary } from '../api/address-group';
import { serviceGroupKey } from '../api/service-group';
import { egressGroupKey, registeredEgresses, registeredSubjectName, type EgressGroupOption, type RoleGroupOption } from '../api/object-selection-group';
import { createPolicyPackage, getPolicyPackage, updatePolicyPackage, type DraftPackage } from '../api/policy-package';
import { matchPreparedRules, preparedEgressApplied, routePreparedRules, type PreparedPathTarget } from '../api/prepared-path';
import { readInventoryRows } from '../api/inventory';
import { nodeLabel } from '../api/resource-label';
import { getBindings, roleSubject } from '../api/role-binding';
import { ConsoleLayout } from '../components/console-layout';
import { ResourceSelect } from '../components/resource-select';
import { AddressGroupChanges } from '../components/address-group-changes';
import { PolicyGroupTransfer } from '../components/policy-group-transfer';
import { PolicyRuleEditor, type AddressGroupChoice, type DomainChoice, type RuleChoice, type ServiceChoice } from '../components/policy-rule-editor';
import { PolicyConditionSummary } from '../components/policy-condition-summary';
import { formatConditionSummary } from '../components/policy-condition-summary-state';
import { PolicyHistory } from '../components/policy-history';
import { ACK_UNKNOWN_MESSAGE } from '../components/ack-unknown';
import { HashChip, InlineStateBanner, PlanHashFooter, SemanticDiffCard, type PlanState, type RuleMove } from '../components/clear-track';
import { WorkRecord } from '../components/work-record';
import { NativePolicyImport } from '../components/native-policy-import';
import { PolicyApplyDevice } from '../components/policy-apply-device';

type Reviewed = { preview: Preview; candidate: Candidate; requestId: string; baseline: CurrentIntent; draft: Intent };
type PackageAction = { mode: 'create' | 'copy' | 'rename' | 'archive'; name: string; operationId: string; confirm?: boolean };
const sorted = (rules: Rule[]) => [...rules].sort((a, b) => a.order - b.order);

export default function PoliciesPage() {
  const directory = useConsoleDirectory();
  const [current, setCurrent] = useState<CurrentIntent>();
  const [draft, setDraft] = useState<Intent>();
  const [savedPackage, setSavedPackage] = useState<DraftPackage>();
  const [packageAction, setPackageAction] = useState<PackageAction>();
  const [packageProblem, setPackageProblem] = useState<unknown>();
  const [packageRetry, setPackageRetry] = useState(false);
  const [nativeImportOpen, setNativeImportOpen] = useState(false);
  const [addressLibraries, setAddressLibraries] = useState<AddressGroupLibrary[]>();
  const [transferring, setTransferring] = useState(false);
  const [applying, setApplying] = useState(false);
  const [historyScope, setHistoryScope] = useState<Scope>();
  const [nativeImportNode] = useState(() => new URLSearchParams(location.search).get('nativeNodeId') ?? undefined);
  const [preparedPath, setPreparedPath] = useState(false);
  const [prepared, setPrepared] = useState<PreparedPathTarget>();
  const [preparedPreview, setPreparedPreview] = useState<Intent>();
  const [preparedEditor, setPreparedEditor] = useState(false);
  const [boundDevices, setBoundDevices] = useState<{ name: string; node: string }[]>();
  const [selectedId, setSelectedId] = useState('');
  const [editor, setEditor] = useState<{ rule?: Rule; defaultAction?: Rule['action'] }>();
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [reviewOpen, setReviewOpen] = useState(false);
  const [state, setState] = useState<PlanState>('none');
  const [submission, setSubmission] = useState<{ work: Work; verified?: VerifiedWork; stale?: boolean }>();
  const [busy, setBusy] = useState<'load' | 'draft' | 'package' | 'preview' | 'submit' | 'work' | 'logout'>();
  const [problem, setProblem] = useState<unknown>();
  const [exits, setExits] = useState<RuleChoice[]>([]);
  const [domains, setDomains] = useState<DomainChoice[]>([]);
  const [services, setServices] = useState<ServiceChoice[]>([]);
  const [roleGroups, setRoleGroups] = useState<RoleGroupOption[]>([]);
  const [egressGroups, setEgressGroups] = useState<EgressGroupOption[]>([]);
  const request = useRef<AbortController>();
  const drag = useRef<string>();
  const withdrawn = !!current?.intent.openWrtDnsWithdrawn;
  const installedDNS = current?.revision !== '0' && current?.intent.rules.some(rule => rule.match.destinationDomainGroups?.length);
  const savedIntent = withdrawn ? current?.intent : savedPackage?.intent ?? current?.intent;
  const dirty = !!savedIntent && !!draft && JSON.stringify(draft) !== JSON.stringify(savedIntent);
  const firstPublication = current?.revision === '0';
  const changedFromPublished = !!current && !!draft && (firstPublication || JSON.stringify(draft) !== JSON.stringify(current.intent));
  const locked = !!busy || state === 'ack_unknown';
  const policies = directory.resources.filter(r => r.kind === 'policy' && r.availability !== 'archived');
  const selectedPolicy = directory.resources.find(r => r.kind === 'policy' && r.resourceId === selectedId);
  const viewingArchive = savedPackage?.archived || selectedPolicy?.availability === 'archived';
  const editable = !viewingArchive && selectedPolicy?.operations.includes('commit-intent');
  const canCreate = directory.resources.some(r => r.resourceId === directory.tenantId && r.operations.includes('manage-tenant'));
  const canImportNative = !!editable && !!savedPackage?.sha256 &&
    directory.resources.some(r => r.kind === 'node' && r.operations.includes('inventory.get-observation'));
  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const params = new URLSearchParams(location.search);
    const id = params.get('resourceId') || (!params.has('nativeNodeId') &&
      (policies.find(policy => policy.availability === 'ready')?.resourceId ||
        policies.find(policy => policy.revision !== undefined)?.resourceId));
    if (id) void load({ tenantId: directory.tenantId, resourceId: id });
    return () => request.current?.abort();
  }, [directory]);
  useEffect(() => {
    if (nativeImportNode && canImportNative && !locked && new URLSearchParams(location.search).has('nativeNodeId')) {
      setNativeImportOpen(true);
      const url = new URL(location.href);
      url.searchParams.delete('nativeNodeId');
      history.replaceState(history.state, '', url);
    }
  }, [nativeImportNode, canImportNative, locked]);
  useEffect(() => {
    if (directory.loading || directory.problem || !directory.tenantId) return;
    const abort = new AbortController();
    const libraries = directory.resources.filter(resource => resource.kind === 'object-library' && resource.libraryId &&
      resource.operations.includes('intent.get-current') && resource.availability !== 'archived');
    setDomains([]);
    setServices([]);
    setRoleGroups([]);
    setEgressGroups([]);
    setAddressLibraries(undefined);
    void Promise.allSettled(libraries.map(library => readDomainGroups({ tenantId: directory.tenantId, libraryId: library.libraryId! }, abort.signal)
      .then(catalog => (catalog.items ?? []).flatMap(item => item.reference ? [{
        value: domainGroupKey(item.reference), label: `${item.name} · ${library.alias || '对象库'} · 版本 ${item.reference.revision}`,
        reference: item.reference,
      }] : [])))).then(results => {
        if (!abort.signal.aborted) setDomains(results.flatMap(result => result.status === 'fulfilled' ? result.value : []));
      });
    void Promise.allSettled(libraries.map(async library => {
      const current = await getLibrary({ tenantId: directory.tenantId, libraryId: library.libraryId!, resourceId: library.resourceId }, abort.signal);
      return current && { current, label: library.alias || '对象库' };
    })).then(results => {
      if (abort.signal.aborted) return;
      const catalog = results.flatMap(result => result.status === 'fulfilled' && result.value ? [result.value] : []);
      setAddressLibraries(catalog.map(({current,label}) => addressGroupLibrary(current, label)));
      setServices(catalog.flatMap(({current, label}) => (current.library.serviceGroups ?? []).map(definition => {
        const reference = { tenantId: directory.tenantId, libraryId: current.libraryId!, revision: current.revision, sha256: current.contentDigest, definition };
        return { value: serviceGroupKey(reference), label: `${definition.name} · ${label} · 版本 ${reference.revision}`, reference };
      })));
      setRoleGroups(catalog.flatMap(({current,label}) => (current.library.roleGroups ?? []).map(group => ({
        value: JSON.stringify([current.libraryId,group.id,current.revision]), label: `${group.name} · ${label} · 版本 ${current.revision}`, members: group.members!,
      }))));
      const available = new Set(registeredEgresses(directory.resources).map(row => row.egressId));
      const exitName = (id: string) => directory.resources.find(row => row.egressId === id)?.alias || '不可用出口';
      setEgressGroups(catalog.flatMap(({current,label}) => (current.library.egressGroups ?? []).map(group => {
        const reference = { tenantId: directory.tenantId, libraryId: current.libraryId!, revision: current.revision, sha256: current.contentDigest, groupId: group.id };
        const egressIds = group.egressIds!;
        return { value: egressGroupKey(reference), label: `${group.name} · ${label} · 版本 ${current.revision}`,
          reference, egressIds, names: egressIds.map(exitName), unavailable: egressIds.filter(id => !available.has(id)).map(exitName) };
      })));
    });
    return () => abort.abort();
  }, [directory]);
  // Groups are edited in the object library, often in another tab.
  async function refreshAddressLibraries(signal?: AbortSignal) {
    const rows = directory.resources.filter(resource => resource.kind === 'object-library' && resource.libraryId &&
      resource.operations.includes('intent.get-current') && resource.availability !== 'archived');
    const results = await Promise.allSettled(rows.map(async row => {
      const current = await getLibrary({ tenantId: directory.tenantId, libraryId: row.libraryId!, resourceId: row.resourceId }, signal ?? new AbortController().signal);
      return current && addressGroupLibrary(current, row.alias || '对象库');
    }));
    if (signal?.aborted) return;
    const fresh = results.flatMap(result => result.status === 'fulfilled' && result.value ? [result.value] : []);
    setAddressLibraries(old => old && [...old.filter(row => !fresh.some(item => item.libraryId === row.libraryId)), ...fresh]);
  }
  useEffect(() => {
    if (directory.loading || !directory.tenantId) return;
    const abort = new AbortController();
    const visible = () => { if (document.visibilityState === 'visible') void refreshAddressLibraries(abort.signal); };
    document.addEventListener('visibilitychange', visible);
    return () => { document.removeEventListener('visibilitychange', visible); abort.abort(); };
  }, [directory]);
  useEffect(() => {
    if (!preparedPreview || locked || !current) return;
    const proposed = preparedPreview;
    setPreparedPreview(undefined);
    void inspectDraft(proposed);
  }, [preparedPreview, locked, current]);
  useEffect(() => {
    if (!selectedId || !current || current.revision === '0' || viewingArchive) { setBoundDevices(undefined); return; }
    const abort = new AbortController();
    const nodes = directory.resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'));
    void Promise.allSettled(nodes.map(async node => {
      const rows = (await readInventoryRows({ kind: 'subjects', tenantId: directory.tenantId, nodeId: node.resourceId }, abort.signal))
        .filter(({ subject }) => subject?.registeredClient);
      const summaries = await getBindings(rows.map(roleSubject), abort.signal, true);
      return summaries.flatMap((summary, index) => {
        const row = rows[index].subject;
        const bound = summary.devicePolicy ? summary.devicePolicy.managed && summary.devicePolicy.policyResourceId === selectedId :
          summary.current?.binding?.managed && summary.current.binding.policy?.resourceId === selectedId;
        return bound && row?.subjectId ? [{ name: registeredSubjectName(row), node: nodeLabel(directory.resources, row.nodeId!) }] : [];
      });
    })).then(results => {
      if (!abort.signal.aborted) setBoundDevices(results.flatMap(result => result.status === 'fulfilled' ? result.value : []));
    }).catch(() => undefined);
    return () => abort.abort();
  }, [selectedId, current?.revision, viewingArchive, directory.resources, directory.tenantId]);
  function fail(error: unknown) {
    setProblem(error);
    if (error instanceof ControlError && [401, 403, 404].includes(error.status)) {
      setCurrent(undefined); setDraft(undefined); setSavedPackage(undefined); setPackageAction(undefined); setNativeImportOpen(false);
      setReviewed(undefined); setEditor(undefined); setTransferring(false); setSubmission(undefined); setReviewOpen(false); setExits([]); setPreparedPath(false);
      setPrepared(undefined); setPreparedPreview(undefined); setPreparedEditor(false);
      setHistoryScope(undefined);
      if (error.status === 401) location.replace('/login');
    }
  }
  async function load(scope: Scope) {
    request.current?.abort(); const abort = new AbortController(); request.current = abort;
    setBusy('load'); setProblem(undefined); setSelectedId(scope.resourceId); setCurrent(undefined); setDraft(undefined); setSavedPackage(undefined); setSubmission(undefined); setReviewed(undefined); setReviewOpen(false); setState('none'); setExits([]); setPreparedPath(false);
    setPrepared(undefined); setPreparedPreview(undefined); setPreparedEditor(false);
    setHistoryScope(undefined);
    try {
      const item = directory.resources.find(resource => resource.resourceId === scope.resourceId);
      const metadata = await getPolicyPackage(scope, abort.signal).catch(error => {
        if (error instanceof ControlError && error.status === 404 && item?.kind === 'policy') return undefined;
        throw error;
      });
      const published = (metadata?.publishedRevision ?? item?.revision) !== '0';
      const result = published ? await getIntent(scope, abort.signal) : {
        ...scope, revision: '0', sha256: '', intent: metadata?.intent ?? {
          schemaVersion: 'switchyard.intent.v1', tenantId: scope.tenantId, defaultAction: { kind: 'block' }, addressGroups: [], rules: [],
        } satisfies Intent,
      };
      if (abort.signal.aborted) return;
      setCurrent(result); setSavedPackage(metadata);
      if (metadata?.archived) return;
      const baseDraft = result?.intent.openWrtDnsWithdrawn ? result.intent : metadata?.intent ?? result?.intent;
      const link = new URLSearchParams(location.search);
      const hasPreparedPath = link.get('resourceId') === scope.resourceId && /^[1-9][0-9]{0,19}$/.test(link.get('preparedPath') ?? '');
      const target: PreparedPathTarget | undefined = hasPreparedPath ? {
        nodeId: link.get('preparedNode') || undefined, subjectId: link.get('preparedSubject') || undefined,
        source: link.get('preparedSource') || undefined, egressId: link.get('preparedEgress') || undefined,
      } : undefined;
      setPrepared(target); setPreparedPath(hasPreparedPath);
      const routed = target ? routePreparedRules(baseDraft, target) : baseDraft;
      setDraft(routed);
      const matched = matchPreparedRules(routed.rules, target?.source);
      if (target && matched.length) setPreparedPreview(routed);
      else if (target?.source && !matched.length) setPreparedEditor(true);
      if (item?.operations.includes('inventory.list-egresses')) {
        const catalog = await listEgressCandidates(scope.tenantId, scope.resourceId, abort.signal).catch(error => {
          if (error instanceof ControlError && [403, 404].includes(error.status)) return undefined;
          throw error;
        });
        if (!abort.signal.aborted && catalog) {
          setExits([...new Map(catalog.candidates.flatMap(candidate => {
            if (!candidate.egressId || !candidate.policySelectable) return [];
            const named = directory.resources.find(resource => resource.kind === 'egress-target' &&
              (resource.resourceId === candidate.egressId || resource.egressId === candidate.egressId));
            const node = directory.resources.find(resource => resource.kind === 'node' && resource.resourceId === candidate.nodeId);
            const label = candidate.registeredEgressAlias || named?.alias || [node?.alias || candidate.nodeId, candidate.nativeInterfaceReference].filter(Boolean).join(' · ') || '出口';
            return [[candidate.egressId, { value: candidate.egressId, label }]];
          })).values()]);
        }
      }
    } catch (error) { if (!abort.signal.aborted) fail(error); }
    finally { if (!abort.signal.aborted) setBusy(undefined); }
  }
  function updateRules(rules: Rule[], picks: Parameters<typeof linkGroups>[2] = []) { if (!draft || locked) return; setDraft(pruneLinkedGroups({ ...linkGroups(draft, addressLibraries ?? [], picks), rules })); setState('expired'); setReviewed(undefined); }
  function updateGroups(next: Intent) { if (locked) return; setDraft(next); setState('expired'); setReviewed(undefined); }
  function moveRule(id: string, offset: number) {
    if (!draft) return;
    const rows = sorted(draft.rules), index = rows.findIndex(r => r.id === id), target = index + offset;
    if (index < 0 || target < 0 || target >= rows.length) return;
    const [moving] = rows.splice(index, 1); rows.splice(target, 0, moving);
    updateRules(rows.map((rule, i) => ({ ...rule, order: (i + 1) * 10 })));
  }
  async function rebase() {
    if (!current) throw new Error('Missing policy scope');
    const result = await getIntent({ tenantId: current.tenantId, resourceId: current.resourceId }, request.current?.signal);
    if (!request.current?.signal.aborted) setCurrent(result);
    return result;
  }
  async function inspectDraft(proposed = draft) {
    if (!current || !proposed || (!proposed.openWrtDnsWithdrawn && !changedFromPublished && !preparedPath) || locked) return;
    setBusy('preview'); setProblem(undefined);
    try {
      const baseline = state === 'conflict409' ? await rebase() : current;
      const candidate = await encodeCandidate(proposed);
      const preview = await previewIntent(baseline, candidate).catch(async error => {
        if (!(error instanceof ControlError && error.compilation?.code === 'native-preparation-required')) throw error;
        const signal = request.current?.signal;
        if (!signal) throw error;
        await preparePolicy(baseline, candidate, signal);
        return previewIntent(baseline, candidate);
      });
      if (request.current?.signal.aborted) return;
      setReviewed({ preview, candidate, requestId: crypto.randomUUID(), baseline, draft: proposed }); setState('fresh'); setReviewOpen(true);
    } catch (error) {
      if (error instanceof ControlError && error.status === 409) { setState('conflict409'); try { await rebase(); } catch (next) { fail(next); } }
      else fail(error);
    } finally { setBusy(undefined); }
  }
  function inspectWithdrawal() {
    if (!current || !installedDNS) return;
    void inspectDraft({ schemaVersion: 'switchyard.intent.v1', tenantId: current.tenantId,
      defaultAction: { kind: 'block' }, addressGroups: [], rules: [], openWrtDnsWithdrawn: true });
  }
  async function commit() {
    if (!reviewed || busy || !['fresh', 'ack_unknown'].includes(state)) return;
    const original = reviewed; setBusy('submit'); setProblem(undefined); setState('submitting');
    try {
      const work = await submitIntent(original.baseline, original.candidate, original.requestId, original.preview.planHash);
      if (preparedPath) {
        const url = new URL(location.href);
        for (const key of ['preparedPath', 'preparedNode', 'preparedSubject', 'preparedSource', 'preparedEgress']) url.searchParams.delete(key);
        history.replaceState(history.state, '', url);
        setPreparedPath(false); setPrepared(undefined); setPreparedPreview(undefined); setPreparedEditor(false);
      }
      setCurrent({ ...original.baseline, intent: original.draft, revision: work.revision, sha256: original.candidate.digest }); setDraft(original.draft);
      setState('none'); setReviewOpen(false); setReviewed(undefined); setSubmission({ work });
      try { const verified = await getWork(original.baseline, work.workId, work); setSubmission({ work, verified }); } catch (error) { fail(error); }
    } catch (error) {
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) {
        setState(error.status === 409 ? 'conflict409' : 'expired');
        if (error.status === 409) { try { await rebase(); } catch (next) { fail(next); } } else fail(error);
      } else setState('ack_unknown');
    } finally { setBusy(undefined); }
  }
  async function checkWork() {
    if (!current || !submission) return;
    setBusy('work'); setProblem(undefined);
    try { const verified = await getWork(current, submission.work.workId, submission.work); setSubmission({ work: submission.work, verified }); }
    catch (error) { if (!(error instanceof ControlError && [401, 403, 404].includes(error.status))) setSubmission({ ...submission, stale: true }); fail(error); }
    finally { setBusy(undefined); }
  }
  async function saveDraft() {
    if (locked || !editable || !draft || !selectedId || !dirty) return;
    const signal = request.current?.signal;
    setBusy('draft'); setProblem(undefined);
    try {
      const candidate = await encodeCandidate(draft);
      const saved = await updatePolicyPackage({ tenantId: directory.tenantId, resourceId: selectedId,
        expectedRevision: savedPackage?.revision ?? '0', draftJson: candidate.encoded }, signal);
      if (signal?.aborted) return;
      setSavedPackage(saved);
      setDraft(saved.intent);
    } catch (error) {
      if (signal?.aborted) return;
      if (error instanceof ControlError && error.status === 409) {
        setProblem(error);
        try {
          const latest = await getPolicyPackage({ tenantId: directory.tenantId, resourceId: selectedId }, signal);
          if (!signal?.aborted) setSavedPackage(latest);
        } catch (refreshError) { if (!signal?.aborted) fail(refreshError); }
      } else fail(error);
    } finally { if (!signal?.aborted) setBusy(undefined); }
  }
  function openPackageAction(mode: PackageAction['mode']) {
    const name = savedPackage?.name || policies.find(policy => policy.resourceId === selectedId)?.alias || '';
    setPackageAction({ mode, name: mode === 'create' ? '' : mode === 'copy' && name ? `${name} 副本` : name,
      operationId: crypto.randomUUID(), confirm: mode === 'archive' });
    setPackageProblem(undefined);
    setPackageRetry(false);
  }
  async function applyPackageAction() {
    if (locked || !packageAction) return;
    const { mode, name, operationId } = packageAction;
    const tenantId = directory.tenantId;
    const signal = request.current?.signal;
    setBusy('package'); setPackageProblem(undefined);
    try {
      const sourceRevision = savedPackage?.revision && savedPackage.revision !== '0' ? savedPackage.revision : savedPackage?.publishedRevision ?? current?.revision;
      const item = mode === 'create' || mode === 'copy' ?
        await createPolicyPackage({ tenantId, name: name.trim(), operationId, ...(mode === 'copy' && {
          sourceResourceId: selectedId, sourceRevision, sourceSha256: savedPackage?.sha256 ?? current?.sha256,
        }) }, signal) :
        await updatePolicyPackage({ tenantId, resourceId: selectedId, expectedRevision: savedPackage?.revision ?? '0',
          ...(mode === 'rename' ? { name: name.trim() } : { archived: true }) }, signal);
      if (!signal?.aborted) {
        const returnToImport = mode === 'create' ? new URLSearchParams(location.search).get('nativeNodeId') : undefined;
        location.assign('/policies?' + new URLSearchParams({
          tenantId, ...(item.archived ? {} : { resourceId: item.resourceId }),
          ...(returnToImport ? { nativeNodeId: returnToImport } : {}),
        }));
      }
    } catch (error) {
      if (signal?.aborted) return;
      if (error instanceof ControlError && [401, 403].includes(error.status)) fail(error);
      else {
        setPackageProblem(error);
        setPackageRetry((mode === 'create' || mode === 'copy') && (!(error instanceof ControlError) || error.status >= 500));
      }
    } finally { if (!signal?.aborted) setBusy(undefined); }
  }
  const rules = sorted(draft?.rules ?? []);
  const packageReason = packageProblem instanceof ControlError && 'reason' in packageProblem ? packageProblem.reason : undefined;
  const archiveBlocked = packageReason === 'POLICY_PACKAGE_IN_USE' || packageReason === 'POLICY_PACKAGE_DEPLOYED';
  const canViewSubjects = directory.resources.some(resource => resource.operations.includes('inventory.list-subjects'));
  const canViewInstallations = selectedPolicy?.operations.includes('operation.list-commit-work');
  const libraries = addressLibraries ?? [];
  const baselineIntent = current?.intent ?? savedIntent;
  const changedGroups = draft ? containingGroups(draft, addressGroupChanges(baselineIntent, draft).map(change => change.id)) : new Set<string>();
  const reviewedGroups = reviewed?.preview.difference && !reviewed.draft.openWrtDnsWithdrawn ? addressGroupChanges(reviewed.baseline.intent, reviewed.draft) : [];
  const updates = (draft && editable && !withdrawn ? outdatedGroups(draft, libraries) : []).map(pick => ({ ...pick,
    problem: pickProblem(draft!, libraries.find(library => library.libraryId === pick.libraryId)!, pick.groupId) }));
  const outdated = updates.filter(update => !update.problem);
  // Until every readable library has loaded, a source group cannot be told from a package-only one.
  const local = draft && editable && !withdrawn && addressLibraries ? localGroups(draft, libraries, savedPackage?.followObjectLibrary) : [];
  const transferLibraries = directory.resources.filter(resource => resource.kind === 'object-library' && resource.libraryId &&
    ['ready', 'unpublished'].includes(resource.availability ?? '') && resource.operations.includes('commit-intent'));
  const packaged = new Set([...(draft?.addressGroups ?? []).map(group => group.id), ...rules.flatMap(ruleGroupIds)]);
  const groups: AddressGroupChoice[] = [...[...packaged].map(id => ({ value: id, label: id, groupId: id })),
    ...(draft ? libraries.flatMap(library => library.groups.filter(group => !packaged.has(group.id)).map(group => {
      const problem = pickProblem(draft, library, group.id);
      return { value: JSON.stringify([library.libraryId, group.id]), label: libraries.length > 1 ? `${group.id} · ${library.name}` : group.id,
        groupId: group.id, libraryId: library.libraryId, disabled: !!problem, title: problem };
    })) : [])];
  const names = (ids: string[]) => ids.slice(0, 5).map(id => `「${id}」`).join('') + (ids.length > 5 ? ` 等 ${ids.length} 个地址组` : '');
  const policyNodes = directory.resources.filter(resource => resource.kind === 'node' && resource.operations.includes('inventory.list-subjects'))
    .map(resource => ({ value: resource.resourceId, label: resource.alias || resource.resourceId }));
  const registeredExits = registeredEgresses(directory.resources)
    .filter(row => row.operations.includes('intent.get-current'))
    .map(row => ({ value: row.egressId!, label: row.alias || '未命名出口' }));
  const exitText = (id?: string) => [...exits, ...registeredExits].find(exit => exit.value === id)?.label || '出口暂不可用';
  const actionText = (action: Rule['action']) => action.kind === 'block' ? '阻断' : exitText(action.egress);
  const preparedRules = prepared ? matchPreparedRules(rules, prepared.source) : [];
  const preparedEgressId = prepared?.egressId;
  const preparedEgressLabel = preparedEgressId ? [...exits, ...registeredExits].find(exit => exit.value === preparedEgressId)?.label || preparedEgressId : undefined;
  const preparedPending = preparedPath && !!prepared && !!prepared.source && !!prepared.egressId && !preparedEgressApplied(rules, prepared);
  const deviceRosterList = boundDevices?.length ? boundDevices.slice(0, 12).map(device => `${device.name}（${device.node}）`).join('、') +
    (boundDevices.length > 12 ? ` 等共 ${boundDevices.length} 台` : '') : '';
  const deviceRosterText = boundDevices?.length ? `当前共 ${boundDevices.length} 台受影响设备：${deviceRosterList}。` : '';
  function closeReview() { setReviewOpen(false); }
  return <ConsoleLayout directory={directory} page="policies" context={[directory.tenantId, ...(current && selectedPolicy?.alias ? [selectedPolicy.alias] : [])]} busy={locked} onLogout={() => void logout().then(() => location.assign('/login')).catch(fail)}>
    <h1>策略包</h1>
    {problem !== undefined && !reviewOpen && <InlineStateBanner status="unknown" title={busy !== 'load' && !draft && problem instanceof ControlError && problem.status === 503 ?
      '暂时无法读取所选策略包，请刷新重试。' : state === 'conflict409' ? '最新策略读取失败，请重试。' :
      problem instanceof ControlError && problem.status === 409 ? '草稿已更新，你的修改已保留。' : controlMessage(problem)} />}
    {state === 'conflict409' && !reviewOpen && <InlineStateBanner status="stale" title="策略已更新，你的修改已保留" actions={<Button onClick={() => void inspectDraft()}>重新预览</Button>} />}
    <div className="sy-surface">
      <div className="sy-toolbar sy-role-filters"><ResourceSelect label="策略包" resources={viewingArchive && selectedPolicy ? [...policies, selectedPolicy] : policies} value={selectedId || undefined} onChange={id => { if (!locked) void load({ tenantId: directory.tenantId, resourceId: id }); }} />
        <Button disabled={locked || !selectedId} loading={busy === 'load'} onClick={() => { void refreshAddressLibraries(); void load({ tenantId: directory.tenantId, resourceId: selectedId }); }}>刷新</Button>
        {current && !firstPublication && <span>版本 <span data-testid="intent-revision">{current.revision}</span></span>}
        {boundDevices && boundDevices.length > 0 && <span data-testid="bound-device-count">{boundDevices.length} 台设备使用中</span>}
        {withdrawn && <span>已撤下</span>}
        {viewingArchive ? <span>已归档</span> : firstPublication && <span>未发布</span>}
        {current && !firstPublication && selectedPolicy?.operations.includes('operation.list-commit-work') &&
          <Button disabled={locked} onClick={() => setHistoryScope({ tenantId: current.tenantId, resourceId: current.resourceId })}>版本记录</Button>}
        {!viewingArchive && current && !firstPublication && !withdrawn && !changedFromPublished && policyNodes.length > 0 &&
          <Button disabled={locked} onClick={() => setApplying(true)}>应用到设备</Button>}
        {installedDNS && editable && <Button disabled={locked || dirty} onClick={inspectWithdrawal}>撤下域名策略</Button>}
        {selectedId && draft && (canCreate || editable) && <Dropdown trigger={['click']} menu={{
          items: [
            ...(canCreate ? [{ key: 'copy', label: '复制策略包' }] : []),
            ...(editable ? [{ key: 'rename', label: '重命名' }] : []),
            ...(editable && selectedId.startsWith('policy-package-') ? [{ key: 'archive', label: '归档' }] : []),
            ...(canImportNative ? [{ key: 'native-import', label: '从设备原有配置导入' }] : []),
          ], onClick: ({ key }) => {
            if (key === 'native-import') setNativeImportOpen(true);
            else openPackageAction(key as PackageAction['mode']);
          },
        }} disabled={locked || dirty}><Button>更多</Button></Dropdown>}
        {canCreate && <Button type={!draft && policies.length > 0 && !nativeImportNode ? 'primary' : 'default'} disabled={locked || dirty} onClick={() => openPackageAction('create')}>新建策略包</Button>}
      </div>
      <SyEmptyDataSwap hasData={!!draft}>{draft ? <>
        <SyPresenceBar kind="draft" visible={dirty || changedFromPublished || preparedPath}><span>{preparedPending ?
          `新出口路径已核对就绪，请${preparedRules.length ? '编辑对应规则' : '为设备添加规则'}并将出口设为「${preparedEgressLabel}」，再预览变更。` :
          preparedPath && prepared ? '已通过跨站路径核对，请确认下方规则中的来源设备与出口后预览变更。' :
          dirty ? '有未保存的修改' : firstPublication ? '草稿' : changedFromPublished ? '有未应用的修改' : '路径待预览'}</span><Space>
          {dirty && <Button disabled={locked} onClick={() => { setDraft(savedIntent); setState('none'); }}>放弃修改</Button>}
          {dirty && editable && <Button type={current ? 'default' : 'primary'} disabled={locked} loading={busy === 'draft'} onClick={() => void saveDraft()}>保存草稿</Button>}
          {preparedPending && editable && <Button disabled={locked} onClick={() => {
            const matched = preparedRules[0];
            if (matched) setEditor({ rule: matched }); else setPreparedEditor(true);
          }}>{preparedRules.length ? '编辑对应规则' : '为设备添加规则'}</Button>}
          {!preparedPending && (changedFromPublished || preparedPath) && editable && <Button type="primary" disabled={locked} loading={busy === 'preview'} onClick={() => void inspectDraft()}>{firstPublication ? '预览首个版本' : preparedPath && !changedFromPublished ? '预览路径' : '预览变更'}</Button>}
        </Space></SyPresenceBar>
        {outdated.length > 0 && <InlineStateBanner status="stale" title={`${names(outdated.map(pick => pick.groupId))}在对象库中有更新`}
          actions={<Button disabled={locked} onClick={() => updateGroups(linkGroups(draft, libraries, outdated))}>更新到草稿</Button>} />}
        {updates.filter(update => update.problem).map(update => <InlineStateBanner key={update.groupId} status="unsupported"
          title={`「${update.groupId}」在对象库中的新版本暂不能用于此策略包`}>{update.problem}</InlineStateBanner>)}
        {local.length > 0 && <InlineStateBanner status="config_only" title={`${names(local.map(group => group.id))}只保存在此策略包中，移入对象库后才能编辑`}
          actions={transferLibraries.length > 0 ? <Button disabled={locked} onClick={() => setTransferring(true)}>移入对象库</Button> :
            canCreate && <Button href={'/objects?' + new URLSearchParams({ tenantId: directory.tenantId })}>前往新建对象库</Button>} />}
        <div className="sy-toolbar sy-policy-actions"><Space size={12} wrap><span>{withdrawn ? '按设备原有规则转发' : `默认：${actionText(draft.defaultAction)}`}</span>{!withdrawn && <span style={{ color: 'var(--sy-text-2)', fontSize: 12.5 }}>按顺序首条命中，未命中按默认动作处理</span>}</Space>{editable && !withdrawn && <Space>
          <Button type="link" disabled={locked} onClick={() => setEditor({ defaultAction: draft.defaultAction })}>编辑默认动作</Button>
          <Button disabled={locked} onClick={() => setEditor({})}>添加规则</Button>
        </Space>}</div>
        <Table<Rule> key={selectedId} components={syMotionTable} className="sy-table" rowKey="id" dataSource={rules} pagination={false} size="small" scroll={{ x: 850 }} locale={{ emptyText: '尚无规则' }}
          rowClassName={r => ruleGroupIds(r).some(id => changedGroups.has(id)) || JSON.stringify(baselineIntent?.rules.find(before => before.id === r.id)) !== JSON.stringify(r) ? 'sy-rule-changed' : ''}
          onRow={(r, index) => ({ 'data-sy-row-index': index, draggable: editable && !locked, onDragStart: () => { drag.current = r.id; }, onDragOver: e => e.preventDefault(), onDrop: e => { e.preventDefault(); if (drag.current) moveRule(drag.current, rules.findIndex(x => x.id === r.id) - rules.findIndex(x => x.id === drag.current)); drag.current = undefined; } })}
          columns={[
            { title: '顺序', key: 'order', width: 64, render: (_, r, i) => i + 1 },
            { title: '来源', key: 'source', render: (_, r) => <PolicyConditionSummary items={[...(r.match.sources ?? []), ...(r.match.sourceGroups ?? []).map(g => g.groupId)]} negated={r.match.negateSources === true} /> },
            { title: '目的', key: 'destination', render: (_, r) => <PolicyConditionSummary items={[...(r.match.destinations ?? []), ...(r.match.destinationGroups ?? []).map(group => group.groupId), ...(r.match.destinationDomainGroups ?? []).map(ref => domains.find(choice => choice.value === domainGroupKey(ref))?.label || '域名组')]} negated={r.match.negateDestinations === true} /> },
            { title: '处理方式', key: 'action', render: (_, r) => r.action.kind === 'block' ? '阻断' : exits.find(e => e.value === r.action.egress)?.label || actionText(r.action) },
            { title: '附加条件', key: 'preserved', render: (_, r) => {
              const n = Object.keys(r.match).filter(k => !['sources', 'destinations', 'sourceGroups', 'destinationGroups', 'serviceGroup'].includes(k)).length;
              return <>{r.match.serviceGroup?.definition.name}{n > 0 && <Tag>含 {n} 项附加条件</Tag>}{!n && !r.match.serviceGroup && '—'}</>;
            } },
            { title: '操作', key: 'actions', width: 220, render: (_, r, i) => <Space size={0}><Button type="link" disabled={locked || !editable} onClick={() => setEditor({ rule: r })}>编辑</Button><Button type="text" aria-label="上移" disabled={locked || !editable || i === 0} onClick={() => moveRule(r.id, -1)}>↑</Button><Button type="text" aria-label="下移" disabled={locked || !editable || i === rules.length - 1} onClick={() => moveRule(r.id, 1)}>↓</Button><Popconfirm title="从草稿中删除这条规则？" description="仅修改当前草稿，需预览并确认下发后才会生效。" okText="删除" okButtonProps={{ danger: true }} cancelText="取消" onConfirm={() => updateRules(rules.filter(x => x.id !== r.id))}><Button type="link" disabled={locked || !editable}>删除</Button></Popconfirm></Space> },
          ]} />
      </> : !viewingArchive && !busy && problem === undefined && <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={
        nativeImportNode ? '请先选择要接收原有规则的策略包，或新建策略包后再导入。' : policies.length ? '请在上方选择策略包以查看和编辑规则。' : '尚未创建策略包。请先新建策略包，发布后即可应用到已登记设备。'
      }>{canCreate && (!policies.length || nativeImportNode) && <Button type="primary" disabled={locked || dirty} onClick={() => openPackageAction('create')}>新建策略包</Button>}</Empty>}</SyEmptyDataSwap>
    </div>
    {current && submission && <section className="sy-surface sy-install-detail"><div className="sy-install-detail-heading"><h2>提交结果</h2><Button disabled={locked} onClick={() => void checkWork()}>刷新状态</Button></div><WorkRecord work={submission.verified ?? submission.work} verified={!!submission.verified} stale={submission.stale} resourceId={current.resourceId} resources={directory.resources} /><Button type="link" href={`/installations?${new URLSearchParams({ tenantId: current.tenantId, resourceId: current.resourceId, workId: submission.work.workId, revision: submission.work.revision, ...(submission.work.planHash ? { planHash: submission.work.planHash } : {}) })}`}>查看安装记录</Button></section>}
    <SyDrawerPresence>{(editor || preparedEditor) && draft && <PolicyRuleEditor rule={editor?.rule} defaultAction={editor?.defaultAction}
      prefill={editor ? undefined : prepared ? { nodeId: prepared.nodeId, subjectId: prepared.subjectId, egressId: prepared.egressId } : undefined}
      tenantId={draft.tenantId} groups={groups} groupsHref={'/objects?' + new URLSearchParams({ tenantId: draft.tenantId, section: 'address' })} domains={domains} services={services} nodes={policyNodes} exits={exits} egressGroups={egressGroups}
      registeredExits={registeredExits} onClose={() => { setEditor(undefined); setPreparedEditor(false); }} onSave={(rule, picks) => {
      if (editor?.defaultAction && draft) {
        setDraft({ ...draft, defaultAction: rule.action });
        setState('expired');
        setReviewed(undefined);
      } else {
        updateRules(editor?.rule ? rules.map(r => r.id === rule.id ? rule : r) : [...rules, { ...rule, order: (rules.length + 1) * 10 }], picks);
      }
      setEditor(undefined); setPreparedEditor(false);
    }} />}</SyDrawerPresence>
    <SyDrawerPresence>{transferring && draft && <PolicyGroupTransfer tenantId={directory.tenantId} intent={draft} groups={local} libraries={transferLibraries}
      resources={directory.resources} onClose={() => setTransferring(false)} onAccessLost={error => { setTransferring(false); setProblem(error); }}
      onDone={(next, library) => {
        updateGroups(next); setTransferring(false);
        setAddressLibraries(rows => [...(rows ?? []).filter(row => row.libraryId !== library.libraryId), library]);
      }} />}</SyDrawerPresence>
    <SyDrawerPresence>{applying && selectedPolicy && <PolicyApplyDevice tenantId={directory.tenantId} policy={selectedPolicy}
      resources={directory.resources} roleGroups={roleGroups} onClose={() => setApplying(false)} />}</SyDrawerPresence>
    <SyDrawerPresence>{historyScope && selectedPolicy?.resourceId === historyScope.resourceId && directory.tenantId === historyScope.tenantId &&
      selectedPolicy.operations.includes('operation.list-commit-work') && <PolicyHistory scope={historyScope}
        name={selectedPolicy.alias || '策略包'} exits={exits} domains={domains}
        canReadWork={selectedPolicy.operations.includes('operation.get-commit-work')} onClose={() => setHistoryScope(undefined)} />}</SyDrawerPresence>
    <SyDrawerPresence>{nativeImportOpen && savedPackage && <NativePolicyImport tenantId={directory.tenantId} target={{ scope: { tenantId: directory.tenantId, resourceId: selectedId }, saved: savedPackage }} resources={directory.resources} preferredNode={nativeImportNode} onAccessLost={fail}
      onClose={updated => {
        setNativeImportOpen(false);
        if (updated) void load({ tenantId: directory.tenantId, resourceId: selectedId });
      }} />}</SyDrawerPresence>
    <SyDrawerPresence>{packageAction && <SyDrawer rootClassName="sy-drawer" open width={540}
      title={{ create: '新建策略包', copy: '复制策略包', rename: '重命名', archive: '归档策略包' }[packageAction.mode]}
      onClose={locked || packageRetry ? undefined : () => setPackageAction(undefined)}
      closable={!locked && !packageRetry} keyboard={!locked && !packageRetry} maskClosable={!locked && !packageRetry}
      footer={<div className="sy-binding-footer"><Space>
        {packageRetry ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" okText="放弃并关闭" cancelText="继续核对" onConfirm={() => { setPackageAction(undefined); setPackageRetry(false); }}>
          <Button disabled={locked}>放弃并关闭</Button>
        </Popconfirm> : <Button disabled={locked} onClick={() => packageAction.confirm && packageAction.mode !== 'archive' ?
          setPackageAction({ ...packageAction, confirm: false }) : setPackageAction(undefined)}>
          {packageAction.confirm && packageAction.mode !== 'archive' ? '返回修改' : '取消'}</Button>}
        <Button type="primary" danger={packageAction.mode === 'archive'} loading={busy === 'package'} disabled={packageAction.mode !== 'archive' && !packageAction.name.trim()}
          onClick={() => {
            if (packageAction.confirm) void applyPackageAction();
            else { setPackageProblem(undefined); setPackageAction({ ...packageAction, confirm: true }); }
          }}>{packageRetry ? '重试本次提交' : packageAction.mode === 'archive' ? '确认归档' : packageAction.confirm ? '保存' : '下一步'}</Button>
      </Space></div>}>
      <div className="sy-binding-flow">
        {packageAction.mode !== 'archive' && <Steps size="small" current={packageAction.confirm ? 1 : 0}
          items={[{ title: '配置' }, { title: '确认变更' }]} />}
        {archiveBlocked ? <InlineStateBanner status="unsupported" title={packageReason === 'POLICY_PACKAGE_IN_USE' ?
          '仍有设备绑定此策略，无法归档' : '此策略仍直接用于设备安装，无法归档'}>
          {packageReason === 'POLICY_PACKAGE_IN_USE' ? <>请先解除相关设备的策略绑定。 {canViewSubjects && <a href={'/subjects?' + new URLSearchParams({ tenantId: directory.tenantId })}>前往接入角色</a>}</> :
            <>可在安装记录核对生效状态。 {canViewInstallations && <a href={'/installations?' + new URLSearchParams({ tenantId: directory.tenantId, resourceId: selectedId })}>查看安装记录</a>}</>}
        </InlineStateBanner> : packageProblem !== undefined && <InlineStateBanner status={packageRetry ? 'ack_unknown' : 'unknown'} title={packageRetry ? '未收到服务器确认' : controlMessage(packageProblem)}>
          {packageRetry && ACK_UNKNOWN_MESSAGE}
        </InlineStateBanner>}
        <SyStepSlide step={packageAction.confirm ? 'review' : 'config'} index={Number(packageAction.confirm)}>{packageAction.mode === 'archive' ? <div className="sy-binding-impact"><InfoCircleOutlined aria-hidden="true" /><span>归档后将从策略包列表隐藏「{packageAction.name || '此策略包'}」。
          {current?.revision && current.revision !== '0' ? '归档策略停止编辑和应用，历史版本及安装记录仍可查。' : '归档草稿停止编辑和发布。'}
        </span></div> :
          packageAction.confirm ? <dl className="sy-detail-list">
            {packageAction.mode === 'rename' && <div><dt>当前名称</dt><dd>{savedPackage?.name || selectedPolicy?.alias}</dd></div>}
            <div><dt>策略包名称</dt><dd>{packageAction.name.trim()}</dd></div>
          </dl> : <Form layout="vertical" requiredMark={false}>
          <Form.Item label="策略包名称">
            <Input autoFocus value={packageAction.name} disabled={locked || packageRetry} maxLength={128}
              onChange={event => setPackageAction({ ...packageAction, name: event.target.value })} />
          </Form.Item>
        </Form>}</SyStepSlide>
      </div>
    </SyDrawer>}</SyDrawerPresence>
    <SyDrawer rootClassName="sy-drawer" title="确认变更" open={reviewOpen} width={680} onClose={closeReview} closable={!locked} keyboard={!locked} maskClosable={!locked}
      footer={<PlanHashFooter state={state} stage="confirm" previewDisabled={locked} previewLoading={busy === 'preview' || busy === 'submit' && state === 'conflict409'} submitLabel={reviewed?.draft.openWrtDnsWithdrawn ? '确认撤下' : reviewed?.preview.planHash ? '确认并下发' : '发布版本'} onPreview={() => void inspectDraft(reviewed?.draft)} onSubmit={() => void commit()} onRetrySameKey={() => void commit()} onCancel={closeReview} onBack={closeReview} onAbandon={() => { setState('expired'); setReviewed(undefined); closeReview(); }} />}>
      {reviewed && <div className="sy-binding-flow sy-policy-confirm-flow">
        {state === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
        {state === 'conflict409' && <InlineStateBanner status="stale" title="策略已更新，你的修改已保留" />}
        {problem !== undefined && <InlineStateBanner status="unknown" title={state === 'conflict409' ? '最新策略读取失败，请重试。' : controlMessage(problem)} />}
        <div className="sy-policy-confirm-main">
          {reviewed.draft.openWrtDnsWithdrawn ? <div className="sy-binding-impact"><InfoCircleOutlined />
            <span>撤下后，使用「{savedPackage?.name || selectedPolicy?.alias || '此策略包'}」的设备将停止域名分流，恢复按路由器默认规则上网。{deviceRosterText}</span>
          </div> : reviewed.preview.difference ? <>
            {boundDevices && boundDevices.length > 0 && <div className="sy-binding-impact"><InfoCircleOutlined />
              <span>当前有 {boundDevices.length} 台设备使用此策略包，确认下发后将同时影响：{deviceRosterList}</span></div>}
            {(reviewed.preview.difference.rules ?? []).some(change => change.fields?.includes('match.destinationDomainGroups')) &&
              <dl className="sy-detail-list">
                <div><dt>当前域名组</dt><dd>{reviewed.baseline.intent.rules.flatMap(rule => rule.match.destinationDomainGroups ?? [])
                  .map(ref => domains.find(group => group.value === domainGroupKey(ref))?.label ?? `版本 ${ref.revision}`).join('、')}</dd></div>
                <div><dt>变更后</dt><dd>{reviewed.draft.rules.flatMap(rule => rule.match.destinationDomainGroups ?? [])
                  .map(ref => domains.find(group => group.value === domainGroupKey(ref))?.label ?? `版本 ${ref.revision}`).join('、')}</dd></div>
              </dl>}
            {reviewedGroups.length > 0 && <AddressGroupChanges changes={reviewedGroups} />}
            <Difference preview={reviewed.preview} exitText={exitText} />
          </> : <dl className="sy-detail-list">
            <div><dt>策略包</dt><dd>{savedPackage?.name}</dd></div>
            <div><dt>默认动作</dt><dd>{actionText(reviewed.draft.defaultAction)}</dd></div>
            <div><dt>规则</dt><dd>{reviewed.draft.rules.length} 条</dd></div>
          </dl>}
          {!reviewed.preview.planHash && <div className="sy-binding-impact"><InfoCircleOutlined /><span>发布后可将此版本应用到设备。当前设备的上网策略保持原样。</span></div>}
        </div>
        <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <><Descriptions column={1} size="small" items={[{ key: 'plan', label: 'PlanHash', children: reviewed.preview.planHash ? <HashChip value={reviewed.preview.planHash} label="PlanHash" /> : '仅保存配置' }, { key: 'request', label: '排障请求号', children: <HashChip value={reviewed.requestId} label="排障请求号" /> }]} /><Typography.Paragraph copyable={{ text: JSON.stringify({ preview: reviewed.preview, draft: reviewed.draft }, null, 2) }}><pre className="sy-request-json">{JSON.stringify({ preview: reviewed.preview, draft: reviewed.draft }, null, 2)}</pre></Typography.Paragraph></> }]} />
      </div>}
    </SyDrawer>
  </ConsoleLayout>;
}
function Difference({ preview, exitText }: { preview: Preview; exitText: (id?: string) => string }) {
  const diff = preview.difference, impact = diff?.policyImpact, witness = impact?.firstChange;
  const before = diff?.baselineOrder ?? [], after = diff?.candidateOrder ?? [];
  const moves: RuleMove[] = (diff?.rules ?? []).map(change => ({ ruleId: change.ruleId!, op: change.kind === 'added' ? 'added' : change.kind === 'removed' ? 'removed' : 'modified', summary: `${change.after?.action?.kind === 'block' || change.before?.action?.kind === 'block' ? '阻断规则' : '转发规则'} · ${formatConditionSummary(change.after?.match?.sources ?? change.before?.match?.sources ?? [], '不限来源')}` }));
  after.forEach((id, index) => { const old = before.indexOf(id); if (old >= 0 && old !== index && !moves.some(m => m.ruleId === id)) moves.push({ ruleId: id, op: old > index ? 'up' : 'down', from: old + 1, to: index + 1, summary: `第 ${old + 1} 条规则移至第 ${index + 1} 条` }); });
  const outcome = (v: NonNullable<typeof witness>['baseline']) => {
    return v?.action ? { action: v.action.kind === 'block' ? '阻断' : '转发', egress: v.action.egress && exitText(v.action.egress), fallback: v.action.alternatives?.map(exitText).join(' / ') } : null;
  };
  return <><SemanticDiffCard moves={moves} flows={witness ? [{ src: witness.source!, dst: witness.destination!, proto: ({ 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' } as Record<number, string>)[witness.protocol!] || `协议 ${witness.protocol}`, port: witness.destinationPort === undefined ? undefined : String(witness.destinationPort), before: outcome(witness.baseline), after: outcome(witness.candidate) }] : []} verdict={impact?.status === 'complete' ? { kind: 'ok' } : { kind: 'undecidable', reason: impact?.status === 'limit-exceeded' ? '流量比较超过计算上限' : '部分条件无法判定' }} />{impact?.status === 'complete' && !witness && <div className="sy-binding-impact"><InfoCircleOutlined /><span>本次修改不会改变现有流量的转发或阻断结果。</span></div>}{diff?.defaultChanged && <div className="sy-binding-impact"><InfoCircleOutlined /><span>默认处理方式已变化。</span></div>}</>;
}
