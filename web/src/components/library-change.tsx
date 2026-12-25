import { useEffect, useRef, useState } from 'react';
import { Collapse, Descriptions, Typography } from 'antd';
import { ControlError } from '../api/control';
import { emptyLibrary, getLibrary, libraryAccessLost, previewLibrary, submitLibrary, type LibraryConfig, type LibraryCurrent,
  type LibraryPreview, type LibraryScope, type LibrarySubmission } from '../api/object-library';
import { HashChip, InlineStateBanner, PlanHashFooter, type PlanState } from './clear-track';
import { ControlProblemBanner } from './control-problem-banner';
import type { ConsoleResource } from '../api/console-directory';

type Reviewed = { preview: LibraryPreview; request: LibrarySubmission; before: LibraryConfig };

/**
 * One reviewed change to an object library. build receives the latest saved
 * configuration, so unrelated changes made meanwhile are kept.
 */
export function useLibraryChange({ scope, initial, onSaved, onAccessLost }: {
  scope: LibraryScope; initial?: LibraryCurrent; onSaved: () => void; onAccessLost: (error: unknown) => void;
}) {
  const [baseline, setBaseline] = useState(initial);
  const [reviewed, setReviewed] = useState<Reviewed>();
  const [state, setState] = useState<PlanState>('none');
  const [busy, setBusy] = useState<'preview' | 'submit'>();
  const [problem, setProblem] = useState<unknown>();
  const lifetime = useRef(new AbortController());
  useEffect(() => {
    const abort = new AbortController(); lifetime.current = abort;
    return () => abort.abort();
  }, []);
  async function failed(error: unknown) {
    const signal = lifetime.current.signal;
    if (error instanceof ControlError && error.status === 409) {
      setState('conflict409'); setProblem(undefined);
      try { const current = await getLibrary(scope, signal); if (!signal.aborted) setBaseline(current); }
      catch (readError) { if (!signal.aborted) { if (libraryAccessLost(readError)) onAccessLost(readError); else setProblem(readError); } }
    } else if (libraryAccessLost(error)) onAccessLost(error);
    else { setState('expired'); setProblem(error); }
  }
  async function preview(build: (library: LibraryConfig) => LibraryConfig) {
    if (busy || state === 'ack_unknown') return;
    const signal = lifetime.current.signal;
    setBusy('preview'); setProblem(undefined);
    try {
      const before = baseline?.library ?? emptyLibrary(), library = build(before), revision = baseline?.revision ?? '0';
      const result = await previewLibrary(scope, library, revision, signal);
      if (signal.aborted) return;
      setReviewed({ preview: result, before, request: { tenantId: scope.tenantId, libraryId: scope.libraryId, library, requestId: crypto.randomUUID(),
        idempotencyKey: crypto.randomUUID(), planHash: result.planHash, ...(revision === '0' ? { createIfAbsent: true } : { expectedRevision: revision }) } });
      setState('fresh');
    } catch (error) { if (!signal.aborted) await failed(error); }
    finally { if (!signal.aborted) setBusy(undefined); }
  }
  async function submit() {
    if (busy || !reviewed || !['fresh', 'ack_unknown'].includes(state)) return;
    const signal = lifetime.current.signal;
    setBusy('submit'); setState('submitting'); setProblem(undefined);
    try {
      await submitLibrary(scope, reviewed.request, signal);
      if (!signal.aborted) onSaved();
    } catch (error) {
      if (signal.aborted) return;
      if (error instanceof ControlError && [400, 401, 403, 404, 409, 412].includes(error.status)) await failed(error);
      else setState('ack_unknown');
    } finally { if (!signal.aborted) setBusy(undefined); }
  }
  return { baseline, reviewed, state, busy, problem, preview, submit, locked: !!busy || state === 'ack_unknown',
    back: () => { setReviewed(undefined); setState('none'); setProblem(undefined); } };
}
export const LIBRARY_MEMBER_LIMIT = 4096;
export type LibraryChange = ReturnType<typeof useLibraryChange>;

export function LibraryChangeFooter({ change, submitLabel, onPreview, onClose, onBack = change.back, disabled }: {
  change: LibraryChange; submitLabel: string; onPreview: () => void; onClose: () => void; onBack?: () => void; disabled?: boolean;
}) {
  return <PlanHashFooter state={change.state} stage={change.reviewed ? 'confirm' : 'configure'} submitLabel={submitLabel}
    previewDisabled={disabled || change.locked} previewLoading={change.busy === 'preview'} onPreview={onPreview} onSubmit={() => void change.submit()}
    onRetrySameKey={() => void change.submit()} onCancel={onClose} onBack={onBack} onAbandon={onClose} />;
}

export function LibraryChangeNotice({ change, resources }: { change: LibraryChange; resources: ConsoleResource[] }) {
  return <>
    {change.problem !== undefined && <ControlProblemBanner error={change.problem} resources={resources} />}
    {change.state === 'ack_unknown' && <InlineStateBanner status="ack_unknown" title="未收到服务器确认">网络可能中断，本次提交也许已经生效。重试会沿用原请求，不会重复下发。</InlineStateBanner>}
    {change.state === 'conflict409' && <InlineStateBanner status="stale" title="配置或来源已更新，请重新预览">你的修改已保留。</InlineStateBanner>}
  </>;
}

export function LibraryChangeDetails({ change }: { change: LibraryChange }) {
  const { reviewed, baseline } = change;
  if (!reviewed) return null;
  return <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <Descriptions column={1} size="small" items={[
    { key: 'revision', label: '基线修订', children: <HashChip value={baseline?.revision ?? '0'} kind="rev" label="基线修订" copyable /> },
    { key: 'plan', label: 'PlanHash', children: <HashChip value={reviewed.preview.planHash} label="PlanHash" /> },
    { key: 'candidate', label: '候选摘要', children: <HashChip value={reviewed.preview.candidateDigest!} label="候选摘要" /> },
    { key: 'request', label: '排障请求号', children: <HashChip value={reviewed.request.idempotencyKey!} label="排障请求号" /> },
    { key: 'raw', label: '原始请求', children: <Typography.Paragraph className="sy-request-json" copyable={{ text: JSON.stringify(reviewed.request, null, 2) }}><pre>{JSON.stringify(reviewed.request, null, 2)}</pre></Typography.Paragraph> },
  ]} /> }]} />;
}
