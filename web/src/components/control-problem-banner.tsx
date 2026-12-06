import { Collapse } from 'antd';
import type { ReactNode } from 'react';
import type { ConsoleResource } from '../api/console-directory';
import { ControlError, controlMessage } from '../api/control';
import { HashChip, InlineStateBanner, type SyStatus } from './clear-track';

export function ControlProblemBanner({ error, resources = [], status = 'unknown', title, children, actions }: {
  error: unknown; resources?: ConsoleResource[]; status?: SyStatus; title?: string; children?: ReactNode; actions?: ReactNode;
}) {
  const diagnostic = error instanceof ControlError ? error.compilation : undefined;
  const node = diagnostic?.nodeId
    ? resources.find(resource => resource.kind === 'node' && resource.resourceId === diagnostic.nodeId)
    : undefined;
  const nodeHint = node?.alias ? `涉及节点：${node.alias}` : undefined;
  const technical = diagnostic && <Collapse className="sy-binding-details" size="small" items={[{ key: 'technical', label: '技术详情', children: <dl className="sy-detail-list">
    <div><dt>错误代码</dt><dd><code>{diagnostic.code}</code></dd></div>
    {diagnostic.nodeId && <div><dt>节点标识</dt><dd><HashChip label="节点标识" value={diagnostic.nodeId} /></dd></div>}
    {diagnostic.field && <div><dt>字段</dt><dd><code>{diagnostic.field}</code></dd></div>}
    {diagnostic.missingSuffixes && <div><dt>域名后缀</dt><dd>{diagnostic.missingSuffixes}</dd></div>}
  </dl> }]} />;

  return <>
    <InlineStateBanner status={status} title={title ?? controlMessage(error)} actions={actions}>
      {nodeHint && <div>{nodeHint}</div>}
      {children}
    </InlineStateBanner>
    {technical}
  </>;
}
