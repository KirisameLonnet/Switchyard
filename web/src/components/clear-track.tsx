// 晴轨 · Clear Track v1 — Switchyard 核心 UI 原语参考集合（供 GPT 拆分迁入 web/src/）
// 建议落盘映射：
// - SwitchyardProvider   -> web/src/theme/SwitchyardProvider.tsx
// - StatusGlyph/Badge    -> web/src/components/status/status.tsx
// - HashChip             -> web/src/components/HashChip.tsx
// - AppShell             -> web/src/app/AppShell.tsx
// - PathRibbon           -> web/src/components/PathRibbon.tsx
// - VersionTruthRail     -> web/src/components/VersionTruthRail.tsx
// - SemanticDiffCard     -> web/src/components/SemanticDiffCard.tsx
// - Workbench primitives -> web/src/components/workbench.tsx

import {
  ArrowDownOutlined,
  ArrowUpOutlined,
  AuditOutlined,
  CheckOutlined,
  ClusterOutlined,
  CopyOutlined,
  DatabaseOutlined,
  DeploymentUnitOutlined,
  GatewayOutlined,
  LeftOutlined,
  MenuFoldOutlined,
  MenuOutlined,
  MenuUnfoldOutlined,
  MinusOutlined,
  NodeIndexOutlined,
  PartitionOutlined,
  PlusOutlined,
  RightOutlined,
  SearchOutlined,
  SettingOutlined,
  SwapOutlined,
  UserOutlined,
} from '@ant-design/icons';
import { App, Avatar, Breadcrumb, Button, ConfigProvider, Dropdown, Grid, Menu, Select, Space } from 'antd';
import { SyPopconfirm as Popconfirm, SyTooltip as Tooltip } from './popup-motion';
import zhCN from 'antd/locale/zh_CN';
import { Fragment, useEffect, useRef, useState, useSyncExternalStore, type MouseEvent, type ReactNode } from 'react';
import { SyDiffItem, SyDrawer, SyMotionGroup, SyMotionRoot, SyPresenceBar, SyPulse, SySharedPill } from './motion-primitives';
import { switchyardTheme, withMotionPreference } from '../theme/theme';
import '../theme/tokens.css';
import '../theme/components.css';

// ============================================================================
// 1. SwitchyardProvider -> web/src/theme/SwitchyardProvider.tsx
// ============================================================================

const mq = '(prefers-reduced-motion: reduce)';
const subscribeReducedMotion = (cb: () => void) => {
  const m = window.matchMedia(mq);
  m.addEventListener('change', cb);
  return () => m.removeEventListener('change', cb);
};
const useReducedMotion = () =>
  useSyncExternalStore(subscribeReducedMotion, () => window.matchMedia(mq).matches, () => false);

export function SwitchyardProvider({ children }: { children: ReactNode }) {
  const reduced = useReducedMotion();
  return (
    <ConfigProvider theme={withMotionPreference(switchyardTheme, reduced)} locale={zhCN} componentSize="middle" button={{ autoInsertSpace: false }} form={{ requiredMark: false }}>
      <App><SyMotionRoot reduced={reduced}>{children}</SyMotionRoot></App>
    </ConfigProvider>
  );
}

// ============================================================================
// 2. 状态视觉语法（12 态三重编码） -> web/src/components/status/status.tsx
// ============================================================================

export type SyStatus =
  | 'confirmed'
  | 'matched'
  | 'pending'
  | 'in_progress'
  | 'partial_failed'
  | 'conflict'
  | 'stale'
  | 'unknown'
  | 'ack_unknown'
  | 'unbound_rev0'
  | 'unmanaged'
  | 'config_only'
  | 'unsupported'
  | 'forbidden'
  | 'not_found';

export type Tone =
  | 'ok'
  | 'pending'
  | 'active'
  | 'partial'
  | 'conflict'
  | 'stale'
  | 'unknown'
  | 'unbound'
  | 'unmanaged'
  | 'config'
  | 'unsupported'
  | 'denied';

type Glyph =
  | 'check'
  | 'ring'
  | 'arc'
  | 'half'
  | 'diamond'
  | 'dashring'
  | 'question'
  | 'slot'
  | 'minus'
  | 'doc'
  | 'slash'
  | 'lock'
  | 'cross';

export const STATUS_META: Record<SyStatus, { tone: Tone; glyph: Glyph; label: string }> = {
  confirmed:      { tone: 'ok',          glyph: 'check',    label: '已确认' },
  matched:        { tone: 'ok',          glyph: 'check',    label: '已核对' },
  pending:        { tone: 'pending',     glyph: 'ring',     label: '待生效' },
  in_progress:    { tone: 'active',      glyph: 'arc',      label: '下发中' },
  partial_failed: { tone: 'partial',     glyph: 'half',     label: '部分失败' },
  conflict:       { tone: 'conflict',    glyph: 'diamond',  label: '外部已改动' },
  stale:          { tone: 'stale',       glyph: 'dashring', label: '核对已过期' },
  unknown:        { tone: 'unknown',     glyph: 'question', label: '状态未知' },
  ack_unknown:    { tone: 'unknown',     glyph: 'question', label: '提交结果未知' },
  // 校准：revision === "0" 表示已登记但尚无绑定历史，不等同于已显式未托管或不存在
  unbound_rev0:   { tone: 'unbound',     glyph: 'slot',     label: '未绑定' },
  unmanaged:      { tone: 'unmanaged',   glyph: 'minus',    label: '未托管' },
  config_only:    { tone: 'config',      glyph: 'doc',      label: '仅保存配置' },
  unsupported:    { tone: 'unsupported', glyph: 'slash',    label: '当前平台不支持' },
  forbidden:      { tone: 'denied',      glyph: 'lock',     label: '无权限' },
  not_found:      { tone: 'denied',      glyph: 'cross',    label: '不存在' },
};

const S = { fill: 'none', stroke: 'var(--st-dot)', strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const };
const GLYPHS: Record<Glyph, ReactNode> = {
  check:    <><circle cx="6" cy="6" r="6" fill="var(--st-dot)" /><path d="M3.4 6.2l1.7 1.7 3.5-3.6" {...S} stroke="#fff" strokeWidth="1.5" /></>,
  ring:     <circle cx="6" cy="6" r="4.75" {...S} strokeWidth="2" />,
  arc:      <><circle cx="6" cy="6" r="4.75" {...S} strokeOpacity=".22" strokeWidth="2" />
              <path className="sy-glyph__arc" d="M6 1.25a4.75 4.75 0 1 1-4.75 4.75" {...S} strokeWidth="2" /></>,
  half:     <><circle cx="6" cy="6" r="4.75" {...S} strokeWidth="1.5" /><path d="M6 1.25a4.75 4.75 0 0 1 0 9.5z" fill="var(--st-dot)" /></>,
  diamond:  <><path d="M6 .8 11.2 6 6 11.2.8 6z" fill="var(--st-dot)" /><path d="M6 3.5v3M6 8.4v.1" {...S} stroke="#fff" strokeWidth="1.5" /></>,
  dashring: <><circle cx="6" cy="6" r="4.75" {...S} strokeWidth="1.6" strokeDasharray="2.2 1.8" /><path d="M6 3.6V6l1.6 1" {...S} strokeWidth="1.3" /></>,
  question: <><circle cx="6" cy="6" r="5" {...S} strokeWidth="1.4" />
              <path d="M4.55 4.6a1.5 1.5 0 1 1 2.05 1.4c-.38.17-.6.43-.6.85M6 8.65v.05" {...S} strokeWidth="1.4" /></>,
  slot:     <rect x="1" y="1" width="10" height="10" rx="2" {...S} strokeWidth="1.4" strokeDasharray="2.4 1.6" />,
  minus:    <><circle cx="6" cy="6" r="5" {...S} strokeWidth="1.5" /><path d="M3.6 6h4.8" {...S} strokeWidth="1.5" /></>,
  doc:      <><path d="M2.5 1h4.8L9.5 3.2V11h-7z" {...S} strokeWidth="1.3" /><path d="M4.3 6h3.4M4.3 8h2.4" {...S} strokeWidth="1.2" /></>,
  slash:    <><circle cx="6" cy="6" r="5" {...S} strokeWidth="1.5" /><path d="M2.6 9.4 9.4 2.6" {...S} strokeWidth="1.5" /></>,
  lock:     <><rect x="2" y="5.2" width="8" height="6" rx="1.6" fill="var(--st-dot)" /><path d="M3.8 5.2V3.9a2.2 2.2 0 0 1 4.4 0v1.3" {...S} strokeWidth="1.4" /></>,
  cross:    <><circle cx="6" cy="6" r="5" {...S} strokeWidth="1.5" /><path d="m4 4 4 4M8 4 4 8" {...S} strokeWidth="1.5" /></>,
};

export function StatusGlyph({ status, size = 12 }: { status: SyStatus; size?: number }) {
  const m = STATUS_META[status];
  return (
    <svg className={`sy-glyph sy-glyph--${m.glyph}`} data-tone={m.tone} width={size} height={size}
         viewBox="0 0 12 12" aria-hidden focusable="false">{GLYPHS[m.glyph]}</svg>
  );
}

export function StatusBadge({ status, label, count, detail, size = 'md' }: {
  status: SyStatus; label?: string; count?: { failed: number; total: number };
  detail?: ReactNode; size?: 'sm' | 'md';
}) {
  const m = STATUS_META[status];
  const text = label ?? m.label;
  const node = (
    <span className={`sy-status sy-status--${size}`} data-tone={m.tone} data-status={status}
          aria-label={count ? `${text} ${count.failed}/${count.total}` : text}>
      <StatusGlyph status={status} />
      <span className="sy-status__label">{text}</span>
      {count && <span className="sy-status__count sy-mono">{count.failed}/{count.total}</span>}
    </span>
  );
  return detail ? <Tooltip title={detail}>{node}</Tooltip> : node;
}

/** 术语校准：接口身份确认仅表达原生对应关系，绝不暗示可达性或策略绑定 */
export function formatInterfaceIdentityStatus(confirmationRevision?: string | null): string {
  if (!confirmationRevision || confirmationRevision === '0') {
    return '接口身份未确认';
  }
  return `身份已确认 · r${confirmationRevision}`;
}

// ============================================================================
// 3. HashChip（硬事实等宽胶囊） -> web/src/components/HashChip.tsx
// ============================================================================

export function HashChip({ value, label, kind = 'hash', head = 10, tail = 6, copyable = kind !== 'rev' }: {
  value: string; label: string; kind?: 'hash' | 'rev' | 'native' | 'rule' | 'addr';
  head?: number; tail?: number; copyable?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const long = value.length > head + tail + 1;
  const shown = `${kind === 'rev' ? 'r' : ''}${expanded || !long ? value : `${value.slice(0, head)}…${value.slice(-tail)}`}`;
  const copy = async (e: MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopyFailed(false);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1400);
    } catch { setCopyFailed(true); setExpanded(true); }
  };
  return (
    <span className="sy-chip" data-kind={kind} data-expanded={expanded} title={copyFailed ? '复制不可用，请选中完整内容复制' : undefined}>
      {long ? (
        <button type="button" className="sy-chip__value sy-mono" aria-expanded={expanded}
                aria-label={`${label}：${value}（${expanded ? '收起' : '展开'}）`}
                onClick={(e) => { e.stopPropagation(); setExpanded(v => !v); }}>{shown}</button>
      ) : <span className="sy-chip__value sy-mono" aria-label={`${label}：${value}`}>{shown}</span>}
      {copyable && (
        <button type="button" className="sy-chip__copy" onClick={copy} aria-label={copied ? '已复制' : `复制${label}`}>
          {copied ? <CheckOutlined className="sy-pop" /> : <CopyOutlined />}
        </button>
      )}
      <span className="sy-visually-hidden" aria-live="polite">{copied ? `${label}已复制` : ''}</span>
    </span>
  );
}

// ============================================================================
// 4. AppShell & ScopeBar（3 分组 8 项主导航） -> web/src/app/AppShell.tsx
// ============================================================================

export type NavRouteKey =
  | '/subjects'
  | '/policies'
  | '/installations'
  | '/nodes'
  | '/objects'
  | '/egresses'
  | '/audit'
  | '/settings';

export interface NavCapabilityMap {
  /** 仅展示具备对应后端能力/授权的入口，不放置模拟按钮 */
  [route: string]: { visible?: boolean; disabled?: boolean; reason?: string } | undefined;
}

const NAV_GROUPS: Array<{
  label: string;
  children: Array<{ key: NavRouteKey; icon: ReactNode; label: string }>;
}> = [
  {
    label: '接入与策略',
    children: [
      { key: '/subjects',      icon: <NodeIndexOutlined />,      label: '接入角色' },
      { key: '/policies',      icon: <PartitionOutlined />,      label: '策略包' },
      { key: '/installations', icon: <DeploymentUnitOutlined />, label: '安装记录' },
    ],
  },
  {
    label: '资源与对象',
    children: [
      { key: '/nodes',    icon: <ClusterOutlined />,  label: '节点与接口' },
      { key: '/objects',  icon: <DatabaseOutlined />, label: '对象库' },
      { key: '/egresses', icon: <GatewayOutlined />,  label: '稳定出口' },
    ],
  },
  {
    label: '追踪与管理',
    children: [
      { key: '/audit',    icon: <AuditOutlined />,   label: '审计' },
      { key: '/settings', icon: <SettingOutlined />, label: '租户设置' },
    ],
  },
];

export function AppShell({ tenant, tenants = [], onSwitchTenant, scope, user, onLogout, onOpenJump, capabilities, children }: {
  tenant: { alias: string; id: string };
  tenants?: Array<{ alias: string; id: string }>;
  onSwitchTenant?: (tenantId: string) => void;
  scope: { title: string; href?: string }[];
  user: { name: string };
  onLogout?: () => void;
  onOpenJump: () => void;
  capabilities?: NavCapabilityMap;
  children: ReactNode;
}) {
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const screens = Grid.useBreakpoint();
  const mobile = screens.md === false;
  const compact = collapsed || screens.xl === false;
  const main = useRef<HTMLElement>(null);
  const [title, setTitle] = useState('');
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const surface = main.current;
    if (!surface) return;
    let heading: HTMLHeadingElement | null = null;
    let intersection: IntersectionObserver | undefined;
    function bindHeading() {
      const current = surface?.querySelector('h1') ?? null;
      if (current === heading) return;
      intersection?.disconnect();
      heading = current;
      setTitle(current?.textContent ?? '');
      setScrolled(false);
      if (!current) return;
      intersection = new IntersectionObserver(([entry]) => {
        setScrolled(!entry.isIntersecting && entry.boundingClientRect.top < 48);
      }, { rootMargin: '-48px 0px 0px 0px' });
      intersection.observe(current);
    }
    const content = new MutationObserver(bindHeading);
    content.observe(surface, { childList: true, subtree: true });
    bindHeading();
    return () => { content.disconnect(); intersection?.disconnect(); };
  }, []);
  const { pathname } = location;
  const selected = '/' + (pathname.split('/')[1] || 'subjects');

  const menuItems = NAV_GROUPS.map((group) => ({
    type: 'group' as const,
    label: group.label,
    children: group.children
      .filter((item) => capabilities?.[item.key]?.visible !== false)
      .map((item) => {
        const cap = capabilities?.[item.key];
        return {
          key: item.key,
          icon: <span className="ant-menu-item-icon">{item.key === selected && <SySharedPill />}{item.icon}</span>,
          disabled: cap?.disabled,
          label: cap?.disabled && cap.reason
            ? <Tooltip title={cap.reason}><span>{item.label}</span></Tooltip>
            : <a href={tenant.id ? `${item.key}?${new URLSearchParams({ tenantId: tenant.id })}` : item.key}>{item.label}</a>,
        };
      }),
  })).filter((g) => g.children.length > 0);

  return (
    <div className="sy-shell" data-collapsed={compact && !mobile}>
      <aside className="sy-rail" aria-label="主导航">
        <div className="sy-rail__brand">
          <span className="sy-brandmark" aria-hidden />
          <span className="sy-rail__name" aria-hidden={compact}>Switchyard</span>
        </div>
        <SyMotionGroup><Menu mode="inline" inlineCollapsed={compact} items={menuItems} selectedKeys={[selected]} className="sy-rail__menu sy-motion-nav" /></SyMotionGroup>
        <Button type="text" className="sy-rail__toggle" aria-label={collapsed ? '展开导航' : '折叠导航'}
                icon={collapsed ? <MenuUnfoldOutlined /> : <MenuFoldOutlined />} onClick={() => setCollapsed(v => !v)} />
      </aside>
      {mobile && <SyDrawer rootClassName="sy-mobile-nav" title="Switchyard" placement="left" width={232} open={mobileOpen} onClose={() => setMobileOpen(false)}>
        <nav aria-label="移动导航"><SyMotionGroup><Menu mode="inline" className="sy-motion-nav" items={menuItems} selectedKeys={[selected]} /></SyMotionGroup></nav>
      </SyDrawer>}
      <header className="sy-topbar">
        {mobile && <Button type="text" icon={<MenuOutlined />} aria-label="打开导航" onClick={() => setMobileOpen(true)} />}
        <Dropdown trigger={['click']} menu={{
          items: tenants.map((t) => ({
            key: t.id,
            label: <span>{t.alias}{t.alias !== t.id && <> <span className="sy-mono sy-tenant-pill__id">{t.id.slice(0, 8)}</span></>}</span>,
            onClick: () => onSwitchTenant?.(t.id),
          })),
        }}>
          <button type="button" className="sy-tenant-pill" disabled={!onSwitchTenant || tenants.length === 0} aria-label={`当前租户 ${tenant.alias}`}>
            <span className="sy-tenant-pill__dot" aria-hidden />{tenant.alias}
            {tenant.alias !== tenant.id && <span className="sy-mono sy-tenant-pill__id">{tenant.id.slice(0, 8)}</span>}<SwapOutlined />
          </button>
        </Dropdown>
        <div className="sy-scope" data-sy-scrolled={scrolled}>
          <Breadcrumb items={scope.map(s => ({ title: s.href ? <a href={s.href}>{s.title}</a> : s.title }))} />
          <span className="sy-scroll-title" aria-hidden="true">{title}</span>
        </div>
        <span className="sy-topbar__spacer" />
        <Tooltip title="按提交编号查找记录">
          <button type="button" className="sy-jump" aria-label="按编号查找记录" onClick={onOpenJump}>
            <SearchOutlined /><span>按编号查找记录</span><kbd>Ctrl K</kbd>
          </button>
        </Tooltip>
        <Dropdown trigger={['click']} menu={{ items: [{ key: 'logout', label: '退出登录', disabled: !onLogout, onClick: onLogout }] }}>
          <button type="button" className="sy-user" aria-label={`用户 ${user.name}`}><Avatar size={26} icon={user.name === '当前会话' ? <UserOutlined /> : undefined}>{user.name === '当前会话' ? undefined : user.name[0]}</Avatar></button>
        </Dropdown>
      </header>
      <main className="sy-main" ref={main}>{children}</main>
    </div>
  );
}

// ============================================================================
// 5. PathRibbon（接入路径胶囊链） -> web/src/components/PathRibbon.tsx
// ============================================================================

type LinkState = 'solid' | 'flow' | 'gap';
function Connector({ state }: { state: LinkState }) {
  return (
    <svg className="sy-ribbon__link" data-state={state} width="30" height="10" viewBox="0 0 30 10" aria-hidden>
      <path d="M1 5H24" className="sy-ribbon__line" />
      <path d="M22 1.8 26.5 5 22 8.2" className="sy-ribbon__head" />
    </svg>
  );
}

export function PathRibbon({ node, accessPoint, policy, install, compact = false, size = 'sm', policyUnknown = false }: {
  node: { alias: string }; accessPoint: { alias: string };
  policy: { alias: string; version: string } | null;
  install?: { status: SyStatus; label?: string; count?: { failed: number; total: number } };
  compact?: boolean;
  size?: 'sm' | 'md';
  policyUnknown?: boolean;
}) {
  const l2: LinkState = install?.status === 'in_progress' ? 'flow' : 'solid';
  const stateLabel = install && (install.label ?? STATUS_META[install.status].label);
  return (
    <div className="sy-ribbon" data-compact={compact} data-size={size}
         aria-label={`接入路径：${[node.alias, accessPoint.alias].filter(Boolean).join(' · ')}${policy ? ` → ${policy.alias} ${policy.version}` : ''}${stateLabel ? ` → ${stateLabel}` : ''}`}>
      <span className="sy-ribbon__seg sy-ribbon__seg--origin">
        <span className="sy-ribbon__node">{node.alias}</span>
        {accessPoint.alias && <><span className="sy-ribbon__sep">·</span><span>{accessPoint.alias}</span></>}
      </span>
      {policy && <><Connector state="solid" /><span className="sy-ribbon__seg sy-ribbon__seg--policy">{!compact && <span>{policy.alias}</span>}<span>{policy.version}</span></span></>}
      {install && <><Connector state={policy ? l2 : 'gap'} /><StatusBadge status={install.status} label={install.label} count={install.count} size="sm" /></>}
    </div>
  );
}

// ============================================================================
// 6. VersionTruthRail（四层真相轨道 + Config-Only 2 站模式）
//    -> web/src/components/VersionTruthRail.tsx
// ============================================================================

export interface RailStation {
  key: 'committed' | 'target' | 'acked' | 'observed';
  status: SyStatus;
  rev?: string;
  caption?: ReactNode;
  stateLabel?: string;
}
export interface RailLink {
  kind: 'continuous' | 'flow' | 'offset' | 'broken';
  note?: string;
  tone?: Tone;
}

const STATION_TITLE = {
  committed: '已提交',
  target: '当前目标',
  acked: '节点生效',
  observed: '设备核对',
} as const;

/** uint64 修订号差值计算：全链路使用字符串与 BigInt，严禁 Number() 截断精度 */
export const revDelta = (targetRev: string, workRev: string): string =>
  (BigInt(targetRev) - BigInt(workRev)).toString();

export const isTargetAhead = (targetRev: string, workRev: string): boolean =>
  BigInt(targetRev) > BigInt(workRev);

function RailConnector({ kind, note, tone = 'unmanaged' }: RailLink) {
  const d = kind === 'offset' ? 'M0 14 H40 L50 6 H100'
          : kind === 'broken' ? 'M0 12 H38 M62 12 H100' : 'M0 12 H100';
  return (
    <li className="sy-truth__link" data-kind={kind} data-tone={tone} aria-hidden={!note}>
      <svg viewBox="0 0 100 20" preserveAspectRatio="none" className="sy-truth__svg">
        <path d={d} vectorEffect="non-scaling-stroke" />
        {kind === 'broken' && <path className="sy-truth__cut" d="M43 6 L48 18 M52 6 L57 18" vectorEffect="non-scaling-stroke" />}
      </svg>
      {note && <span className="sy-truth__note">{note}</span>}
    </li>
  );
}

export function VersionTruthRail({ stations, links, mode = 'network' }: {
  stations: RailStation[];
  links: RailLink[];
  mode?: 'network' | 'config_only';
}) {
  const visibleStations = mode === 'config_only'
    ? stations.filter((s) => s.key === 'committed' || s.key === 'target')
    : stations;
  const visibleLinks = mode === 'config_only' ? links.slice(0, 1) : links;

  return (
    <ol className="sy-truth" data-mode={mode}
        aria-label={mode === 'config_only'
          ? '配置版本进度：已提交、当前目标'
          : '配置与设备进度：已提交、当前目标、节点生效、设备核对'}>
      {visibleStations.map((s, i) => (
        <Fragment key={s.key}>
          <li className="sy-truth__station" data-tone={STATUS_META[s.status].tone}>
            <span className="sy-truth__title">{STATION_TITLE[s.key]}</span>
            <SyPulse className="sy-truth__node" kind="confirmation" signal={s.status === 'confirmed' ? s.rev ?? s.status : s.status} active={s.status === 'confirmed'}><StatusGlyph status={s.status} size={14} /></SyPulse>
            {s.rev ? <span className="sy-mono sy-truth__rev">版本 {s.rev}</span> : <span className="sy-truth__rev is-empty">—</span>}
            {s.status !== 'config_only' && <span className="sy-truth__state">{s.stateLabel ?? STATUS_META[s.status].label}</span>}
            {s.caption && <span className="sy-truth__caption">{s.caption}</span>}
          </li>
          {i < visibleLinks.length && <RailConnector {...visibleLinks[i]} />}
        </Fragment>
      ))}

    </ol>
  );
}

// ============================================================================
// 7. SemanticDiffCard（规则变化 + 首条匹配流量示例）
//    -> web/src/components/SemanticDiffCard.tsx
// ============================================================================

export type RuleMove = {
  ruleId: string;
  op: 'up' | 'down' | 'added' | 'removed' | 'modified';
  from?: number;
  to?: number;
  summary: string;
  preservedFields?: number;
};
export type RuleAction = { action: string; egress?: string; fallback?: string };
export type FlowSample = {
  src: string;
  dst: string;
  proto: string;
  port?: string;
  before: RuleAction | null;
  after: RuleAction | null;
  firstRule?: string;
};
export type SemanticVerdict =
  | { kind: 'ok' }
  | { kind: 'undecidable'; reason: string }
  | { kind: 'limit'; limit: number; evaluated: number };

const MOVE_OP = {
  up:       { icon: <ArrowUpOutlined />,   cls: 'up',      text: (m: RuleMove) => `↑ ${m.from}→${m.to}` },
  down:     { icon: <ArrowDownOutlined />, cls: 'down',    text: (m: RuleMove) => `↓ ${m.from}→${m.to}` },
  added:    { icon: <PlusOutlined />,      cls: 'added',   text: () => '新增' },
  removed:  { icon: <MinusOutlined />,     cls: 'removed', text: () => '删除' },
  modified: { icon: <span>Δ</span>,        cls: 'mod',     text: () => '修改' },
};
const formatAction = (a: RuleAction | null) =>
  a ? [a.action, a.egress && `→ ${a.egress}`, a.fallback && `备选 ${a.fallback}`].filter(Boolean).join(' ') : '无匹配';

export function SemanticDiffCard({ moves, flows, verdict }: {
  moves: RuleMove[];
  flows: FlowSample[];
  verdict: SemanticVerdict;
}) {
  return (
    <section className="sy-diff" aria-label="语义差异">
      <header className="sy-diff__head"><h3>规则变化</h3><span className="sy-diff__count tnum">{moves.length} 处</span></header>
      <ul className="sy-diff__moves">
        {moves.map((m, i) => (
          <SyDiffItem index={i} key={m.ruleId} className={`sy-diff__move is-${MOVE_OP[m.op].cls}`}>
            <span className="sy-diff__op">{MOVE_OP[m.op].icon}<span className="tnum">{MOVE_OP[m.op].text(m)}</span></span>

            <span className="sy-diff__summary">{m.summary}</span>
            {!!m.preservedFields && (
              <span className="sy-diff__keep" title="这些字段未在本次编辑中改动，将原样保留">
                含 {m.preservedFields} 项附加条件
              </span>
            )}
          </SyDiffItem>
        ))}
      </ul>

      <header className="sy-diff__head"><h3>流量影响</h3></header>
      {verdict.kind !== 'ok' && (
        <div className="sy-diff__calm" data-tone={verdict.kind === 'limit' ? 'stale' : 'unknown'} role="status">
          {verdict.kind === 'undecidable'
            ? <><b>无法判定</b>：{verdict.reason}。以下示例仅覆盖可判定部分。</>
            : <><b>已达计算上限</b>：已评估 <span className="tnum">{verdict.evaluated}</span> / 上限 <span className="tnum">{verdict.limit}</span> 条组合，结果不完整。</>}
        </div>
      )}
      {flows.length > 0 && <ol className="sy-diff__flows">
        {flows.map((f, i) => (
          <SyDiffItem index={moves.length + i} key={i} className="sy-flow">
            <span className="sy-flow__tuple sy-mono">
              <span>{f.src}</span><span className="sy-flow__arrow" aria-label="到">→</span><span>{f.dst}</span>
              <span className="sy-flow__proto">{f.proto}{f.port ? `:${f.port}` : ''}</span>
            </span>
            <span className="sy-flow__acts">
              <span className="sy-act is-before">{formatAction(f.before)}</span>
              <span className="sy-flow__then" aria-label="变为">⟶</span>
              <span className={`sy-act is-after${formatAction(f.before) !== formatAction(f.after) ? ' is-changed' : ''}`}>
                {formatAction(f.after)}
              </span>
            </span>
            {f.firstRule && <span className="sy-flow__rule">首条命中 <code className="sy-mono">{f.firstRule}</code></span>}
          </SyDiffItem>
        ))}
      </ol>}
    </section>
  );
}

// ============================================================================
// 8. Workbench 原语（IdentityCell / FloatingBatchBar / CursorPager /
//    InlineStateBanner / PlanHashFooter） -> web/src/components/workbench.tsx
// ============================================================================

/** 主列双行：别名 + 等宽原生键 */
export function IdentityCell({ alias, nativeKey, meta }: { alias: string; nativeKey: string; meta?: ReactNode }) {
  return (
    <div className="sy-ident">
      <span className="sy-ident__alias">{alias}</span>
      <span className="sy-ident__sub"><HashChip value={nativeKey} label="原生键" kind="native" head={18} tail={6} />{meta}</span>
    </div>
  );
}

/** 浮动批量操作岛（配合 ProTable tableAlertRender={false}） */
export function FloatingBatchBar({ count, hint, children, onClear }: {
  count: number; hint?: ReactNode; children: ReactNode; onClear: () => void;
}) {
  return (
    <SyPresenceBar visible={count > 0} kind="batch">
      <span className="sy-island__count"><b className="tnum"><SyPulse kind="count" signal={count}>{count}</SyPulse></b> 项已选</span>
      {hint && <span className="sy-island__hint">{hint}</span>}
      <span className="sy-island__sep" aria-hidden />
      <Space size={6}>{children}</Space>
      <Button type="text" size="small" onClick={onClear}>清除选择</Button>
    </SyPresenceBar>
  );
}

/** 服务端快照游标分页：不伪造总数或页码；快照变化或刷新失败时禁止翻页并要求重读第一页 */
export function CursorPager({
  pageSize,
  pageSizeOptions = [],
  onPageSize,
  hasPrev,
  hasNext,
  onPrev,
  onNext,
  sortHint,
  snapshotStale = false,
  onResetFirstPage,
}: {
  pageSize: number;
  pageSizeOptions?: number[];
  onPageSize: (n: number) => void;
  hasPrev: boolean;
  hasNext: boolean;
  onPrev: () => void;
  onNext: () => void;
  sortHint: string;
  snapshotStale?: boolean;
  onResetFirstPage?: () => void;
}) {
  if (!hasPrev && !hasNext && !snapshotStale) return null;
  return (
    <nav className="sy-pager" aria-label="分页">
      <span className="sy-pager__meta">
        <span>{sortHint}</span>
        {pageSizeOptions.length > 1 && <><span> · 每页</span>
        <Select
          size="small"
          variant="borderless"
          value={pageSize}
          disabled={snapshotStale}
          onChange={onPageSize}
          options={pageSizeOptions.map(v => ({ value: v, label: v }))}
        />
        <span>条</span></>}
        {snapshotStale && <span className="sy-pager__stale">快照已变化</span>}
      </span>
      <Space size={4}>
        {snapshotStale && onResetFirstPage ? (
          <Button size="small" type="primary" onClick={onResetFirstPage}>从第一页重读</Button>
        ) : (
          <>
            <Button size="small" aria-label="上一页" icon={<LeftOutlined aria-hidden />} disabled={snapshotStale || !hasPrev} onClick={onPrev}>上一页</Button>
            <Button size="small" aria-label="下一页" disabled={snapshotStale || !hasNext} onClick={onNext}>下一页<RightOutlined aria-hidden /></Button>
          </>
        )}
      </Space>
    </nav>
  );
}

/** 嵌入式状态横幅（校准：同时绑定 data-tone 与 data-status） */
export function InlineStateBanner({ status, title, children, actions }: {
  status: SyStatus; title: string; children?: ReactNode; actions?: ReactNode;
}) {
  const urgent = status === 'ack_unknown' || status === 'partial_failed';
  return (
    <div className="sy-banner" data-tone={STATUS_META[status].tone} data-status={status} data-compact={!children || undefined} role={urgent ? 'alert' : 'status'}>
      <span className="sy-banner__glyph"><StatusGlyph status={status} size={16} /></span>
      <div className="sy-banner__text"><div className="sy-banner__title">{title}</div>{children && <div className="sy-banner__body">{children}</div>}</div>
      {actions && <div className="sy-banner__actions">{actions}</div>}
    </div>
  );
}

/** 抽屉吸底 PlanHash 绑定条（409 并发冲突用琥珀 stale，ACK 丢失锁定草稿原幂等键重试） */
export type PlanState = 'none' | 'fresh' | 'expired' | 'submitting' | 'ack_unknown' | 'conflict409';
export function PlanHashFooter(p: {
  state: PlanState;
  stage: 'configure' | 'confirm';
  previewDisabled?: boolean;
  previewLoading?: boolean;
  submitLabel: string;
  onPreview: () => void;
  onSubmit: () => void;
  onRetrySameKey: () => void;
  onCancel: () => void;
  onBack: () => void;
  onAbandon: () => void;
}) {
  const unknown = p.state === 'ack_unknown';
  const expired = p.state === 'expired' || p.state === 'conflict409';
  const submitting = p.state === 'submitting';
  const confirm = p.stage === 'confirm' && (p.state === 'fresh' || submitting);
  return <div className="sy-binding-footer" data-state={p.state}>
    <span className="sy-binding-footer-state">{unknown ? '等待确认' : expired ? '配置已变更，请重新预览' : submitting ? '正在提交' : ''}</span>
    <Space size={8}>
      {unknown ? <Popconfirm title="关闭后无法继续重试本次提交（不会撤回可能已生效的变更）" okText="放弃并关闭" cancelText="继续核对" onConfirm={p.onAbandon}><Button>放弃并关闭</Button></Popconfirm>
        : <Button disabled={submitting || p.previewLoading} onClick={p.stage === 'confirm' ? p.onBack : p.onCancel}>{p.stage === 'confirm' ? '← 返回修改' : '取消'}</Button>}
      {unknown ? <Button type="primary" onClick={p.onRetrySameKey}>重试本次提交</Button>
        : confirm ? <Button type="primary" loading={submitting} disabled={submitting} onClick={p.onSubmit}>{p.submitLabel}</Button>
        : <Button type="primary" disabled={p.previewDisabled} loading={p.previewLoading} onClick={p.onPreview}>{p.stage === 'confirm' ? '重新预览' : '预览变更 →'}</Button>}
    </Space>
  </div>;
}
