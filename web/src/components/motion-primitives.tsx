import { Collapse, Drawer, Segmented, Tabs, type CollapseProps, type DrawerProps, type SegmentedProps, type TabsProps } from 'antd';
import { AnimatePresence, LayoutGroup, LazyMotion, MotionConfig, useIsPresent, usePresence, type HTMLMotionProps, type Variants } from 'motion/react';
import * as m from 'motion/react-m';
import {
  Children, createContext, forwardRef, useContext, useEffect, useId, useLayoutEffect, useRef,
  useState, useSyncExternalStore, type ComponentPropsWithoutRef, type ReactNode,
} from 'react';
import { useMobileSheet } from './mobile-sheet';
import '../theme/motion.css';

const ease = [0.32, 0.72, 0, 1] as const;
const mobileQuery = '(max-width: 767px)';
const viewportBreakpoints = ['(max-width: 1279px)', '(max-width: 1023px)', mobileQuery];
const loadFeatures = () => import('./motion-features').then(module => module.default);

function subscribeMobile(callback: () => void) {
  const media = window.matchMedia(mobileQuery);
  media.addEventListener('change', callback);
  return () => media.removeEventListener('change', callback);
}

function useViewportQuiet() {
  const [quiet, setQuiet] = useState(false);
  useEffect(() => {
    const root = document.documentElement;
    const breakpoints = viewportBreakpoints.map(query => window.matchMedia(query));
    let timeout: ReturnType<typeof setTimeout>;
    function settle() {
      delete root.dataset.syResizing;
      setQuiet(false);
    }
    function quietDuringResize() {
      root.dataset.syResizing = 'true';
      setQuiet(true);
      clearTimeout(timeout);
      timeout = setTimeout(settle, 200);
    }
    window.addEventListener('resize', quietDuringResize);
    breakpoints.forEach(media => media.addEventListener('change', quietDuringResize));
    return () => {
      window.removeEventListener('resize', quietDuringResize);
      breakpoints.forEach(media => media.removeEventListener('change', quietDuringResize));
      clearTimeout(timeout);
      delete root.dataset.syResizing;
    };
  }, []);
  return quiet;
}

const MotionPreference = createContext({ enabled: false, mobile: false, quiet: false });
export const useSyMotion = () => useContext(MotionPreference);
const currentMobile = () => window.matchMedia(mobileQuery).matches;

export function SyMotionRoot({ children, reduced }: { children: ReactNode; reduced: boolean }) {
  const quiet = useViewportQuiet();
  const mobile = useSyncExternalStore(subscribeMobile, currentMobile, () => false);
  const enabled = !quiet && !reduced;
  return <MotionPreference.Provider value={{ enabled, mobile, quiet }}>
    <LazyMotion features={loadFeatures} strict>
      <MotionConfig reducedMotion="user" transition={enabled ? { ease } : { duration: 0 }}>
        {children}
      </MotionConfig>
    </LazyMotion>
  </MotionPreference.Provider>;
}

type Slide = { distance: number; duration: number; direction: number; enabled: boolean; vertical: boolean };
const shift = ({ vertical, distance, direction }: Slide, sign: number) => vertical
  ? { y: distance * direction * sign } : { x: distance * direction * sign };
const slides = {
  enter: (slide: Slide) => ({ ...shift(slide, 1), opacity: 0 }),
  current: (slide: Slide) => ({
    ...shift(slide, 0), opacity: 1,
    transition: { duration: slide.enabled ? slide.duration : 0, ease,
      opacity: { delay: slide.enabled ? slide.duration * 0.5 : 0, duration: slide.enabled ? slide.duration * 0.5 : 0, ease } },
  }),
  exit: (slide: Slide) => ({
    ...shift(slide, -1), opacity: 0,
    transition: { duration: slide.enabled ? slide.duration : 0, ease,
      opacity: { duration: slide.enabled ? slide.duration * 0.3 : 0, ease } },
  }),
} satisfies Variants;

const SlidePanel = forwardRef<HTMLDivElement, { slide: Slide; children: ReactNode }>(
  function SlidePanel({ slide, children }, ref) {
    const present = useIsPresent();
    const { enabled } = useContext(MotionPreference);
    const exit = enabled ? 'exit' : { x: 0, y: 0, opacity: 0, transition: { duration: 0 } };
    return <m.div ref={ref} data-sy-slide="" data-sy-current={present} aria-hidden={present ? undefined : true}
      {...(!present ? { inert: '' } : {})} initial={slide.enabled ? 'enter' : false} animate="current" exit={exit}
      variants={slides} custom={slide}>
      {children}
    </m.div>;
  },
);

export function SyStepSlide({ step, index, kind = 'step', keyboard = false, children }: {
  step: string; index: number; kind?: 'step' | 'tab' | 'empty' | 'view'; keyboard?: boolean; children: ReactNode;
}) {
  const { enabled, mobile } = useContext(MotionPreference);
  const prior = useRef(index);
  const direction = index >= prior.current ? 1 : -1;
  useLayoutEffect(() => { prior.current = index; }, [index]);
  const duration = kind === 'view' ? (mobile ? 0.45 : keyboard ? 0.2 : 0.28) :
    kind === 'step' ? (mobile ? 0.3 : 0.21) : (mobile ? 0.26 : 0.18);
  const slide = { enabled, direction, duration, vertical: kind === 'empty', distance: kind === 'tab' ? 16 : kind === 'empty' ? 6 : 24 };
  return <div className="sy-slide-stack">
    <AnimatePresence initial={false} mode="popLayout" custom={slide}>
      <SlidePanel key={step} slide={slide}>{children}</SlidePanel>
    </AnimatePresence>
  </div>;
}

export function SyEmptyDataSwap({ hasData, children }: { hasData: boolean; children: ReactNode }) {
  return <SyStepSlide step={hasData ? 'data' : 'empty'} index={Number(hasData)} kind="empty">{children}</SyStepSlide>;
}

export function SyStepPanels({ reviewing, configuration, confirmation }: {
  reviewing: boolean; configuration: ReactNode; confirmation: ReactNode;
}) {
  const { enabled, mobile } = useContext(MotionPreference);
  const slide = { enabled, distance: 24, direction: reviewing ? 1 : -1, vertical: false, duration: mobile ? 0.3 : 0.21 };
  return <div className="sy-slide-stack">
    <PersistentPanel active={!reviewing}>{configuration}</PersistentPanel>
    <AnimatePresence initial={false} mode="popLayout" custom={slide}>
      {reviewing && <SlidePanel key="confirm" slide={slide}>{confirmation}</SlidePanel>}
    </AnimatePresence>
  </div>;
}

function PersistentPanel({ active, children }: { active: boolean; children: ReactNode }) {
  const { enabled, mobile } = useContext(MotionPreference);
  const duration = enabled ? (mobile ? 0.3 : 0.21) : 0;
  return <m.div className="sy-step-panel" data-sy-slide="" data-sy-current={active} aria-hidden={active ? undefined : true}
    {...(!active ? { inert: '' } : {})} initial={false}
    animate={active ? { x: 0, opacity: 1 } : { x: enabled ? -24 : 0, opacity: 0 }}
    transition={{ duration, ease, opacity: { delay: active ? duration * 0.5 : 0, duration: duration * (active ? 0.5 : 0.3), ease } }}>
    {children}
  </m.div>;
}

export function SyDrawerPresence({ children }: { children: ReactNode }) {
  return <AnimatePresence>{children}</AnimatePresence>;
}

export function SyDrawer({ open, afterOpenChange, batchSheet = false, rootClassName = 'sy-drawer', ...props }: DrawerProps & { batchSheet?: boolean }) {
  const [present, remove] = usePresence();
  const { enabled, quiet } = useSyMotion();
  const sheet = useMobileSheet({ ...props, enabled, quiet, requestedOpen: !!open && present, batch: batchSheet });
  useEffect(() => { if (!open && !present && !sheet.open) remove?.(); }, [open, present, sheet.open, remove]);
  return <Drawer {...props} {...sheet} rootClassName={rootClassName + sheet.rootClassName} afterOpenChange={visible => {
    afterOpenChange?.(visible);
    if (!visible && !present) remove?.();
  }} />;
}

export function SyPresenceBar({ visible, kind, children }: { visible: boolean; kind: 'batch' | 'draft'; children: ReactNode }) {
  const { enabled, mobile } = useSyMotion();
  const batch = kind === 'batch';
  const duration = batch ? (mobile ? 0.36 : 0.24) : (mobile ? 0.24 : 0.18);
  const atRest = { opacity: 1, y: 0, scale: 1 };
  const away = { opacity: 0, y: enabled ? batch ? 16 : -8 : 0, scale: enabled && batch ? 0.96 : 1 };
  return <AnimatePresence initial={false}>
    {visible && <PresenceBarContent kind={kind} atRest={atRest} away={away} duration={duration}>{children}</PresenceBarContent>}
  </AnimatePresence>;
}

function PresenceBarContent({ kind, atRest, away, duration, children }: {
  kind: 'batch' | 'draft'; atRest: { opacity: number; y: number; scale: number };
  away: { opacity: number; y: number; scale: number }; duration: number; children: ReactNode;
}) {
  const present = useIsPresent();
  const { enabled } = useSyMotion();
  return <m.div className={kind === 'batch' ? 'sy-island' : 'sy-policy-draft'} data-sy-slide="" data-sy-current={present}
    role={kind === 'batch' ? 'region' : undefined} aria-label={kind === 'batch' ? '批量操作' : undefined}
    aria-hidden={present ? undefined : true} {...(!present ? { inert: '' } : {})}
    initial={enabled ? away : false} animate={atRest} exit={enabled ? away : { ...atRest, opacity: 0 }}
    transition={enabled ? { duration, ease } : { duration: 0 }}>
    {children}
  </m.div>;
}

export function SyPulse({ signal, className, children, kind, active = true }: {
  signal: string | number; className?: string; children: ReactNode; kind: 'count' | 'confirmation'; active?: boolean;
}) {
  const { enabled } = useSyMotion();
  const previous = useRef(signal);
  const [pulse, setPulse] = useState(false);
  useLayoutEffect(() => {
    const changed = previous.current !== signal;
    previous.current = signal;
    if (!enabled || !active) setPulse(false);
    else if (changed) setPulse(true);
  }, [signal, enabled, active]);
  return <m.span className={className} data-sy-slide="" initial={false}
    animate={{ scale: enabled && active && pulse ? kind === 'count' ? [1, 1.08, 1] : [0.88, 1.06, 1] : 1 }}
    transition={enabled ? { duration: 0.24, ease } : { duration: 0 }}
    onAnimationComplete={() => setPulse(false)}>{children}</m.span>;
}

export function SyDiagnosticReveal({ expanded, children }: { expanded: boolean; children: ReactNode }) {
  const { enabled, mobile } = useSyMotion();
  const revealed = { opacity: 1, clipPath: 'inset(0 0 0% 0)' };
  const clipped = { opacity: 0, clipPath: 'inset(0 0 100% 0)' };
  return <div className="sy-diagnostic-reveal">
    <m.div data-sy-slide="" initial={enabled && expanded ? clipped : false}
      animate={expanded ? revealed : clipped}
      transition={{ duration: expanded && enabled ? (mobile ? 0.32 : 0.22) : 0, ease }}>
      {children}
    </m.div>
  </div>;
}

export function SyMotionGroup({ children }: { children: ReactNode }) {
  return <LayoutGroup id={useId()}>{children}</LayoutGroup>;
}

export function SySharedPill({ className = '' }: { className?: string }) {
  const { enabled, mobile } = useContext(MotionPreference);
  return <m.span aria-hidden="true" className={`sy-active-pill ${className}`} data-sy-layout=""
    layoutId={enabled ? 'sy-active-pill' : undefined} initial={false}
    transition={{ layout: { type: 'spring', duration: mobile ? 0.4 : 0.26, bounce: 0.12 } }} />;
}

export function SyTabs({ items, activeKey, className = '', ...props }: TabsProps) {
  const index = items?.findIndex(item => item.key === activeKey) ?? -1;
  const [selection, setSelection] = useState({ index, direction: 1 });
  const direction = index === selection.index ? selection.direction : index > selection.index ? 1 : -1;
  if (index !== selection.index) setSelection({ index, direction });
  return <SyMotionGroup>
    <Tabs {...props} activeKey={activeKey} className={`sy-motion-tabs ${className}`} animated={false}
      items={items?.map(item => ({ ...item,
        label: <span className="sy-motion-tab-label">{item.label}{item.key === activeKey && <SySharedPill />}</span>,
        children: item.children && <RetainedTabPanel active={item.key === activeKey} direction={direction}>{item.children}</RetainedTabPanel>,
      }))} />
  </SyMotionGroup>;
}

function RetainedTabPanel({ active, direction, children }: { active: boolean; direction: number; children: ReactNode }) {
  const { enabled, mobile } = useContext(MotionPreference);
  const [entry, setEntry] = useState({ active, animate: active && enabled });
  if (active !== entry.active || (!enabled && entry.animate)) {
    setEntry({ active, animate: active && enabled });
  }
  const duration = enabled ? (mobile ? 0.26 : 0.18) : 0;
  return <m.div data-sy-slide="" data-sy-current={active} {...(!active ? { inert: '' } : {})}
    initial={entry.animate ? { x: 16 * direction, opacity: 0 } : false}
    animate={active
      ? { x: entry.animate ? [16 * direction, 0] : 0, opacity: entry.animate ? [0, 1] : 1 }
      : { x: enabled ? -16 * direction : 0, opacity: 0 }}
    transition={{ duration, ease, opacity: { delay: active ? duration * 0.5 : 0, duration: duration * (active ? 0.5 : 0.3), ease } }}>
    {children}
  </m.div>;
}

export function SySegmented<Value extends string | number>({ options, value, defaultValue, onChange, className = '', ...props }: SegmentedProps<Value>) {
  const [uncontrolled, setUncontrolled] = useState(defaultValue);
  const first = options?.[0];
  const active = value ?? uncontrolled ?? (typeof first === 'object' ? first.value : first);
  return <SyMotionGroup>
    <Segmented<Value> {...props} value={active} className={`sy-motion-segmented ${className}`}
      onChange={next => { setUncontrolled(next); onChange?.(next); }}
      options={options?.map(option => {
        const item = typeof option === 'object' ? option : { value: option, label: option };
        const title = ('title' in item ? item.title : undefined) ?? (typeof item.label === 'string' || typeof item.label === 'number' ? String(item.label) : undefined);
        return { ...item, title, label: <span className="sy-motion-segment-label">
          {item.label}{item.value === active && <SySharedPill />}
        </span> };
      })} />
  </SyMotionGroup>;
}

export function SyDiffItem({ index, children, className }: { index: number; children: ReactNode; className: string }) {
  const { enabled, mobile } = useContext(MotionPreference);
  return <m.li className={className} data-sy-slide="" data-sy-current="true"
    initial={enabled ? { y: 8, opacity: 0 } : false} animate={{ y: 0, opacity: 1 }}
    transition={{ delay: enabled && index < 6 ? index * (mobile ? 0.025 : 0.02) : 0, duration: enabled ? (mobile ? 0.18 : 0.12) : 0, ease }}>
    {children}
  </m.li>;
}

const MotionTbody = forwardRef<HTMLTableSectionElement, ComponentPropsWithoutRef<'tbody'>>(
  function MotionTbody({ children, className = '', ...props }, ref) {
    const { enabled } = useContext(MotionPreference);
    return <tbody {...props} ref={ref} className={`sy-motion-tbody ${className}`}>
      <LayoutGroup>
        <AnimatePresence initial={enabled} mode="popLayout">{Children.toArray(children)}</AnimatePresence>
      </LayoutGroup>
    </tbody>;
  },
);

const SyMotionTableRow = forwardRef<HTMLTableRowElement, ComponentPropsWithoutRef<'tr'>>(
  function SyMotionTableRow(props, ref) {
    const { enabled, mobile } = useContext(MotionPreference);
    const present = useIsPresent();
    const duration = enabled ? (mobile ? 0.24 : 0.2) : 0;
    const index = Number((props as { 'data-sy-row-index'?: number })['data-sy-row-index'] ?? 6);
    return <m.tr {...props as HTMLMotionProps<'tr'>} ref={ref} layout={enabled ? 'position' : false}
      data-sy-layout="" data-sy-current={present} aria-hidden={present ? undefined : true}
      {...(!present ? { inert: '', draggable: false } : {})}
      initial={enabled ? { y: -8, opacity: 0 } : false} animate={{ y: 0, opacity: 1 }}
      exit={{ x: enabled ? -12 : 0, opacity: 0, transition: { duration, ease, opacity: { duration: duration * 0.35, ease } } }}
      transition={{ duration, ease, delay: enabled && index < 6 ? index * (mobile ? 0.025 : 0.02) : 0, layout: { duration, ease } }} />;
  },
);

export const syMotionTable = { body: { wrapper: MotionTbody, row: SyMotionTableRow } };

export function SyLayoutList({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={className}><LayoutGroup>{children}</LayoutGroup></div>;
}

export function SyLayoutItem({ children, className }: { children: ReactNode; className?: string }) {
  const { enabled, mobile } = useContext(MotionPreference);
  const duration = enabled ? (mobile ? 0.24 : 0.2) : 0;
  return <m.div className={className} layout={enabled ? 'position' : false} data-sy-layout=""
    initial={enabled ? { y: -8, opacity: 0 } : false} animate={{ y: 0, opacity: 1 }}
    transition={{ duration, ease }}>
    {children}
  </m.div>;
}

export function SyPermissionAccordion({ items }: { items: NonNullable<CollapseProps['items']> }) {
  const [active, setActive] = useState<string[]>([]);
  const { enabled, mobile } = useContext(MotionPreference);
  const openMotion = { motionAppear: false, motionEnter: false, motionLeave: false, leavedClassName: 'ant-collapse-content-hidden' };
  return <SyLayoutList className="sy-permission-modules">
    {items.map(item => <SyLayoutItem key={item.key}>
      <Collapse {...{ openMotion }} accordion size="small" activeKey={active} onChange={setActive}
        items={[{ ...item, children: <m.div data-sy-slide="" initial={false}
          animate={enabled && active.includes(String(item.key)) ? { y: [6, 0], opacity: [0, 1] } : { y: 0, opacity: 1 }}
          transition={{ duration: enabled ? (mobile ? 0.24 : 0.2) : 0, ease }}>
          {item.children}
        </m.div> }]} />
    </SyLayoutItem>)}
  </SyLayoutList>;
}
