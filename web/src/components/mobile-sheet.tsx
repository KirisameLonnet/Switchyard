import type { DrawerProps } from 'antd';
import { animate, useDragControls, useMotionValue, useMotionValueEvent, useTransform, type PanInfo } from 'motion/react';
import * as m from 'motion/react-m';
import { flushSync } from 'react-dom';
import { useLayoutEffect, useRef, useState, useSyncExternalStore, type PointerEvent, type ReactNode } from 'react';

const touchSheet = '(max-width: 767px) and (pointer: coarse)';
const standalone = '(display-mode: standalone)';
const sheetEase = [0.32, 0.72, 0, 1] as const;
const releaseSpring = { type: 'spring', stiffness: 420, damping: 36, mass: 0.9 } as const;
const noMotion = { motionAppear: false, motionEnter: false, motionLeave: false };
type Axis = 'x' | 'y';

function subscribe(callback: () => void) {
  const queries = [window.matchMedia(touchSheet), window.matchMedia(standalone)];
  queries.forEach(query => query.addEventListener('change', callback));
  return () => queries.forEach(query => query.removeEventListener('change', callback));
}

const matchesTouch = () => window.matchMedia(touchSheet).matches;
const matchesStandalone = () => window.matchMedia(standalone).matches;
const serverMedia = () => false;

export function useMobileSheet({ requestedOpen, enabled, quiet, batch, placement, closable, onClose, drawerRender }: {
  requestedOpen: boolean; enabled: boolean; quiet: boolean; batch: boolean; placement?: DrawerProps['placement'];
  closable?: DrawerProps['closable']; onClose?: DrawerProps['onClose']; drawerRender?: DrawerProps['drawerRender'];
}) {
  const touch = useSyncExternalStore(subscribe, matchesTouch, serverMedia);
  const installed = useSyncExternalStore(subscribe, matchesStandalone, serverMedia);
  const nav = placement === 'left';
  const sign = nav ? -1 : 1;
  const eligible = touch && (nav || !placement || placement === 'right');
  const canDrag = eligible && requestedOpen && !quiet && !!onClose &&
    closable !== false && !(typeof closable === 'object' && closable.disabled);
  const [holding, setHolding] = useState(false);
  const [axis, setAxis] = useState<Axis>('x');
  const [shape, setShape] = useState(false);
  const controls = useDragControls();
  const card = useRef<HTMLDivElement>(null);
  const sourceEvent = useRef<PointerEvent<HTMLDivElement>>();
  const previous = useRef({ open: false, eligible: false });
  const released = useRef<{ axis: Axis; velocity: number }>();
  const returning = useRef<ReturnType<typeof animate>>();
  const x = useMotionValue(0);
  const y = useMotionValue(0);
  const progress = useTransform(() => Math.min(1, Math.max(0,
    sign * x.get() / (nav ? card.current?.offsetWidth || 232 : window.innerWidth),
    y.get() / window.innerHeight,
  )));
  const scale = useTransform(progress, value => 1 - 0.18 * value);

  useMotionValueEvent(progress, 'change', value => {
    if (!eligible) return;
    card.current?.closest<HTMLElement>('.ant-drawer')?.style.setProperty('--sy-sheet-mask', String(1 - value));
    if (batch && installed) {
      const root = document.documentElement;
      root.style.setProperty('--sy-shell-depth', String(enabled ? 1 - value : 0));
      root.style.setProperty('--sy-shell-rounded', enabled && value < 1 ? '16px' : '0px');
    }
  });

  const visible = requestedOpen || (eligible && holding);
  useLayoutEffect(() => {
    if (!batch || !installed || !eligible || !visible) return;
    const root = document.documentElement;
    if (enabled) root.dataset.sySheetRecessed = 'true';
    root.style.setProperty('--sy-shell-depth', String(enabled ? 1 - progress.get() : 0));
    root.style.setProperty('--sy-shell-rounded', enabled && progress.get() < 1 ? '16px' : '0px');
    return () => {
      delete root.dataset.sySheetRecessed;
      root.style.removeProperty('--sy-shell-depth');
      root.style.removeProperty('--sy-shell-rounded');
    };
  }, [batch, installed, eligible, visible, enabled, progress]);

  useLayoutEffect(() => {
    const was = previous.current;
    previous.current = { open: requestedOpen, eligible };
    returning.current?.stop();
    if (!eligible || !enabled) {
      x.jump(0);
      y.jump(0);
      setHolding(eligible && requestedOpen);
      if (!requestedOpen) released.current = undefined;
      return;
    }
    if (requestedOpen) {
      setHolding(true);
      if (was.open && was.eligible) return;
      if (!was.eligible || (!x.get() && !y.get())) {
        x.jump(sign * (nav ? card.current?.offsetWidth || 232 : window.innerWidth));
      }
      const transition = { duration: batch || !nav ? 0.48 : 0.38, ease: sheetEase };
      const moveX = animate(x, 0, transition);
      const moveY = animate(y, 0, transition);
      return () => { moveX.stop(); moveY.stop(); };
    }
    if (!was.open) return;

    const { axis: closingAxis, velocity } = released.current ?? { axis: 'x', velocity: x.getVelocity() };
    released.current = undefined;
    const value = closingAxis === 'x' ? x : y;
    const target = closingAxis === 'y' ? window.innerHeight : sign * (nav ? card.current?.offsetWidth || 232 : window.innerWidth);
    let current = true;
    const animation = animate(value, target, { ...releaseSpring, velocity });
    void animation.then(() => {
      if (!current) return;
      setHolding(false);
      setShape(false);
    });
    return () => { current = false; animation.stop(); };
  }, [eligible, enabled, requestedOpen, x, y, sign, nav, batch]);

  function begin(event: PointerEvent<HTMLDivElement>) {
    if (!canDrag || event.pointerType === 'mouse' || !event.isPrimary) return;
    const target = event.target;
    if (!(target instanceof Element) || target.closest('button, a, input, textarea, select, [contenteditable], [role="button"]')) return;
    const edge = !!target.closest('.sy-sheet-edge');
    const header = !!target.closest('.ant-drawer-header');
    if (!nav && !edge && !header) return;
    sourceEvent.current = event;
    returning.current?.stop();
    flushSync(() => { setAxis(nav || edge ? 'x' : 'y'); setShape(!nav); });
    controls.start(event);
  }

  function finish(event: Event, info: PanInfo) {
    const value = axis === 'x' ? x : y;
    const velocity = info.velocity[axis];
    const size = axis === 'y' ? window.innerHeight : nav ? card.current?.offsetWidth || 232 : window.innerWidth;
    const direction = axis === 'x' ? sign : 1;
    if (canDrag && event.type !== 'pointercancel' && sourceEvent.current &&
        (value.get() * direction > size * 0.35 || velocity * direction > 500)) {
      released.current = { axis, velocity: enabled ? velocity : 0 };
      onClose?.(sourceEvent.current);
      return;
    }
    if (!enabled) {
      value.jump(0);
      setShape(false);
      return;
    }
    const rebound = animate(value, 0, { ...releaseSpring, velocity });
    returning.current = rebound;
    void rebound.then(() => { if (returning.current === rebound) setShape(false); });
  }

  return {
    open: visible,
    rootClassName: eligible ? ' sy-mobile-sheet' + (nav ? ' sy-mobile-sheet--nav' : '') : '',
    ...(eligible ? { motion: noMotion, maskMotion: noMotion } : {}),
    drawerRender: (panel: ReactNode) => <m.div className="sy-sheet-card" ref={card}
      data-sy-sheet-drag={canDrag || undefined} data-sy-sheet-shaped={eligible && enabled && shape || undefined}
      drag={canDrag ? axis : false} dragListener={false} dragControls={controls} dragMomentum={false} dragElastic={0}
      dragConstraints={nav ? { right: 0 } : { left: 0, top: 0 }} onPointerDownCapture={begin}
      onDragEnd={finish} style={eligible ? { x, y, scale: shape && enabled ? scale : 1 } : undefined}>
      {drawerRender ? drawerRender(panel) : panel}
      {canDrag && !nav && <span className="sy-sheet-edge" aria-hidden="true" />}
    </m.div>,
  };
}
