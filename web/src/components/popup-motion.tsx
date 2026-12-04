import { Popconfirm, Tooltip, type PopconfirmProps, type TooltipProps } from 'antd';
import { useEffect, useState } from 'react';

function usePopupEscape(open: boolean, close: () => void) {
  useEffect(() => {
    if (!open) return;
    function dismiss(event: KeyboardEvent) {
      if (event.key !== 'Escape' || event.defaultPrevented) return;
      event.preventDefault();
      event.stopPropagation();
      close();
    }
    window.addEventListener('keydown', dismiss, true);
    return () => window.removeEventListener('keydown', dismiss, true);
  }, [open, close]);
}

export function SyTooltip({ open, defaultOpen, onOpenChange, ...props }: TooltipProps) {
  const [local, setLocal] = useState(defaultOpen ?? false);
  const visible = open ?? local;
  function change(next: boolean) {
    setLocal(next);
    onOpenChange?.(next);
  }
  usePopupEscape(visible, () => change(false));
  return <Tooltip {...props} open={visible} onOpenChange={change} />;
}

export function SyPopconfirm({ open, defaultOpen, onOpenChange, ...props }: PopconfirmProps) {
  const [local, setLocal] = useState(defaultOpen ?? false);
  const visible = open ?? local;
  const change: NonNullable<PopconfirmProps['onOpenChange']> = (next, event) => {
    setLocal(next);
    onOpenChange?.(next, event);
  };
  usePopupEscape(visible, () => change(false));
  return <Popconfirm {...props} open={visible} onOpenChange={change} />;
}
