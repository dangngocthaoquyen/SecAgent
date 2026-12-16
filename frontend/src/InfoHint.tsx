import {useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode} from 'react';
import {createPortal} from 'react-dom';
import StatusIcon from './StatusIcon';

/** Supporting copy only: actionable errors and warning labels stay in the page. */
export default function InfoHint(props: {label: string; children: ReactNode; showLabel?: boolean; descriptionId?: string}) {
  return <HintPopover {...props} />;
}

/** Shared positioning and modal-local portal for help and non-blocking warnings. */
export function HintPopover({label, children, showLabel = false, descriptionId, warning = false}: {label: string; children: ReactNode; showLabel?: boolean; descriptionId?: string; warning?: boolean}) {
  const generatedId = useId();
  const id = descriptionId ?? generatedId;
  const button = useRef<HTMLButtonElement>(null);
  const popup = useRef<HTMLDivElement>(null);
  const suppressFocus = useRef(false);
  const timer = useRef<ReturnType<typeof setTimeout>|undefined>(undefined);
  const pinned = useRef(false);
  const [open, setOpen] = useState(false);
  const [portalHost, setPortalHost] = useState<HTMLElement | null>(null);
  const [position, setPosition] = useState({left: 12, top: 12, maxWidth: 420, maxHeight: 480});
  const cancelClose = () => clearTimeout(timer.current);
  const close = () => { cancelClose(); pinned.current = false; setOpen(false); };
  const leave = () => {
    cancelClose();
    timer.current = setTimeout(() => {
      if (!pinned.current && document.activeElement !== button.current && !popup.current?.contains(document.activeElement)) setOpen(false);
    }, 120);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useLayoutEffect(() => {
    // Keep help in the native modal's top layer and accessibility subtree.
    setPortalHost(button.current?.closest('dialog') ?? document.body);
  }, []);
  useEffect(() => {
    if (!open) return;
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') { event.preventDefault(); event.stopImmediatePropagation(); close(); if (popup.current?.contains(document.activeElement)) { suppressFocus.current = true; button.current?.focus(); suppressFocus.current = false; } } };
    const outside = (event: PointerEvent) => {
      if (!button.current?.contains(event.target as Node) && !popup.current?.contains(event.target as Node)) close();
    };
    document.addEventListener('keydown', escape, true);
    document.addEventListener('pointerdown', outside);
    return () => { document.removeEventListener('keydown', escape, true); document.removeEventListener('pointerdown', outside); };
  }, [open]);
  useLayoutEffect(() => {
    if (!open) return;
    const place = () => {
      if (!button.current || !popup.current) return;
      const anchor = button.current.getBoundingClientRect();
      const box = popup.current.getBoundingClientRect();
      const width = window.innerWidth, height = window.innerHeight;
      const zoom = Number.parseFloat(getComputedStyle(document.documentElement).zoom) || 1;
      const below = Math.max(0, height - anchor.bottom - 20);
      const above = Math.max(0, anchor.top - 20);
      const desiredHeight = Math.min(480 * zoom, (popup.current.scrollHeight + 2) * zoom);
      const placeBelow = desiredHeight <= below || below >= above;
      // A long panel must scroll on one side of the trigger, never cover its click target.
      const maxHeight = Math.max(32, Math.min(480, (placeBelow ? below : above) / zoom));
      const renderedHeight = Math.min(box.height, maxHeight * zoom);
      setPosition({
        maxWidth: Math.min(warning ? 420 : 320, (width - 24) / zoom),
        maxHeight,
        left: Math.max(12, Math.min(anchor.left, width - box.width - 12)) / zoom,
        top: Math.max(12, Math.min(placeBelow ? anchor.bottom + 8 : anchor.top - renderedHeight - 8, height - renderedHeight - 12)) / zoom,
      });
    };
    place();
    const resize = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(place);
    if (popup.current) resize?.observe(popup.current);
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => { resize?.disconnect(); window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true); };
  }, [open, warning]);
  const blur = (event: React.FocusEvent) => {
    if (!popup.current?.contains(event.relatedTarget as Node) && event.relatedTarget !== button.current) close();
  };
  return <span className={warning ? 'warning-summary' : 'info-hint'}>
    {showLabel && <span className="info-hint-label">{label}</span>}
    <button ref={button} className={warning ? 'warning-summary-trigger' : 'info-hint-trigger'} type="button" aria-label={warning ? label : `About ${label}`} aria-describedby={id} aria-controls={warning ? id : undefined} aria-expanded={open}
      onMouseEnter={() => { cancelClose(); setOpen(true); }} onMouseLeave={leave}
      onFocus={() => { if (!suppressFocus.current) setOpen(true); }} onBlur={blur}
      onKeyDown={event => { if (warning && open && ((event.key === 'Tab' && !event.shiftKey) || event.key === 'ArrowDown')) { event.preventDefault(); popup.current?.focus(); } }}
      onClick={() => { cancelClose(); if (pinned.current) close(); else { pinned.current = true; setOpen(true); } }}>
      {warning ? <StatusIcon tone="warning" /> : <span aria-hidden="true">i</span>}
    </button>
    {portalHost && createPortal(<div ref={popup} id={id} role={warning ? 'region' : 'tooltip'} aria-label={warning ? label : undefined} tabIndex={warning ? -1 : undefined} hidden={!open} className={warning ? 'info-hint-popup warning-summary-popup' : 'info-hint-popup'} style={position}
      onBlur={blur} onMouseEnter={cancelClose} onMouseLeave={leave}
      onKeyDown={event => {
        if (!warning || event.key !== 'Tab') return;
        if (event.shiftKey && event.target === popup.current) { event.preventDefault(); button.current?.focus(); return; }
        const links = [...(popup.current?.querySelectorAll<HTMLElement>('a[href], button:not(:disabled), [tabindex="0"]') ?? [])];
        if (!event.shiftKey && (!links.length || event.target === links.at(-1))) {
          // A portal is outside normal DOM order: continue after its trigger, not at the document end.
          const scope = button.current?.closest('dialog') ?? document.body;
          const controls = [...scope.querySelectorAll<HTMLElement>('a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), summary, [tabindex="0"]')]
            .filter(node => node.tabIndex >= 0 && !popup.current?.contains(node) && node.getClientRects().length > 0);
          const next = controls[controls.indexOf(button.current!) + 1];
          if (next) { event.preventDefault(); close(); next.focus(); }
        }
      }}>{children}</div>, portalHost)}
  </span>;
}
