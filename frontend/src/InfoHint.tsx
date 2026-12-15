import {useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode} from 'react';
import {createPortal} from 'react-dom';

/** Supporting copy only: actionable errors and warning labels stay in the page. */
export default function InfoHint({label, children, showLabel = false, descriptionId}: {label: string; children: ReactNode; showLabel?: boolean; descriptionId?: string}) {
  const generatedId = useId();
  const id = descriptionId ?? generatedId;
  const button = useRef<HTMLButtonElement>(null);
  const popup = useRef<HTMLSpanElement>(null);
  const timer = useRef<ReturnType<typeof setTimeout>|undefined>(undefined);
  const pinned = useRef(false);
  const [open, setOpen] = useState(false);
  const [portalHost, setPortalHost] = useState<HTMLElement | null>(null);
  const [position, setPosition] = useState({left: 12, top: 12});
  const cancelClose = () => clearTimeout(timer.current);
  const close = () => { cancelClose(); pinned.current = false; setOpen(false); };
  const leave = () => {
    cancelClose();
    timer.current = setTimeout(() => {
      if (!pinned.current && document.activeElement !== button.current) setOpen(false);
    }, 120);
  };
  useEffect(() => () => clearTimeout(timer.current), []);
  useLayoutEffect(() => {
    // Keep help in the native modal's top layer and accessibility subtree.
    setPortalHost(button.current?.closest('dialog') ?? document.body);
  }, []);
  useEffect(() => {
    if (!open) return;
    const escape = (event: KeyboardEvent) => { if (event.key === 'Escape') { event.preventDefault(); event.stopImmediatePropagation(); close(); } };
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
      setPosition({
        left: Math.max(12, Math.min(anchor.left, width - box.width - 12)) / zoom,
        top: Math.max(12, Math.min(anchor.bottom + 8 + box.height <= height - 12 ? anchor.bottom + 8 : anchor.top - box.height - 8, height - box.height - 12)) / zoom,
      });
    };
    place();
    window.addEventListener('resize', place);
    window.addEventListener('scroll', place, true);
    return () => { window.removeEventListener('resize', place); window.removeEventListener('scroll', place, true); };
  }, [open]);
  return <span className="info-hint">
    {showLabel && <span className="info-hint-label">{label}</span>}
    <button ref={button} className="info-hint-trigger" type="button" aria-label={`About ${label}`} aria-describedby={id} aria-expanded={open}
      onMouseEnter={() => { cancelClose(); setOpen(true); }} onMouseLeave={leave}
      onFocus={() => setOpen(true)} onBlur={close}
      onClick={() => { cancelClose(); if (pinned.current) close(); else { pinned.current = true; setOpen(true); } }}>
      <span aria-hidden="true">i</span>
    </button>
    {portalHost && createPortal(<span ref={popup} id={id} role="tooltip" hidden={!open} className="info-hint-popup" style={position}
      onMouseEnter={cancelClose} onMouseLeave={leave}>{children}</span>, portalHost)}
  </span>;
}
