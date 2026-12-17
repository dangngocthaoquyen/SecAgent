/** Decorative status mark. Keep the visible status label beside it. */
export default function StatusIcon({tone}:{tone:'warning'|'error'|'ready'}) {
 return <svg className={`status-icon status-icon-${tone}`} viewBox="0 0 20 20" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.6" aria-hidden="true" focusable="false">
  {tone==='warning'?<><path d="M10 2 19 18H1Z" strokeLinejoin="round"/><path d="M10 7v5m0 2v1"/></>
   :<><circle cx="10" cy="10" r="8"/>{tone==='ready'?<path d="m6 10 3 3 5-6" strokeLinecap="round" strokeLinejoin="round"/>:<path d="m7 7 6 6m0-6-6 6"/>}</>}
 </svg>;
}
