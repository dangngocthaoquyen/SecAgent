import type {ReactNode} from 'react';
import {HintPopover} from './InfoHint';

/** Supplemental warnings only. Keep blockers and required business-state labels inline. */
export default function WarningSummary({label, warnings, children, descriptionId}: {
  label: string;
  warnings: ReactNode[];
  children?: ReactNode;
  descriptionId?: string;
}) {
  const items = warnings.filter(item => item !== null && item !== undefined && item !== false && item !== '');
  if (!items.length) return null;
  return <HintPopover warning descriptionId={descriptionId} label={`${label}: ${items.length} warning${items.length === 1 ? '' : 's'}`}>
    <strong className="warning-summary-title">Warnings ({items.length})</strong>
    {children}
    <ul>{items.map((item, index) => <li key={index}>{item}</li>)}</ul>
  </HintPopover>;
}
