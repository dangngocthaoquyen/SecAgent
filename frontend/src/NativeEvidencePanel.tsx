import WarningSummary from "./WarningSummary";
import { useEffect, useState } from 'react';
import { detailApi, type Detail } from './detailApi';
import { EvidenceCard, EvidenceReadingPanel } from './EvidenceViews';
import InfoHint from './InfoHint';

// Read the same normalized, privacy-filtered record used by Native Run Detail.
// Generic case summaries are not a substitute for that evidence contract.
export default function NativeEvidencePanel({ runId, caseId, targetId, itemCount }: {
  runId: string; caseId: string; targetId: string; itemCount: number;
}) {
  const key = JSON.stringify([runId, caseId, targetId]);
  const validId = /^[a-f0-9]{32}$/.test(runId);
  const [state, setState] = useState<{ key: string; data?: Detail; unavailable?: boolean } | null>(null);
  useEffect(() => {
    if (!validId) return;
    const controller = new AbortController();
    setState({ key });
    const timer = window.setTimeout(() => {
      controller.abort();
      setState({ key, unavailable: true });
    }, 15000);
    detailApi.run(runId, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      if (result.execution.identity.testcase_id !== caseId || result.execution.identity.target_id !== targetId)
        throw Error('Native report identity does not match the selected case.');
      setState({ key, data: result.execution });
    }).catch(() => {
      if (!controller.signal.aborted) setState({ key, unavailable: true });
    }).finally(() => window.clearTimeout(timer));
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [runId, caseId, targetId, key, validId]);

  const current = state?.key === key ? state : null;
  if (!validId || current?.unavailable) return <section aria-label="Normalized native evidence">
    <div role="status" className="detail-limit"><span className="warning-anchor"><span>Normalized evidence unavailable.</span>
      <WarningSummary label="Unavailable normalized evidence" warnings={[<>The stored generic case lists {itemCount} items;
      entry roles, outcomes and coverage are not inferred from that summary. Stored case JSON remains available in Raw Report.</>]} /></span></div>
  </section>;
  if (!current?.data) return <p role="status">Loading normalized native evidence…</p>;
  const d = current.data;
  return <section aria-label="Normalized native evidence">
    <InfoHint label="Native evidence source" showLabel>Read-only native report projection; no target execution or verdict reassessment is performed.</InfoHint>
    <EvidenceReadingPanel reading={d.evidence_reading} responseCompleteness={d.observation.response_completeness.state} />
    {d.observation.evidence.length
      ? d.observation.evidence.map(e => <EvidenceCard key={e.id} e={e} />)
      : <p>No structured evidence items were recorded in the native report.</p>}
  </section>;
}
