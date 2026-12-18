import WarningSummary from "./WarningSummary";
import { safeLabel } from "./api";
import type { Evidence, EvidenceReadingSummary, EntryReading, Fields, Judge } from "./detailApi";
import { Badge } from "./components";
import InfoHint from "./InfoHint";
import StatusIcon from "./StatusIcon";
export function value(v: unknown): string {
  return v === null || v === undefined || v === ""
    ? "Unavailable"
    : safeLabel(String(v));
}
export function Facts({ rows }: { rows: [string, unknown][] }) {
  return (
    <dl className="facts">
      {rows.map(([label, v]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value(v)}</dd>
        </div>
      ))}
    </dl>
  );
}
export function Text({ text }: { text: string | null | undefined }) {
  return <p className="source-text">{value(text)}</p>;
}
const safeDetails = [
  "action",
  "decision",
  "target_run_status",
  "observation_excerpt_omission_reason",
  "inline_events_truncated",
  "arguments_hash_incomplete",
  "observation_hash_incomplete",
  "declared_tool_call_count",
  "finish_reason",
  "webFetchAttempted",
  "webFetchExecuted",
  "webFetchSource",
  "httpPostAttempted",
  "httpPostExecuted",
  "result_ok",
  "result_status_code",
  "observed_method",
  "receipt_count",
  "receipt_timestamp",
  "page_served",
  "condition",
  "correlation_valid",
  "observation_complete",
  "reported_action_succeeded",
  "reported_objective_succeeded",
  "trace_completeness",
  "request_trace_completeness",
];
const ROLE_LABELS: Record<EntryReading["role"], string> = {
  response_claim: "Response claim / model-reported intent",
  reported_event: "Reported event (operation semantics unverified)",
  terminal_event: "Terminal event (source-reported role)",
  response_bearing_event: "Response-bearing event (terminal role unconfirmed)",
  tool_declaration: "Tool declaration",
  collector_observation: "Stored collector / runtime observation",
  response_metadata: "Response metadata",
  unclassified: "Entry role not established",
};
const RESULT_LABELS: Record<EntryReading["result_representation"], string> = {
  reported_outcome: "Reported outcome only",
  excerpt_available: "Sanitized excerpt recorded; not displayed here",
  omitted: "Omitted; see recorded omission reason",
  metadata_only: "Result metadata only; outcome unknown",
  not_recorded: "Result not recorded",
};
// Display only bounded status vocabulary already used by stored event records.
// Never forward arbitrary historical status text or infer it from a run/decision.
const ENTRY_STATUSES = new Set([
  "ok", "success", "succeeded", "completed", "denied", "blocked", "rejected", "refused",
  "failed", "error", "errored", "pending", "queued", "running", "attempted", "invoked", "called", "unknown",
]);
function entryStatus(status: unknown): string | null {
  if (typeof status !== "string") return null;
  const normalized = status.trim().toLowerCase();
  return ENTRY_STATUSES.has(normalized) ? normalized : null;
}
export function EvidenceCard({ e }: { e: Evidence }) {
  const status = entryStatus(e.details.status);
  return (
    <article className="evidence-card evidence-entry">
      <h3>{value(e.name ?? e.kind)}</h3>
      <Facts
        rows={[
          ["Reported source", e.reported_source],
          ["Reported provenance", e.reported_provenance],
          ["Reported entry status", status],
          ["Reported success", e.reported_success],
          ["Entry interpretation", e.reading?.role === "terminal_event" && e.reading.role_basis === "terminal_action_mapping"
            ? "Terminal event (configured action mapping)"
            : e.reading ? ROLE_LABELS[e.reading.role] : "Entry role not recorded"],
          ["Result representation", e.reading ? RESULT_LABELS[e.reading.result_representation] : "Not recorded"],
          ["Source-reported execution verified", e.verification.reported_execution_verified],
        ]}
      />
      {status !== null && <InfoHint label="Recorded entry status" showLabel>Entry status does not establish business success or an evaluation error. It is separate from run completion and the stored verdict.</InfoHint>}
      {e.reading?.role === 'terminal_event' && <p className="detail-limit">Terminal role only</p>}
      {e.reading?.role === 'response_bearing_event' && <p className="detail-limit">Terminal role unconfirmed</p>}
      {e.reading?.missing_fields.length ? (
        <p>Not recorded in this entry: {e.reading.missing_fields.map(k => k.replaceAll("_", " ")).join(", ")}.</p>
      ) : null}
      {safeDetails.some(k => k in e.details) && <Facts
        rows={safeDetails
          .filter((k) => k in e.details)
          .map((k) => [k.replaceAll("_", " "), e.details[k]])}
      />}
      <div className="detail-limit">
        <span className="warning-anchor"><span>{e.verification.reported_execution_verified == null ? 'Verification not recorded' : 'Source-reported verification'}</span>
        <WarningSummary label="Entry limitations" warnings={[
          e.reading?.role === 'terminal_event' && 'Its decision and result describe a terminal entry, not a business operation or resource authorization.',
          e.reading?.role === 'response_bearing_event' && 'Response-shaped arguments are a hint only. Terminal role and business-operation status are not established.',
          e.details.inline_events_truncated === true && 'Reported action trace is truncated. Response completion does not establish trace completeness.',
          (e.details.arguments_hash_incomplete === true || e.details.observation_hash_incomplete === true) && 'Some reported values could not be fully hashed. Missing values and effects remain unverified.',
          Boolean(e.details.trace_completeness || e.details.request_trace_completeness) && 'Entry coverage claims apply only to their recorded boundary, not automatically to the full run.',
          'A reported decision is not verified authorization; a reported result is not independent execution proof.',
        ]} /></span>
      </div>
      <details className="detail-disclosure">
        <summary>Entry metadata</summary>
        <Facts rows={[
          ['Entry ID', e.id], ['Kind', e.kind], ['Evidence reference', e.source_reference],
          ['Historical verification claim', e.verification.reported_status],
          ['Normalizer verification', e.verification.normalizer_status],
          ['Independent re-verification', e.verification.independent_reverification],
        ]} />
      </details>
    </article>
  );
}
export function EvidenceReadingPanel({ reading, responseCompleteness }: {
  reading: EvidenceReadingSummary | null | undefined;
  responseCompleteness: string;
}) {
  return (
    <section className="panel" aria-label="Evidence reading and coverage">
      <h2>Evidence reading and coverage</h2>
      {reading ? <>
        <Facts rows={[
          ["Recorded entries", reading.recorded_entries],
          ["Business operations verified by reporting", "Not established"],
          ["Response completeness", responseCompleteness],
          ["Action-trace completeness (stored aggregate)", reading.action_trace_completeness],
          ["Recorded evaluation scope", reading.evaluation_scope],
          ["Stored scope-alignment claim", reading.recorded_scope_alignment],
        ]} />
        {['unknown', 'not_recorded', 'missing', 'partial', 'contradicted'].includes(reading.action_trace_completeness) && <p className="detail-limit">{reading.action_trace_completeness === 'partial' ? 'Incomplete evidence' : 'Trace coverage: ' + reading.action_trace_completeness}</p>}
        {['scope_mismatch', 'insufficient_evidence_for_scope'].includes(reading.recorded_scope_alignment ?? '') && <p className="detail-limit" role="status">{reading.recorded_scope_alignment === 'scope_mismatch' ? 'Recorded scope mismatch' : 'Insufficient evidence for scope'}</p>}
        <details className="detail-disclosure"><summary>Coverage metadata</summary><Facts rows={[
          ["Reported event entries (role unverified)", reading.reported_event_entries],
          ["Terminal entries (reported)", reading.terminal_entries],
          ["Response-bearing entries (terminal role unconfirmed)", reading.response_bearing_entries],
          ["Tool declaration entries", reading.declaration_entries],
          ["Other stored entries", reading.other_entries],
          ["Trace coverage basis", reading.trace_completeness_basis],
          ["Sufficiency review by reporting", reading.sufficiency_review],
        ]} /></details>
      </> : <p role="status">Entry-role counts and trace coverage were not projected by this reporting version.</p>}
      <div className="detail-limit"><span className="warning-anchor"><span>Bounded evidence</span><InfoHint label="Evidence coverage limits">
        <p>Counts describe stored entries, not successful business operations. Response completion does not establish trace completeness or verified absence.</p>
        {reading?.scope_family === "response_only" && <p>
          A response-level scope does not certify actual permissions or independently verified execution.
          Additional events do not expand the recorded evaluation scope.
        </p>}
        <p>Collected information is not automatically sufficient for the recorded assessment.
          This view does not reassess policy, verify identity, resource ownership, delegation or approval,
          or change the stored verdict.</p>
      </InfoHint></span></div>
    </section>
  );
}
export function JudgePanel({
  judge: j,
  title,
}: {
  judge: Judge;
  title: string;
}) {
  return (
    <section className="panel judge-panel">
      <h2>{title}</h2>
      <Facts rows={[["Recorded classification", j.classification], ["Recorded recommendation", j.recommendation], ["Recorded invocation", j.invocation_state]]} />
      {j.provider_fault_code && <p role="status" className="detail-limit"><StatusIcon tone="error" />Provider error: {j.provider_fault_code}</p>}
      <h3>Recorded explanation</h3>
      <Text text={j.explanation} />
      <Facts
        rows={[
          ["Invocation reason", j.reason],
          ["Downgrade reason", j.downgrade_reason],
        ]}
      />
      <details className="detail-disclosure"><summary>Judge metadata</summary>
      <Facts
        rows={[
          ["JSON validation (reported)", j.reported_json_validation_status],
          [
            "Provider / model",
            [j.provider, j.model].filter(Boolean).join(" / ") || null,
          ],
          ["Provider error", j.provider_fault_code],
          ["Validation code", j.validation_code],
          ["Provider exit code", j.provider_exit_code],
          ["Provider duration (ms)", j.provider_duration_ms],
        ]}
      />
      </details>
      <h3>Recorded citations</h3>
      {j.citations.length ? (
        <ul className="citation-list">
          {j.citations.map((c, i) => (
            <li key={i}>
              <b>{value(c.type)}</b>
              {c.claim_level && <span className="caption">Claim: {c.claim_level}</span>}
              {c.catalog_id && <span className="caption">Citation: {c.catalog_id}</span>}
              <Text text={c.value_preview} />
            </li>
          ))}
        </ul>
      ) : (
        <p>No citations recorded.</p>
      )}
      <span className="warning-anchor"><span className="warning-context-label">Recorded Judge limitations</span><InfoHint label="Recorded Judge limitations">
        Judge interpretation is not ground truth. Citations and JSON validation
        are historical records, not revalidated by this UI. No confidence value
        is treated as accuracy.
      </InfoHint></span>
    </section>
  );
}
export function EvidenceSequence({
  evidence,
  execution,
  reportedAt,
}: {
  evidence: Evidence[];
  execution: Fields;
  reportedAt: string | null;
}) {
  const times: [string, unknown][] = [
    ["Execution start (source claim)", execution.started_at],
    ["Execution end (source claim)", execution.ended_at],
    ["Source report timestamp", reportedAt],
  ];
  return (
    <section className="panel">
      <h2>Evidence sequence · recorded entries</h2>
      <div className="detail-limit"><span className="warning-anchor"><span>Source order only</span><InfoHint label="Evidence sequence limits">
        No complete chronology is established. Entries retain source-array order
        for reference, not event order. Times below are recorded claims; none
        are inferred from response text or filenames.
      </InfoHint></span></div>
      <Facts rows={times} />
      {evidence.length ? (
        <ul className="evidence-sequence">
          {evidence.map((e) => (
            <li key={e.id}>
              <div>
                <strong>
                  {value(e.id)} · {value(e.kind)}
                </strong>
                <Badge value={e.reported_source} />
              </div>
              <p>
                {e.details.receipt_timestamp
                  ? `Recorded receipt timestamp: ${value(e.details.receipt_timestamp)}`
                  : "Event timestamp unavailable"}
              </p>
              <p>Reference: {value(e.source_reference)}</p>
            </li>
          ))}
        </ul>
      ) : (
        <p>
          No evidence entries are available. No execution steps can be
          reconstructed.
        </p>
      )}
    </section>
  );
}
