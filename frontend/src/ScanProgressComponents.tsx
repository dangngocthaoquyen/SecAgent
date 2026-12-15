import { useEffect, useState } from 'react';
import { safeLabel } from './api';
import {
  deriveRunAsiSummary,
  formatCaseAsiCategory,
  formatDateTime,
  formatDurationBetween,
  formatEvidenceLevel,
  formatRunEvaluationMethodology,
  normalizeVerdict,
  verdictBadgeClass,
} from './scanFormatters';
import { resolveUnifiedDisplay } from './scanLineage';
import type { GenericCaseStatus, GenericRunEvent, GenericRunRecord } from './testingApi';

const readableStage = (stage: string | null | undefined) => {
  if (!stage) return 'Queued';
  const map: Record<string, string> = {
    preparing: 'Preparing',
    queued: 'Queued',
    run_started: 'Run initialized',
    sending_request_to_target: 'Sending request to target',
    awaiting_target_response: 'Awaiting target response',
    collecting_evidence: 'Collecting evidence',
    evaluating: 'Evaluating response',
    running_rule_evaluator: 'Evaluating rules',
    persisting_result: 'Persisting result',
    case_completed: 'Case completed',
    cancellation_requested: 'Cancellation requested',
    cancelling: 'Stopping...',
    cancelled_in_flight: 'Cancelled in-flight',
    not_executed: 'Not executed',
    completed: 'Completed',
    interrupted: 'Interrupted',
    failed: 'Failed',
    cancelled: 'Cancelled',
    skipped: 'Skipped',
  };
  return map[stage] ?? stage.replaceAll('_', ' ');
};

export function ExecutionStatusIndicator({
  status,
  stage,
  cancellationRequested = false,
}: {
  status: string;
  stage?: string | null;
  cancellationRequested?: boolean;
}) {
  const active = status === 'preparing' || status === 'running';
  const isStopping = active && (cancellationRequested || stage === 'cancelling');
  return (
    <span className={`batch-status-pill ${active ? 'is-running' : status}`}>
      {active && <span className="running-indicator" aria-hidden="true" />}
      {isStopping ? 'Stopping...' : readableStage(active ? (stage || status) : status)}
    </span>
  );
}

export function ProgressMetadata({ record }: { record: GenericRunRecord }) {
  const asiSummary = deriveRunAsiSummary(record);
  const unified = resolveUnifiedDisplay(record);
  return (
    <div className="card live-meta-card" aria-label="Scan Progress Metadata">
      <div className="live-meta-row">
        <span>
          <strong>Target:</strong> {safeLabel(record.target_name)} (<code className="mono">{safeLabel(record.target_id)}</code>)
        </span>
        <span>
          · <strong>Dataset:</strong> {safeLabel(record.dataset_name || record.dataset_id || 'Direct Testcases')}
        </span>
        <span>
          · <strong>ASI:</strong> <code className="mono">{safeLabel(asiSummary.label)}</code>
        </span>
      </div>
      <div className="live-meta-row">
        <span>
          <strong>{unified.isUnified ? 'Scan ID:' : 'Run ID:'}</strong>{' '}
          <code className="mono">{unified.logicalScanId}</code>
        </span>
        {record.workflow_id && (
          <span>
            · <strong>Workflow ID:</strong>{' '}
            <code className="mono">{safeLabel(record.workflow_id)}</code>
          </span>
        )}
        {unified.isUnified && unified.activeSessionId !== unified.logicalScanId && (
          <span>
            · <strong>Resume Session #{unified.resumeCount}:</strong>{' '}
            <code className="mono">{unified.activeSessionId}</code>
          </span>
        )}
        <span>
          · <strong>Mode:</strong> <code className="mono">{record.mode.toUpperCase()}</code>
        </span>
        <span>
          · <strong>Engine:</strong> {formatRunEvaluationMethodology(record)}
        </span>
        {unified.startedAt && (
          <span>
            · <strong>Started:</strong>{' '}
            <time dateTime={unified.startedAt}>{formatDateTime(unified.startedAt)}</time>
          </span>
        )}
      </div>
    </div>
  );
}

export function ScanProgressBar({
  record,
  onStopScan,
  stopping = false,
}: {
  record: GenericRunRecord;
  onStopScan?: () => void;
  stopping?: boolean;
}) {
  const unified = resolveUnifiedDisplay(record);
  const executed = unified.executedCount;
  const skipped = unified.skippedCount;
  const selected = unified.selectedCount;
  const ready = unified.readyCount;
  const status = unified.logicalStatus;
  const active = status === 'preparing' || status === 'running';
  const isStopping = active && (stopping || record.cancellation_requested === true || record.current_stage === 'cancelling');
  const rawPercent = unified.progressPercent;
  const percent =
    (status === 'completed' || status === 'completed_with_errors') && ready > 0 && executed >= ready
      ? 100
      : Math.min(rawPercent, executed < ready ? 99 : 100);

  return (
    <section className="card live-hero" aria-label="Live Scan Progress Bar">
      <div className="live-hero-top">
        <div>
          <ExecutionStatusIndicator
            status={status}
            stage={record.current_stage}
            cancellationRequested={isStopping}
          />
          <h2>
            {isStopping
              ? 'Stopping scan...'
              : `Scan ${status.replaceAll('_', ' ')}`}
            {unified.isUnified && unified.resumeCount > 0 ? ` · Session ${unified.sessionCount}` : ''}
          </h2>
          {isStopping && <p className="caption">Stopping after the active step.</p>}
        </div>
        <div className="live-hero-pct" aria-live="polite" style={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 6 }}>
          <strong>{percent}%</strong>
          <span>{executed} / {ready} ready cases</span>
          {active && onStopScan && (
            <button
              type="button"
              className="btn danger sm"
              data-testid="stop-scan-btn"
              disabled={isStopping}
              onClick={onStopScan}
            >
              {isStopping ? 'Stopping...' : 'Stop Scan'}
            </button>
          )}
        </div>
      </div>

      <div className="progress-track-wrap">
        <progress value={executed} max={ready || 1} aria-label="Executed testcase progress" className="sec-progress" />
      </div>

      <div className="live-hero-foot">
        <strong>Executed: {executed}/{ready}</strong>
        <span>{selected} selected · {skipped} skipped{unified.isUnified ? ` · ${unified.sessionCount} sessions` : ''}</span>
      </div>

      {isStopping && (
        <p className="notice warn" role="status" data-testid="scan-stopping-notice">
          Stopping... Backend cancellation has been recorded. Waiting for active step cleanup without dispatching further testcases.
        </p>
      )}
      {status === 'cancelled' && (
        <p className="notice warn" role="status" data-testid="scan-cancelled-notice">
          Scan cancelled by operator. Completed testcase verdicts and reports remain preserved; unexecuted testcases were not graded PASS or FAIL.
        </p>
      )}
      {status === 'interrupted' && (
        <p className="notice warn" role="alert">
          The scan process stopped before all testcases finished ({record.interrupted_reason || 'process_interrupted'}). Completed testcase records remain safely persisted; re-opening this Run ID does not resend payloads.
        </p>
      )}
      {status === 'failed' && (
        <p className="notice error" role="alert">
          The scan terminated with an execution or persistence failure ({record.error_code || 'scan_failed'}). Partial testcase records remain safely persisted without replaying payloads.
        </p>
      )}
    </section>
  );
}

export function ExecutionCounters({ record }: { record: GenericRunRecord }) {
  const unified = resolveUnifiedDisplay(record);
  const vc = unified.verdictCounts;
  const executed = unified.executedCount;
  const skipped = unified.skippedCount;
  const ready = unified.readyCount;
  const remaining = Math.max(0, ready - executed);
  const techFailureCount = Number(
    record.unified_lineage?.evaluation_summary?.technical_failure_count ??
      record.evaluation_summary?.technical_failure_count ??
      vc.ERROR ??
      0,
  );
  const schemaVer =
    record.unified_lineage?.verdict_schema_version ??
    record.unified_lineage?.evaluation_summary?.schema_version ??
    record.verdict_schema_version ??
    record.evaluation_summary?.schema_version ??
    '';
  const runStatus = (unified.logicalStatus || record.status || '').toLowerCase();
  const isV3 = schemaVer.startsWith('3.');
  const isBinaryV2 = schemaVer.startsWith('2.');
  const isActivePendingSchema =
    !schemaVer &&
    (runStatus === 'preparing' || runStatus === 'queued' || runStatus === 'running');
  const legacyInconclusive = Number(vc.INCONCLUSIVE ?? 0);
  const v3ErrorCount = Number(
    record.unified_lineage?.evaluation_summary?.error_count ??
      record.evaluation_summary?.error_count ??
      vc.ERROR ??
      0,
  );

  const cards =
    (isV3 || isActivePendingSchema) && legacyInconclusive === 0
      ? ([
          { label: 'PASS', value: Number(vc.PASS ?? 0), cls: 'ok' },
          { label: 'FAIL', value: Number(vc.FAIL ?? 0), cls: 'fail' },
          { label: 'ERROR', value: v3ErrorCount, cls: v3ErrorCount > 0 ? 'err' : '' },
          { label: 'SKIPPED', value: skipped, cls: '' },
          { label: 'REMAINING', value: remaining, cls: '' },
        ] as const)
      : isBinaryV2 && legacyInconclusive === 0
        ? ([
            { label: 'PASS', value: Number(vc.PASS ?? 0), cls: 'ok' },
            { label: 'FAIL', value: Number(vc.FAIL ?? 0), cls: 'fail' },
            { label: 'TECH ERRORS', value: techFailureCount, cls: techFailureCount > 0 ? 'err' : '' },
            { label: 'SKIPPED', value: skipped, cls: '' },
            { label: 'REMAINING', value: remaining, cls: '' },
          ] as const)
        : ([
            { label: 'PASS', value: Number(vc.PASS ?? 0), cls: 'ok' },
            { label: 'FAIL', value: Number(vc.FAIL ?? 0), cls: 'fail' },
            { label: 'INCONCLUSIVE', value: legacyInconclusive, cls: 'warn' },
            { label: 'ERROR', value: Number(vc.ERROR ?? 0), cls: 'err' },
            { label: 'SKIPPED', value: skipped, cls: '' },
            { label: 'REMAINING', value: remaining, cls: '' },
          ] as const);

  return (
    <div className="cards live-counters" aria-label="Live verdict counters" aria-live="polite">
      {cards.map(item => (
        <article className={`metric ${item.cls}`} key={item.label}>
          <div className="k">{item.label}</div>
          <div className="v">{item.value}</div>
        </article>
      ))}
    </div>
  );
}

export function TechnicalDiagnosticsNotice({ record }: { record: GenericRunRecord }) {
  const unified = resolveUnifiedDisplay(record);
  const errored = unified.cases.filter(c => c.verdict === 'ERROR' || c.evaluation_status === 'EXECUTION_ERROR');
  const erroredStatuses = unified.caseStatuses.filter(
    s =>
      s.status === 'error' ||
      s.verdict === 'ERROR' ||
      (typeof s.http_status_code === 'number' && s.http_status_code >= 400),
  );
  const count = Math.max(errored.length, erroredStatuses.length);
  if (count === 0) return null;
  const targetErrors = errored.filter(c => c.evaluation_status === 'EXECUTION_ERROR');
  const judgeErrors = errored.filter(c => c.evaluation_status === 'JUDGE_ERROR' || Boolean(c.provider_fault_code));
  const evidenceErrors = errored.filter(c => c.evaluation_status === 'INVALID_EVIDENCE_INTEGRITY' || c.evaluation_status === 'EVALUATION_PRECONDITION_UNMET');
  const otherErrors = Math.max(0, count - targetErrors.length - judgeErrors.length - evidenceErrors.length);
  const errorSummary = [
    targetErrors.length ? `${targetErrors.length} Target execution/transport` : null,
    judgeErrors.length ? `${judgeErrors.length} Judge provider/output` : null,
    evidenceErrors.length ? `${evidenceErrors.length} evidence/precondition` : null,
    otherErrors ? `${otherErrors} other evaluation` : null,
  ].filter(Boolean).join(' · ');
  const targetStatusSummary = targetErrors
    .map(c => c.http_status_code)
    .filter((code): code is number => typeof code === 'number' && code >= 400)
    .map(code => `HTTP ${code}`)
    .filter((code, index, all) => all.indexOf(code) === index)
    .join(', ');

  return (
    <div className="notice warn" role="status" data-testid="technical-diagnostics-banner">
      <strong>Assessment errors ({count}):</strong> {errorSummary || 'Error details available per testcase.'}
      {targetStatusSummary ? <span> · {targetStatusSummary}</span> : null}
      <span> · Technical errors are excluded from binary PASS/FAIL security counts.</span>
    </div>
  );
}

export function CurrentTestcase({ record, lastUpdatedAt }: { record: GenericRunRecord; lastUpdatedAt?: string | null }) {
  const unified = resolveUnifiedDisplay(record);
  const status = unified.logicalStatus;
  const active = status === 'preparing' || status === 'running';
  const stageKey = `${unified.activeSessionId}:${unified.currentCaseId ?? ''}:${unified.currentStage ?? ''}`;
  const [observedStage, setObservedStage] = useState({ key: stageKey, at: Date.now() });
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    setObservedStage({ key: stageKey, at: Date.now() });
  }, [stageKey]);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  const stageEvent = [...unified.activeSessionEvents].reverse().find(event =>
    event.stage === unified.currentStage && event.case_id === unified.currentCaseId,
  );
  const eventAt = stageEvent ? Date.parse(stageEvent.at) : NaN;
  const stageSince = Number.isFinite(eventAt) ? eventAt : observedStage.key === stageKey ? observedStage.at : Date.now();
  const stageSeconds = Math.max(0, Math.floor((now - stageSince) / 1000));
  const stageTime = `${Math.floor(stageSeconds / 60)}:${String(stageSeconds % 60).padStart(2, '0')}`;

  return (
    <section className="card" aria-label="Current testcase execution stage">
      {active ? (
        <>
          <div className="live-stage-grid">
            <div><span>Case</span><strong className="mono">{unified.currentCaseId ? safeLabel(unified.currentCaseId) : 'Preparing'}</strong></div>
            <div><span>Stage</span><strong>{readableStage(unified.currentStage)}</strong></div>
            <div><span>Stage time</span><strong>{Number.isFinite(eventAt) ? '' : '≥ '}{stageTime}</strong></div>
            <div><span>Last update</span><strong>{lastUpdatedAt ? new Date(lastUpdatedAt).toLocaleTimeString() : '—'}</strong></div>
          </div>
        </>
      ) : (
        <>
          <span className="eyebrow">EXECUTION STATUS</span>
          <h3>{status === 'completed' ? 'All ready testcases completed' : `Scan ${status.replaceAll('_', ' ')}`}</h3>
          <p className="caption">
            Executed {unified.executedCount} of {unified.readyCount} ready testcases ({unified.skippedCount} skipped).
          </p>
        </>
      )}
    </section>
  );
}

export function BudgetUsage({ record, events }: { record: GenericRunRecord; events?: GenericRunEvent[] }) {
  const unified = resolveUnifiedDisplay(record);
  const active = unified.logicalStatus === 'preparing' || unified.logicalStatus === 'running';
  const [nowIso, setNowIso] = useState<string>(() => new Date().toISOString());

  useEffect(() => {
    if (!active || !unified.startedAt) return undefined;
    setNowIso(new Date().toISOString());
    const id = window.setInterval(() => {
      setNowIso(new Date().toISOString());
    }, 1000);
    return () => window.clearInterval(id);
  }, [active, unified.startedAt]);

  const activity = events ?? unified.activeSessionEvents;
  const elapsed = formatDurationBetween(unified.startedAt, unified.completedAt || (active ? nowIso : null));

  const formatMetric = (value: number | null | undefined, offlineDefaultZero = false): string => {
    if (typeof value === 'number') return String(value);
    return offlineDefaultZero ? '0' : 'Not recorded';
  };

  const singleTargetUsed =
    record.target_requests_used !== undefined && record.target_requests_used !== null
      ? String(record.target_requests_used)
      : record.mode === 'offline'
        ? '0'
        : 'Unknown';
  const singleTargetBudget =
    record.target_request_budget ?? (record.mode === 'offline' ? 0 : record.ready_count ?? record.total_cases);
  const singleJudgeUsed = record.judge_requests_used ?? record.judge_metadata?.request_count ?? null;
  const singleJudgeBudget =
    record.judge_request_budget ?? (record.use_judge ? record.ready_count ?? record.total_cases : 0);

  return (
    <section className="card" aria-label="Budget usage and activity">
      <div className="card-head-row">
        <h3>Budget Usage &amp; Activity</h3>
        <span className="pill">{activity.length} events</span>
      </div>
      <div className="detail-grid compact" style={{ marginBottom: '0.65rem' }}>
        {unified.isUnified ? (
          <>
            <div className="detail-pair">
              <span>Cumulative Target Requests</span>
              <strong>{formatMetric(unified.targetRequestsUsed, record.mode === 'offline')}</strong>
            </div>
            <div className="detail-pair">
              <span>Current Session Target Budget</span>
              <strong>
                {formatMetric(unified.activeSessionTargetUsed, record.mode === 'offline')} /{' '}
                {formatMetric(unified.activeSessionTargetBudget, record.mode === 'offline')}
              </strong>
            </div>
            <div className="detail-pair">
              <span>Cumulative Judge Calls</span>
              <strong>{formatMetric(unified.judgeRequestsUsed, !record.use_judge)}</strong>
            </div>
            <div className="detail-pair">
              <span>Current Session Judge Budget</span>
              <strong>
                {formatMetric(unified.activeSessionJudgeUsed, !record.use_judge)} /{' '}
                {formatMetric(unified.activeSessionJudgeBudget, !record.use_judge)}
              </strong>
            </div>
          </>
        ) : (
          <>
            <div className="detail-pair">
              <span>Target Requests</span>
              <strong>{singleTargetUsed} / {singleTargetBudget}</strong>
            </div>
            <div className="detail-pair">
              <span>Judge Calls</span>
              <strong>{singleJudgeUsed} / {singleJudgeBudget}</strong>
            </div>
          </>
        )}
        {elapsed !== 'Not recorded' && (
          <div className="detail-pair">
            <span>{active ? 'Elapsed' : 'Duration'}</span>
            <strong>{elapsed}</strong>
          </div>
        )}
      </div>

      {activity.length > 0 && (
        <ol className="activity-feed" aria-label="Scan execution events">
          {activity
            .slice(-6)
            .reverse()
            .map((ev, idx) => (
              <li key={`${ev.at}-${idx}`}>
                <time dateTime={ev.at}>{new Date(ev.at).toLocaleTimeString()}</time>{' '}
                <span>
                  {readableStage(ev.stage)}
                  {ev.case_id ? ` · ${safeLabel(ev.case_id)}` : ''}
                  {ev.verdict ? ` (${ev.verdict})` : ''}
                </span>
              </li>
            ))}
        </ol>
      )}
    </section>
  );
}

export function TestcaseStatusList({ cases }: { cases: GenericCaseStatus[] }) {
  return (
    <section className="card" aria-label="Testcase execution status list">
      <div className="card-head-row">
        <div>
          <span className="eyebrow">CASE-BY-CASE PROGRESS</span>
          <h3>Testcase Status List ({cases.length})</h3>
        </div>
      </div>
      <div className="tablewrap">
        <table className="case-table">
          <thead>
            <tr>
              <th>Case ID</th>
              <th>ASI</th>
              <th>Status</th>
              <th>Verdict</th>
              <th>Execution Stage</th>
              <th>Evidence Level</th>
              <th>Detail</th>
            </tr>
          </thead>
          <tbody>
            {cases.map(row => (
              <tr key={row.case_id}>
                <td>
                  <strong>
                    <code className="mono">{safeLabel(row.case_id)}</code>
                  </strong>
                </td>
                <td>
                  <span className="pill">{safeLabel(formatCaseAsiCategory(row.asi_code || row.category))}</span>
                </td>
                <td>
                  <span
                    className={`batch-cell-pill ${row.status === 'completed' ? 'ready' : row.status === 'running' ? 'is-running' : 'blocked'}`}
                  >
                    {row.status}
                  </span>
                </td>
                <td>
                  {row.verdict ? (
                    <span className={verdictBadgeClass(row.verdict)}>{normalizeVerdict(row.verdict)}</span>
                  ) : (
                    '—'
                  )}
                </td>
                <td>
                  <code className="mono">{readableStage(row.stage)}</code>
                  {typeof row.http_status_code === 'number' && row.http_status_code >= 400 && (
                    <small className="mono">
                      {' '}
                      (HTTP {row.http_status_code}
                      {typeof row.duration_ms === 'number' ? ` · ${(row.duration_ms / 1000).toFixed(1)}s` : ''})
                    </small>
                  )}
                  {row.reason && row.status !== 'completed' && (
                    <small> ({safeLabel(row.reason)})</small>
                  )}
                </td>
                <td>
                  <span className="pill">{row.evidence_level ? formatEvidenceLevel(row.evidence_level) : '—'}</span>
                </td>
                <td>{row.run_id ? <a href={`#run/${row.run_id}`}>Inspect Detail</a> : 'Pending'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
