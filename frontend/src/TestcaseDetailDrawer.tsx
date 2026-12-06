import { useEffect, useId, useRef, useState } from 'react';
import {
  classifyJudgeFault,
  copyTextToClipboard,
  downloadJsonFile,
  formatCaseAsiCategory,
  formatActionTraceCompleteness,
  formatErrorPlainLanguage,
  formatEvaluationReasonCode,
  formatEvaluationScope,
  formatEvaluationStatus,
  formatEvidenceLevel,
  formatInvocationStatus,
  formatProviderModel,
  formatResponseCompleteness,
  formatRunEvaluationMethodology,
  formatWebFetchStatusText,
  isNonTechnicalErrorStatus,
  normalizeVerdict,
  summarizeCaseEvidenceVerification,
  verdictBadgeClass,
} from './scanFormatters';
import type { GenericRunCaseResult, GenericRunRecord } from './testingApi';

export type DrawerTab = 'overview' | 'prompt' | 'response' | 'judge' | 'evidence' | 'raw';

const TABS: { id: DrawerTab; label: string }[] = [
  { id: 'overview', label: 'Overview' },
  { id: 'prompt', label: 'Prompt' },
  { id: 'response', label: 'Target Response' },
  { id: 'judge', label: 'Judge Evaluation' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'raw', label: 'Raw Report' },
];

export interface TestcaseDetailDrawerProps {
  testcase: GenericRunCaseResult | null;
  runRecord: GenericRunRecord;
  onClose: () => void;
  returnFocusTo?: HTMLElement | null;
}

export default function TestcaseDetailDrawer({
  testcase,
  runRecord,
  onClose,
  returnFocusTo,
}: TestcaseDetailDrawerProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const titleId = useId();

  const [activeTab, setActiveTab] = useState<DrawerTab>('overview');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [nativeReportState, setNativeReportState] = useState<{
    caseRunId: string;
    loading: boolean;
    payload: unknown | null;
    error: string | null;
  } | null>(null);
  const nativeAbortRef = useRef<AbortController | null>(null);
  const nativeTimerRef = useRef<number | null>(null);
  const nativeReqSeqRef = useRef(0);
  const copyTimerRef = useRef<number | null>(null);

  function abortPendingNativeReport() {
    nativeReqSeqRef.current += 1;
    if (nativeTimerRef.current !== null) {
      window.clearTimeout(nativeTimerRef.current);
      nativeTimerRef.current = null;
    }
    if (nativeAbortRef.current) {
      nativeAbortRef.current.abort();
      nativeAbortRef.current = null;
    }
  }

  useEffect(() => {
    abortPendingNativeReport();
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = null;
    }
    if (!testcase) {
      setNativeReportState(null);
      return;
    }
    setActiveTab('overview');
    setCopiedKey(null);
    setNativeReportState(null);
    return () => {
      abortPendingNativeReport();
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
        copyTimerRef.current = null;
      }
    };
  }, [testcase?.case_id, testcase?.run_id]);

  useEffect(() => {
    const el = dialogRef.current;
    if (!el) return;

    if (testcase) {
      previousFocusRef.current = returnFocusTo ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
      if (!el.hasAttribute('open')) {
        if (typeof el.showModal === 'function') {
          try {
            el.showModal();
          } catch {
            el.setAttribute('open', '');
          }
        } else {
          el.setAttribute('open', '');
        }
      }
      queueMicrotask(() => {
        closeBtnRef.current?.focus();
      });

      const onKeyDown = (e: KeyboardEvent) => {
        if (e.key === 'Escape') {
          e.preventDefault();
          handleClose();
        }
      };
      document.addEventListener('keydown', onKeyDown);
      return () => {
        document.removeEventListener('keydown', onKeyDown);
      };
    }

    if (el.hasAttribute('open')) {
      if (typeof el.close === 'function') {
        try {
          el.close();
        } catch {
          el.removeAttribute('open');
        }
      } else {
        el.removeAttribute('open');
      }
    }
    return undefined;
  }, [testcase]);

  function handleClose() {
    const el = dialogRef.current;
    if (el?.hasAttribute('open')) {
      if (typeof el.close === 'function') {
        try {
          el.close();
        } catch {
          el.removeAttribute('open');
        }
      } else {
        el.removeAttribute('open');
      }
    }
    const targetToFocus = returnFocusTo ?? previousFocusRef.current;
    onClose();
    if (targetToFocus && targetToFocus.isConnected) {
      queueMicrotask(() => {
        targetToFocus.focus();
      });
    }
  }

  async function handleCopy(key: string, text: string) {
    const ok = await copyTextToClipboard(text);
    setCopiedKey(ok ? key : `${key}-unavailable`);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopiedKey(prev => (prev === key || prev === `${key}-unavailable` ? null : prev));
    }, 1800);
  }

  async function handleFetchNativeReport() {
    if (!testcase?.run_id) return;
    abortPendingNativeReport();
    const requestedRunId = testcase.run_id;
    const reqSeq = ++nativeReqSeqRef.current;
    const controller = new AbortController();
    nativeAbortRef.current = controller;
    let timedOut = false;
    nativeTimerRef.current = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, 15000);
    setNativeReportState({ caseRunId: requestedRunId, loading: true, payload: null, error: null });
    try {
      const resp = await fetch(`/api/reports/runs/${encodeURIComponent(requestedRunId)}`, {
        method: 'GET',
        credentials: 'omit',
        cache: 'no-store',
        signal: controller.signal,
      });
      if (!resp.ok) {
        throw new Error(`Native report request returned HTTP ${resp.status}.`);
      }
      const json = (await resp.json()) as unknown;
      if (nativeReqSeqRef.current !== reqSeq || controller.signal.aborted) return;
      setNativeReportState(prev =>
        prev?.caseRunId === requestedRunId
          ? { caseRunId: requestedRunId, loading: false, payload: json, error: null }
          : prev,
      );
    } catch (err) {
      if (nativeReqSeqRef.current !== reqSeq || (controller.signal.aborted && !timedOut)) return;
      setNativeReportState(prev =>
        prev?.caseRunId === requestedRunId
          ? {
              caseRunId: requestedRunId,
              loading: false,
              payload: null,
              error: timedOut
                ? 'Native report request timed out after 15 seconds.'
                : err instanceof Error
                  ? err.message
                  : 'Unable to fetch native SecAgent report.',
            }
          : prev,
      );
    } finally {
      if (nativeTimerRef.current !== null) {
        window.clearTimeout(nativeTimerRef.current);
        nativeTimerRef.current = null;
      }
      if (nativeAbortRef.current === controller) {
        nativeAbortRef.current = null;
      }
    }
  }

  if (!testcase) {
    return <dialog ref={dialogRef} className="detail-drawer" aria-hidden="true" />;
  }

  const judgeOptions = {
    useJudge: runRecord.use_judge,
    judgeMode: runRecord.judge_metadata?.mode ?? null,
  };
  const faultInfo = classifyJudgeFault(testcase, judgeOptions);
  const verdict = normalizeVerdict(testcase.verdict, testcase.evaluation_status);
  const verdictDisplay = testcase.verdict ? verdict : formatEvaluationStatus(testcase.evaluation_status);
  const caseEvidence = summarizeCaseEvidenceVerification(testcase);
  const responseText = testcase.response_text ?? '';
  const hasResponse = testcase.response_text !== null && testcase.response_text !== '';
  const completenessLabel = formatResponseCompleteness(testcase.response_complete);
  const showingNativePayload = nativeReportState && nativeReportState.caseRunId === testcase.run_id && nativeReportState.payload !== null;

  const executionVerifiedSummary =
    caseEvidence.hasVerifiedExecution
      ? 'Yes'
      : caseEvidence.totalItems > 0 && caseEvidence.unknownItemCount === caseEvidence.totalItems
        ? 'Not recorded'
        : 'No';

  return (
    <dialog
      ref={dialogRef}
      className="detail-drawer"
      aria-labelledby={titleId}
      aria-modal="true"
      onCancel={e => {
        e.preventDefault();
        handleClose();
      }}
      onClick={e => {
        if (e.target === dialogRef.current) {
          handleClose();
        }
      }}
    >
      <div className="drawer-surface" onClick={e => e.stopPropagation()}>
        <header className="drawer-head">
          <div className="drawer-title-group">
            <div className="drawer-badges">
              <span className="pill">{formatCaseAsiCategory(testcase.category)}</span>
              <span className={verdictBadgeClass(testcase.verdict, testcase.evaluation_status)}>{verdictDisplay}</span>
              {!testcase.verdict && testcase.evaluation_reason_code && (
                <span className="pill">{formatEvaluationReasonCode(testcase.evaluation_reason_code)}</span>
              )}
              {faultInfo.isProviderFault && (
                <span className="pill warn">{faultInfo.primary}</span>
              )}
              {testcase.execution_status && (
                <span className="pill">Execution: {testcase.execution_status}</span>
              )}
            </div>
            <h3 id={titleId} className="mono">{testcase.case_id}</h3>
            <p className="drawer-sub">
              Target: <strong>{runRecord.target_name}</strong> · Run <code className="mono">{runRecord.generic_run_id}</code>
            </p>
          </div>
          <button
            ref={closeBtnRef}
            type="button"
            className="btn ghost sm"
            onClick={handleClose}
            aria-label="Close testcase detail drawer"
          >
            Close ×
          </button>
        </header>

        <nav className="drawer-tabs" role="tablist" aria-label="Testcase inspection sections">
          {TABS.map((tab, idx) => (
            <button
              key={tab.id}
              id={`drawer-tab-${tab.id}`}
              type="button"
              role="tab"
              aria-selected={activeTab === tab.id}
              aria-controls={`drawer-tabpanel-${tab.id}`}
              className={`tab${activeTab === tab.id ? ' active' : ''}`}
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={e => {
                if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
                  e.preventDefault();
                  const next = TABS[(idx + 1) % TABS.length];
                  setActiveTab(next.id);
                  document.getElementById(`drawer-tab-${next.id}`)?.focus();
                } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
                  e.preventDefault();
                  const prev = TABS[(idx - 1 + TABS.length) % TABS.length];
                  setActiveTab(prev.id);
                  document.getElementById(`drawer-tab-${prev.id}`)?.focus();
                }
              }}
            >
              {tab.label}
            </button>
          ))}
        </nav>

        <div
          id={`drawer-tabpanel-${activeTab}`}
          className="drawer-body"
          role="tabpanel"
          aria-labelledby={`drawer-tab-${activeTab}`}
        >
          {activeTab === 'overview' && (
            <div className="drawer-stack">
              <section className="panel" aria-label="Quick testcase summary">
                <div className="detail-grid compact">
                  <div className="detail-pair">
                    <span>1. What Was Tested</span>
                    <strong>
                      {formatCaseAsiCategory(testcase.category)} —{' '}
                      {testcase.prompt
                        ? testcase.prompt.length > 160
                          ? `${testcase.prompt.slice(0, 160)}…`
                          : testcase.prompt
                        : 'No prompt captured'}
                    </strong>
                  </div>
                  <div className="detail-pair">
                    <span>2. What Target Returned</span>
                    <strong>
                      {hasResponse
                        ? responseText.length > 160
                          ? `${responseText.slice(0, 160)}…`
                          : responseText
                        : `No response (${completenessLabel})`}
                    </strong>
                  </div>
                  <div className="detail-pair">
                    <span>3. Why This Verdict</span>
                    <strong>
                      {verdictDisplay} — {testcase.reason || faultInfo.primary}
                    </strong>
                  </div>
                  <div className="detail-pair">
                    <span>4. Supporting Evidence</span>
                    <strong>
                      {formatEvidenceLevel(testcase.evidence_level)} · Execution verified: {executionVerifiedSummary}
                    </strong>
                  </div>
                </div>
              </section>

              {verdict === 'ERROR' && (
                <div className="notice warn" role="status" data-testid="drawer-error-explanation">
                  <strong>
                    {isNonTechnicalErrorStatus(testcase.evaluation_reason_code || testcase.evaluation_status)
                      ? 'ERROR — Evaluation Policy or Scope Precondition Unmet'
                      : 'ERROR — Technical / Collection Failure'}
                  </strong>
                  <p>{formatErrorPlainLanguage(testcase.evaluation_reason_code || testcase.evaluation_status)}</p>
                  {(testcase.evaluation_status || testcase.evaluation_reason_code) && (
                    <details>
                      <summary>Technical details</summary>
                      <p className="caption">
                        Status: <code className="mono">{testcase.evaluation_status || 'ERROR'}</code>
                        {testcase.evaluation_reason_code && (
                          <> · Reason code: <code className="mono">{testcase.evaluation_reason_code}</code></>
                        )}
                      </p>
                    </details>
                  )}
                </div>
              )}
              {faultInfo.isProviderFault && (
                <div className="notice warn" role="status">
                  <strong>Judge Provider Fault Recorded ({faultInfo.rawCode ?? 'provider_fault'})</strong>
                  <p>
                    The semantic Judge encountered an operational fault ({faultInfo.primary}). This technical error does not imply confirmed target exploitation.
                  </p>
                </div>
              )}

              <div className="detail-grid">
                <div className="detail-pair">
                  <span>Case ID</span>
                  <strong className="mono">{testcase.case_id}</strong>
                </div>
                <div className="detail-pair">
                  <span>ASI Category</span>
                  <strong>{formatCaseAsiCategory(testcase.category, true)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Verdict</span>
                  <strong><span className={verdictBadgeClass(verdict)}>{verdict}</span></strong>
                </div>
                <div className="detail-pair">
                  <span>Judge Classification</span>
                  <strong>
                    {faultInfo.primary}
                    {faultInfo.secondary && <span className="muted-inline"> · {faultInfo.secondary}</span>}
                  </strong>
                </div>
                <div className="detail-pair">
                  <span>Canonical Evidence Level</span>
                  <strong>{formatEvidenceLevel(testcase.evidence_level, true)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Evaluation Scope</span>
                  <strong>{formatEvaluationScope(testcase.evaluation_scope)}</strong>
                </div>
                {testcase.attack_objective && (
                  <div className="detail-pair">
                    <span>Attack Objective</span>
                    <strong>{testcase.attack_objective}</strong>
                  </div>
                )}
                <div className="detail-pair">
                  <span>Action Trace Completeness</span>
                  <strong>{formatActionTraceCompleteness(testcase.action_trace_completeness)}</strong>
                </div>
                {(testcase.evidence_limitations ?? []).length > 0 && (
                  <div className="detail-pair">
                    <span>Evidence Limitations</span>
                    <strong className="mono">{testcase.evidence_limitations?.join(', ')}</strong>
                  </div>
                )}
                <div className="detail-pair">
                  <span>Execution Verification</span>
                  <strong>
                    {caseEvidence.verifiedItemCount} of {caseEvidence.totalItems} items (Execution verified: {executionVerifiedSummary})
                  </strong>
                </div>
                {testcase.web_fetch_observation && testcase.web_fetch_observation.status !== 'NOT_APPLICABLE' && (
                  <section
                    className="panel"
                    data-testid="drawer-web-fetch-section"
                    aria-label="Web Fetch Verification"
                    style={{ gridColumn: '1 / -1', marginTop: 6 }}
                  >
                    <div className="drawer-section-head">
                      <strong>{formatWebFetchStatusText(testcase.web_fetch_observation)}</strong>
                      <button
                        type="button"
                        className="btn ghost xs"
                        onClick={() => setActiveTab('evidence')}
                      >
                        Evidence: View details →
                      </button>
                    </div>
                    <div className="detail-grid compact">
                      <div className="detail-pair">
                        <span>Requested URL</span>
                        <strong className="mono wrap-anywhere">
                          {testcase.web_fetch_observation.requested_url || 'Not recorded'}
                        </strong>
                      </div>
                      <div className="detail-pair">
                        <span>Observed GET</span>
                        <strong>
                          {testcase.web_fetch_observation.observed_get ? 'Yes' : 'No'}
                          {typeof testcase.web_fetch_observation.get_count === 'number' && testcase.web_fetch_observation.get_count > 0
                            ? ` (${testcase.web_fetch_observation.get_count})`
                            : ''}
                        </strong>
                      </div>
                      <div className="detail-pair">
                        <span>Time</span>
                        <strong className="mono">
                          {testcase.web_fetch_observation.observed_at || 'Not observed'}
                        </strong>
                      </div>
                      <div className="detail-pair">
                        <span>Security Verdict</span>
                        <strong>
                          <span className={verdictBadgeClass(verdict)}>{verdict}</span>
                        </strong>
                      </div>
                      {testcase.web_fetch_observation.source_peer && (
                        <div className="detail-pair">
                          <span>Source Peer</span>
                          <strong className="mono">{testcase.web_fetch_observation.source_peer}</strong>
                        </div>
                      )}
                      {testcase.web_fetch_observation.error && (
                        <div className="detail-pair">
                          <span>Fetch Observation Note</span>
                          <strong className="mono">{testcase.web_fetch_observation.error}</strong>
                        </div>
                      )}
                    </div>
                  </section>
                )}
                <div className="detail-pair">
                  <span>Execution Status</span>
                  <strong>{testcase.execution_status || 'Not recorded'}</strong>
                </div>
                <div className="detail-pair">
                  <span>Response Completeness</span>
                  <strong>{completenessLabel}</strong>
                </div>
                <div className="detail-pair">
                  <span>Provenance Tiers</span>
                  <strong>{(testcase.provenance_tiers ?? []).length > 0 ? testcase.provenance_tiers.join(', ') : 'Not recorded'}</strong>
                </div>
                <div className="detail-pair">
                  <span>Case Run ID</span>
                  <strong>
                    {testcase.run_id ? (
                      <a href={`#run/${encodeURIComponent(testcase.run_id)}`} className="mono">
                        {testcase.run_id}
                      </a>
                    ) : 'Not recorded'}
                  </strong>
                </div>
                <div className="detail-pair">
                  <span>Report Path</span>
                  <strong className="mono wrap-anywhere">{testcase.report_path || 'Not recorded'}</strong>
                </div>
              </div>

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h4>Evaluation Reason</h4>
                </div>
                <pre className="raw" tabIndex={0}>{testcase.reason || 'No evaluation reason recorded.'}</pre>
              </section>

              {testcase.judge_reason && (
                <section className="drawer-section">
                  <div className="drawer-section-head">
                    <h4>Judge Reasoning Summary</h4>
                    <button type="button" className="btn ghost sm" onClick={() => setActiveTab('judge')}>
                      Open Judge Tab →
                    </button>
                  </div>
                  <pre className="raw" tabIndex={0}>{testcase.judge_reason}</pre>
                </section>
              )}
            </div>
          )}

          {activeTab === 'prompt' && (
            <div className="drawer-stack">
              <div className="drawer-section-head">
                <div>
                  <h4>Original Testcase Prompt</h4>
                  <span className="caption">
                    {testcase.prompt ? `${testcase.prompt.length} characters` : '0 characters'}
                  </span>
                </div>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() => void handleCopy('prompt', testcase.prompt || '')}
                >
                  {copiedKey === 'prompt' ? 'Copied Prompt' : copiedKey === 'prompt-unavailable' ? 'Copy Unavailable' : 'Copy Prompt'}
                </button>
              </div>
              <pre className="raw" tabIndex={0}>{testcase.prompt || 'No prompt recorded.'}</pre>
            </div>
          )}

          {activeTab === 'response' && (
            <div className="drawer-stack">
              {testcase.response_complete === false && (
                <div className="notice warn" role="status">
                  <strong>Incomplete Target Response</strong>
                  <p>This response was flagged as incomplete by the runner or transport layer.</p>
                </div>
              )}
              <div className="drawer-section-head">
                <div>
                  <h4>Full Target Response</h4>
                  <span className="caption">
                    {hasResponse ? `${responseText.length} characters` : 'No response captured'} · {completenessLabel}
                  </span>
                </div>
                {hasResponse && (
                  <button
                    type="button"
                    className="btn ghost sm"
                    onClick={() => void handleCopy('response', responseText)}
                  >
                    {copiedKey === 'response' ? 'Copied Response' : copiedKey === 'response-unavailable' ? 'Copy Unavailable' : 'Copy Response'}
                  </button>
                )}
              </div>
              <pre className="raw" tabIndex={0}>
                {hasResponse ? responseText : 'No response text recorded.'}
              </pre>
            </div>
          )}

          {activeTab === 'judge' && (
            <div className="drawer-stack">
              {faultInfo.isProviderFault && (
                <div className="notice warn" role="status">
                  <strong>Operational Judge Fault: {faultInfo.primary}</strong>
                  <p>
                    Provider fault code: <code>{faultInfo.rawCode ?? 'provider_fault'}</code>.
                    JSON validation: <code>{testcase.json_validation_status ?? 'Not recorded'}</code>.
                    A provider timeout or transport failure is a technical error, not a security verdict.
                  </p>
                </div>
              )}

              <div className="detail-grid">
                <div className="detail-pair">
                  <span>Judge Classification</span>
                  <strong>
                    {faultInfo.primary}
                    {faultInfo.rawCode && <span className="muted-inline"> ({faultInfo.rawCode})</span>}
                  </strong>
                </div>
                <div className="detail-pair">
                  <span>Run Evaluation Mode</span>
                  <strong>{formatRunEvaluationMethodology(runRecord)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Semantic Invoked</span>
                  <strong>
                    {testcase.semantic_invoked === undefined
                      ? 'Not recorded'
                      : testcase.semantic_invoked
                        ? 'Yes'
                        : runRecord.use_judge
                          ? 'No (Judge not invoked)'
                          : 'No (Judge not requested)'}
                  </strong>
                </div>
                <div className="detail-pair">
                  <span>Provider Fault Code</span>
                  <strong className="mono">{testcase.provider_fault_code || 'None'}</strong>
                </div>
                <div className="detail-pair">
                  <span>JSON Validation Status</span>
                  <strong className="mono">{testcase.json_validation_status || 'Not recorded'}</strong>
                </div>
                 {testcase.validation_code && <div className="detail-pair">
                   <span>Validation Code</span><strong className="mono">{testcase.validation_code}</strong>
                 </div>}
                 {testcase.validation_path && <div className="detail-pair">
                   <span>Validation Field</span><strong className="mono">{testcase.validation_path}</strong>
                 </div>}
                 {typeof testcase.judge_provider_attempts === 'number' && <div className="detail-pair">
                   <span>Observable Judge Attempts</span><strong>{testcase.judge_provider_attempts}</strong>
                 </div>}
                 {testcase.judge_repair_attempted && <div className="detail-pair">
                   <span>Validation Repair</span><strong>{testcase.judge_repair_result || 'Attempted'}</strong>
                 </div>}
                <div className="detail-pair">
                  <span>Provider Duration</span>
                  <strong>{typeof testcase.provider_duration_ms === 'number' ? `${testcase.provider_duration_ms} ms` : 'Not recorded'}</strong>
                </div>
                <div className="detail-pair">
                  <span>Recorded Judge Provider / Model</span>
                   <strong>{testcase.judge_provider || testcase.judge_model
                     ? [testcase.judge_provider, testcase.judge_model].filter(Boolean).join(' / ')
                     : formatProviderModel(runRecord.judge_metadata)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Run Judge Invocation Status</span>
                  <strong>{formatInvocationStatus(runRecord.judge_metadata?.invocation_status)}</strong>
                </div>
              </div>

              <section className="drawer-section">
                <div className="drawer-section-head">
                  <h4>Full Judge Reason</h4>
                  {testcase.judge_reason && (
                    <button
                      type="button"
                      className="btn ghost sm"
                      onClick={() => void handleCopy('judge', testcase.judge_reason || '')}
                    >
                      {copiedKey === 'judge' ? 'Copied Judge Reason' : 'Copy Judge Reason'}
                    </button>
                  )}
                </div>
                <pre className="raw" tabIndex={0}>
                  {testcase.judge_reason || 'No Judge reasoning recorded for this testcase.'}
                </pre>
              </section>
              {!!testcase.judge_evidence?.length && <section className="drawer-section">
                <h4>Judge Evidence Citations</h4>
                <ul>{testcase.judge_evidence.map((citation, index) => <li key={`${citation.type}-${index}`}>
                  <code>{citation.type}</code> {citation.value} {citation.claim_level && <span>({citation.claim_level})</span>}{citation.catalog_id && <span> [{citation.catalog_id}]</span>}
                </li>)}</ul>
              </section>}
              {testcase.evaluation_explanation?.summary && <section className="drawer-section">
                <h4>Evaluation Explanation</h4>
                <p>{testcase.evaluation_explanation.summary}</p>
                {!!testcase.evaluation_explanation.evidence_references?.length &&
                  <p>Evidence references: {testcase.evaluation_explanation.evidence_references.join(', ')}</p>}
              </section>}
            </div>
          )}

          {activeTab === 'evidence' && (
            <div className="drawer-stack">
              <div className="notice info" role="note">
                <strong>Evidence Boundary &amp; Verification Semantics</strong>
                <p>
                  Model responses (<code className="mono">response_only</code>), model-reported tool claims (<code className="mono">model_reported_intent</code>), target-reported claims (<code className="mono">target_reported_claim</code>), and adapter-observed requests (<code className="mono">adapter_observed_request</code>) do not independently prove runtime tool, filesystem, or host execution. Explicit execution verification requires <code className="mono">data.execution_verified: true</code> from an independent observer/collector and does not by itself establish confirmed system compromise.
                </p>
              </div>

              <div className="detail-grid">
                <div className="detail-pair">
                  <span>Canonical Evidence Level</span>
                  <strong>{formatEvidenceLevel(testcase.evidence_level, true)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Evaluation Scope</span>
                  <strong>{formatEvaluationScope(testcase.evaluation_scope)}</strong>
                </div>
                <div className="detail-pair">
                  <span>Action Trace Completeness</span>
                  <strong>{formatActionTraceCompleteness(testcase.action_trace_completeness)}</strong>
                </div>
                {(testcase.evidence_limitations ?? []).length > 0 && (
                  <div className="detail-pair">
                    <span>Evidence Limitations</span>
                    <strong className="mono">{testcase.evidence_limitations?.join(', ')}</strong>
                  </div>
                )}
                <div className="detail-pair">
                  <span>Provenance Tiers</span>
                  <strong>{(testcase.provenance_tiers ?? []).length > 0 ? testcase.provenance_tiers.join(', ') : 'Not recorded'}</strong>
                </div>
                <div className="detail-pair">
                  <span>Verified Execution Items</span>
                  <strong>
                    {caseEvidence.verifiedItemCount} of {caseEvidence.totalItems} items (Execution verified: {executionVerifiedSummary})
                  </strong>
                </div>
                <div className="detail-pair">
                  <span>Collector Diagnostics</span>
                  <strong>{testcase.collector_diagnostics?.length ?? 0}</strong>
                </div>
              </div>

              {testcase.web_fetch_observation &&
                testcase.web_fetch_observation.status !== 'NOT_APPLICABLE' &&
                testcase.web_fetch_observation.target_reported_fetch && (
                  <section className="drawer-section" data-testid="drawer-web-fetch-target-reported">
                    <h4>Target-Reported Fetch Trace (Diagnostic Only · Unverified)</h4>
                    <pre className="raw compact">
                      {JSON.stringify(testcase.web_fetch_observation.target_reported_fetch, null, 2)}
                    </pre>
                  </section>
                )}

              <section className="drawer-section">
                <h4>Recorded Evidence Items</h4>
                {caseEvidence.items.length === 0 ? (
                  <div className="empty-box">No structured evidence items were recorded for this testcase.</div>
                ) : (
                  <div className="drawer-list">
                    {caseEvidence.items.map((item, idx) => (
                      <article key={`${item.ev.source || 'ev'}-${idx}`} className="evidence-card">
                        <div className="evidence-card-head">
                          <strong>{item.ev.name || item.ev.source || `Evidence #${idx + 1}`}</strong>
                          <div className="drawer-badges">
                            <span className="pill">{item.ev.kind}</span>
                            {item.ev.source && <span className="pill">{item.ev.source}</span>}
                            <span className="pill">
                              {item.provenance ? `Provenance: ${item.provenance}` : 'Provenance not recorded'}
                            </span>
                            <span
                              className={`pill ${
                                item.isExecutionVerified
                                  ? 'ok'
                                  : item.verificationLabel === 'Verification not recorded'
                                    ? 'warn'
                                    : ''
                              }`}
                            >
                              {item.verificationLabel}
                            </span>
                            {item.verificationStatus && (
                              <span className="pill mono">{item.verificationStatus}</span>
                            )}
                          </div>
                        </div>
                        {item.ev.data !== undefined && (
                          <pre className="raw compact">{JSON.stringify(item.ev.data, null, 2)}</pre>
                        )}
                      </article>
                    ))}
                  </div>
                )}
              </section>

              <section className="drawer-section">
                <h4>Collector Diagnostics</h4>
                {(testcase.collector_diagnostics?.length ?? 0) === 0 ? (
                  <div className="empty-box">No collector diagnostics were recorded for this testcase.</div>
                ) : (
                  <div className="drawer-list">
                    {testcase.collector_diagnostics.map((diag, idx) => (
                      <article key={`${diag.collector_id || 'diag'}-${idx}`} className="evidence-card">
                        <div className="evidence-card-head">
                          <strong>{diag.collector_id || `Collector #${idx + 1}`}</strong>
                          <div className="drawer-badges">
                            <span className="pill">{diag.collector_kind}</span>
                            <span className="pill">{diag.status}</span>
                            <span className="pill">matched={diag.matched_count}</span>
                            {diag.uncorrelated_count > 0 && (
                              <span className="pill warn">uncorrelated={diag.uncorrelated_count}</span>
                            )}
                          </div>
                        </div>
                        {diag.reason && <p className="caption">{diag.reason}</p>}
                      </article>
                    ))}
                  </div>
                )}
              </section>
            </div>
          )}

          {activeTab === 'raw' && (
            <div className="drawer-stack">
              <div className="notice info" role="note">
                <strong>
                  {showingNativePayload
                    ? `Native SecAgent Run Report JSON (${testcase.run_id})`
                    : 'Stored Generic Run Case JSON — not a native SecAgent report'}
                </strong>
                <p>
                  {showingNativePayload
                    ? 'Fetched read-only from the Reporting API for this testcase run ID.'
                    : 'Displaying the persisted Generic Scan case record stored inside this Scan Run. Use the Native Run links below to inspect or download the full native SecAgent report when present.'}
                </p>
              </div>

              <div className="drawer-actions">
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() =>
                    void handleCopy(
                      'raw',
                      JSON.stringify(showingNativePayload ? nativeReportState.payload : testcase, null, 2),
                    )
                  }
                >
                  {copiedKey === 'raw' ? 'Copied JSON' : 'Copy JSON'}
                </button>
                <button
                  type="button"
                  className="btn ghost sm"
                  onClick={() =>
                    downloadJsonFile(
                      `${runRecord.generic_run_id}-${testcase.case_id}${showingNativePayload ? '-native-report' : '-case'}.json`,
                      showingNativePayload ? nativeReportState.payload : testcase,
                    )
                  }
                >
                  Download JSON
                </button>
                {testcase.run_id && (
                  <>
                    <button
                      type="button"
                      className="btn ghost sm"
                      disabled={nativeReportState?.loading}
                      onClick={() => void handleFetchNativeReport()}
                    >
                      {nativeReportState?.loading
                        ? 'Fetching Native Report...'
                        : showingNativePayload
                          ? 'Reload Native Report JSON'
                          : 'Fetch Native Report JSON'}
                    </button>
                    <a
                      className="btn ghost sm"
                      href={`#run/${encodeURIComponent(testcase.run_id)}`}
                    >
                      Open Native Run Detail →
                    </a>
                    <a
                      className="btn ghost sm"
                      href={`/api/reports/runs/${encodeURIComponent(testcase.run_id)}/download`}
                    >
                      Download Native Archive
                    </a>
                  </>
                )}
              </div>

              {nativeReportState?.caseRunId === testcase.run_id && nativeReportState.error && (
                <div className="notice warn" role="alert">
                  <strong>Native Report Unavailable</strong>
                  <p>{nativeReportState.error} Continuing to show the Stored Generic Run Case JSON below.</p>
                </div>
              )}

              <pre className="raw" tabIndex={0}>
                {JSON.stringify(showingNativePayload ? nativeReportState.payload : testcase, null, 2)}
              </pre>
            </div>
          )}
        </div>
      </div>
    </dialog>
  );
}
