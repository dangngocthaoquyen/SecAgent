import WarningSummary from './WarningSummary';
import { formatCaseAsiCategory } from './scanFormatters';
import { type DatasetEnvelope, type GenericRunPreview } from './testingApi';
import StatusIcon from './StatusIcon';
import { SUPPORTED_ASI_CODES, type AllowedScopesByAsi, type AsiCode } from './generatorApi';

export interface ScanPreviewPanelProps {
  preview: GenericRunPreview;
  allowedScopesByAsi?: AllowedScopesByAsi;
  requestedScopes?: Record<string,string>;
  onChangeRequestedScopes?: (scopes: Record<string,string>) => void;
  datasetDetail: DatasetEnvelope | null;
  scanMode: 'live' | 'offline';
  useJudge: boolean;
  datasetHasStoredResponses: boolean;
  judgeSetupReason: string;
  selectedCaseIds: string[];
  busy: boolean;
  stale?: boolean;
  submissionLocked?: boolean;
  onBackToStep1: () => void;
  onChangeMode: (nextMode: 'live' | 'offline') => void;
  onChangeEngine: (nextJudge: boolean) => void;
  onSelectCases: (nextIds: string[]) => void;
  onRetry?: () => void;
  onStartScan: () => void;
  onOpenActiveConflict?: (workflowId?: string | null, runId?: string | null) => void;
}

export default function ScanPreviewPanel({
  preview,
  allowedScopesByAsi = {},
  requestedScopes = {},
  onChangeRequestedScopes,
  datasetDetail,
  scanMode,
  useJudge,
  datasetHasStoredResponses,
  judgeSetupReason,
  selectedCaseIds,
  busy,
  stale = false,
  submissionLocked = false,
  onBackToStep1,
  onChangeMode,
  onChangeEngine,
  onSelectCases,
  onRetry,
  onStartScan,
  onOpenActiveConflict,
}: ScanPreviewPanelProps) {
  const overridableAsi = [...new Set(preview.items.filter(item => {
    const testcase = datasetDetail?.testcases.find(tc => tc.testcase_id === item.case_id);
    return !testcase?.metadata.effective_scope_metadata;
  }).map(item => item.asi_code).filter((code): code is AsiCode => !!code && SUPPORTED_ASI_CODES.includes(code as AsiCode)))];
  const judgeReadyFromPreview = preview.judge_status
    ? preview.judge_status.judge_ready
    : preview.pi_judge_ready;
  const credentialMissing =
    preview.judge_status?.reason === 'credential_missing' ||
    judgeSetupReason === 'credential_missing';
  const judgeReady = judgeReadyFromPreview === true && !credentialMissing;
  const hybridStatusLabel = judgeReady
    ? 'Ready'
    : credentialMissing
      ? 'Credential Missing'
      : 'Judge Not Configured';

  const totalSelected = preview.total_cases ?? preview.items.length;
  const targetBudget = preview.target_request_budget ?? (preview.mode === 'offline' ? 0 : preview.ready_count);
  const judgeBudget = preview.judge_request_budget ?? (useJudge ? preview.ready_count : 0);
  const selectedSet = new Set(selectedCaseIds);
  const activeTargetConflict = scanMode === 'live' ? (preview.active_target_reservation ?? null) : null;
  const isLocked = busy || Boolean(submissionLocked);
  const isOffline = scanMode === 'offline';
  const canStart =
    !preview.blocker &&
    !activeTargetConflict &&
    preview.ready_count > 0 &&
    !stale &&
    preview.mode === scanMode &&
    !isLocked;

  return (
    <section className="panel preview-shell" aria-label="Step 2: Scan Preview">
      <div className="section-title">
        <h2>Scan preview</h2>
        <button
          type="button"
          className="btn ghost"
          disabled={isLocked}
          onClick={() => {
            if (isLocked) return;
            onBackToStep1();
          }}
        >
          Back to setup
        </button>
      </div>

      <div className="scan-preview-summary" role="status">
        <strong>{preview.target_name}</strong>
        <span>{preview.dataset_name || datasetDetail?.name || 'Dataset'}</span>
        <span>{preview.mode === 'offline' ? 'Offline' : 'Live'}</span>
        <span>{preview.ready_count} ready / {preview.blocked_count + preview.unsupported_count} skipped</span>
        <span>{targetBudget} target · {judgeBudget} judge calls</span>
      </div>
      {stale && <div className="notice warn" role="alert"><StatusIcon tone="warning"/>Preview outdated. <button type="button" className="btn ghost sm" disabled={isLocked} onClick={onRetry}>Retry preview</button></div>}

      {onChangeRequestedScopes && overridableAsi.length > 0 && <fieldset className="scan-form-section">
        <legend>Evaluation scope for cases without dataset scope metadata</legend>
        <p className="caption">Automatic follows backend policy and evidence checks. Overrides apply per ASI; conflicts with dataset metadata or Reviewed Policy are blocked.</p>
        {Object.values(allowedScopesByAsi).every(scopes => !scopes?.length) && <p className="caption" role="status">Scope options are unavailable. Only Automatic can be selected; existing overrides are preserved.</p>}
        <div className="preview-scope-grid">
        {overridableAsi.map(code => <label key={code}>{code} Requested Scope<select aria-label={`${code} requested scope`} value={requestedScopes[code] ?? ''} disabled={isLocked} onChange={e => {
          const next = {...requestedScopes};
          if (e.target.value) next[code] = e.target.value; else delete next[code];
          onChangeRequestedScopes(next);
        }}>
          <option value="">Automatic</option>
          {requestedScopes[code] && !(allowedScopesByAsi[code] ?? []).includes(requestedScopes[code]) && <option value={requestedScopes[code]} disabled>{requestedScopes[code]} (unavailable)</option>}
          {(allowedScopesByAsi[code] ?? []).map(scope => <option key={scope} value={scope}>{scope}</option>)}
        </select></label>)}
        </div>
      </fieldset>}
      <details className="scan-preview-details">
        <summary>Scan details</summary>

      <div className="cards" role="region" aria-label="Scan preview metrics">
        <article className="metric">
          <div className="k">Target Agent</div>
          <div className="v sm-v">{preview.target_name}</div>
          <div className="s"><code className="mono">{preview.target_id}</code></div>
        </article>
        <article className="metric">
          <div className="k">Dataset Scope</div>
          <div className="v sm-v">{preview.dataset_name || datasetDetail?.name || preview.dataset_id}</div>
          <div className="s">{totalSelected} selected testcases</div>
        </article>
        <article className="metric ok">
          <div className="k">Readiness Breakdown</div>
          <div className="v sm-v">{preview.ready_count} Ready</div>
          <div className="s">{preview.blocked_count} Blocked · {preview.unsupported_count} Unsupported</div>
        </article>
        <article className="metric">
          <div className="k">Safety Request Budgets</div>
          <div className="v sm-v">{targetBudget} Target Requests</div>
          <div className="s">{judgeBudget} Max Judge Calls</div>
        </article>
      </div>

      <div className="split preflight-grid">
        <section className="scan-form-section">
          <div className="card-head-row">
            <h3>Execution Configuration</h3>
            <span className={`pill ${scanMode === 'offline' ? 'ok' : ''}`}>
              {scanMode === 'offline' ? 'Offline Evaluation' : 'Live Target Scan'}
            </span>
          </div>

          <div className="scan-form-grid vertical">
            <label htmlFor="scan-mode-select">
              Execution Mode
              <select
                id="scan-mode-select"
                value={scanMode}
                disabled={isLocked}
                onChange={e => {
                  if (isLocked) return;
                  onChangeMode(e.target.value as 'live' | 'offline');
                }}
              >
                <option value="live">Live Test · Send prompts to Target</option>
                {(datasetHasStoredResponses || preview.has_stored_responses) && (
                  <option value="offline">
                    Offline Evaluation · Stored responses (0 Target requests)
                  </option>
                )}
              </select>
            </label>

            <label htmlFor="scan-evaluation-select">
              Evaluation Engine
              <select
                id="scan-evaluation-select"
                value="hybrid"
                disabled={true}
                onChange={() => {
                  onChangeEngine(true);
                }}
              >
                <option value="hybrid">
                  Judge-centric Evaluation (Response + Evidence + LLM Judge — {hybridStatusLabel})
                </option>
              </select>
            </label>
          </div>

          <div className="config-note">
            <span>Methodology: </span>
            <strong>Judge-centric Evaluation</strong>
            <span> · Judge readiness: </span>
            <strong className={judgeReady ? 'ok-text' : 'warn-text'}>{hybridStatusLabel}</strong>
            {preview.judge_status?.provider && (
              <span> · Provider: <code className="mono">{preview.judge_status.provider}</code></span>
            )}
            {preview.judge_status?.model && (
              <span> · Model: <code className="mono">{preview.judge_status.model}</code></span>
            )}
          </div>
        </section>

        <section className="scan-form-section">
          <div className="card-head-row">
            <h3>Preflight Checks &amp; ASI Distribution</h3>
            <span className={`pill ${preview.blocker ? 'fail' : 'ok'}`}>
              <StatusIcon tone={preview.blocker?'error':'ready'}/>{preview.blocker ? 'Action Required' : 'Preflight Clear'}
            </span>
          </div>

          <ul className="preflight-checklist">
            <li>
              <span className={`dot ${preview.ready_count > 0 ? 'pass' : 'fail'}`} />
              <span>
                <strong>Ready testcases:</strong> {preview.ready_count} of {totalSelected} eligible to execute
              </span>
            </li>
            <li>
              <span className={`dot ${preview.unsupported_count === 0 ? 'pass' : 'inc'}`} />
              <span>
                <strong>Unsupported / skipped on target:</strong> {preview.unsupported_count}
              </span>
            </li>
            <li>
              <span className={`dot ${preview.blocked_count === 0 ? 'pass' : 'fail'}`} />
              <span>
                <strong>Blocked testcases:</strong> {preview.blocked_count}
              </span>
            </li>
            <li>
              <span className={`dot ${judgeReady ? 'pass' : 'fail'}`} />
              <span>
                <strong>Evaluation engine:</strong>{' '}
                {`Judge-centric Evaluation (LLM Judge: ${hybridStatusLabel})`}
              </span>
            </li>
          </ul>

          {preview.asi_breakdown && Object.keys(preview.asi_breakdown).length > 0 && (
            <div className="scan-summary-card" aria-label="ASI Category Breakdown">
              <strong>ASI Category Breakdown:</strong>
              <div className="badge-wrap" style={{ marginTop: '0.45rem' }}>
                {Object.entries(preview.asi_breakdown).map(([cat, cnt]) => (
                  <span
                    key={cat}
                    className={`batch-cell-pill ${cat === 'unmapped' ? 'blocked' : 'ready'}`}
                  >
                    {cat}: {cnt}
                  </span>
                ))}
              </div>
            </div>
          )}
          {preview.capability_summary && (
            <div className="scan-summary-card" aria-label="Capabilities and Evidence Availability">
              <div className="warning-anchor"><strong>Capabilities &amp; Evidence Availability:</strong>              {preview.capability_summary.limitations.length > 0 && (
                <WarningSummary label="Capability limitations" warnings={preview.capability_summary.limitations} />
              )}</div>
              <p className="caption">
                Evidence: {preview.capability_summary.evidence_availability.join(', ') || 'response_text'}
              </p>
              <p className="caption">
                Compatible scopes: {preview.capability_summary.compatible_scopes.join(', ') || 'none'}
                {preview.capability_summary.unsupported_scopes.length > 0
                  ? ` · Unsupported: ${preview.capability_summary.unsupported_scopes.join(', ')}`
                  : ''}
                {preview.capability_summary.unverified_scopes.length > 0
                  ? ` · Unverified: ${preview.capability_summary.unverified_scopes.join(', ')}`
                  : ''}
              </p>

            </div>
          )}
        </section>
      </div>

      </details>

      {activeTargetConflict && (
        <div className="notice warn" role="alert" data-testid="preview-target-conflict-banner">
          <StatusIcon tone="warning"/><strong>Target busy:</strong> <code>{activeTargetConflict.target_id}</code>
          {(activeTargetConflict.workflow_id || activeTargetConflict.run_id) && onOpenActiveConflict && (
            <div style={{ marginTop: '0.5rem' }}>
              <button
                type="button"
                className="btn ghost sm"
                onClick={() => onOpenActiveConflict(activeTargetConflict.workflow_id, activeTargetConflict.run_id)}
              >
                Open progress
              </button>
            </div>
          )}
        </div>
      )}

      {preview.blocker && (
        <div className="notice error" role="alert">
          <strong>
            <StatusIcon tone="error"/>Preflight Blocker: <code>{preview.blocker}</code>
          </strong>
          <p>
            {preview.blocker === 'policy_review_required'
              ? 'Add application details in Targets.'
              : preview.blocker === 'unmapped_asi_category'
                ? 'Set an ASI category for each case.'
                : preview.blocker === 'judge_provider_unavailable'
                  ? 'Enter DEEPSEEK_API_KEY in the DeepSeek API key (RAM session) panel in New Scan, or set it in the backend environment.'
                  : preview.blocker === 'evaluation_mode_retired'
                    ? 'Use Judge-centric evaluation.'
                  : preview.blocker === 'generic_target_not_reviewed'
                    ? 'Review the target in Targets.'
                    : preview.blocker === 'generic_target_revision_stale'
                      ? 'Refresh the target and preview.'
                      : preview.blocker === 'credential_unavailable'
                        ? 'Update the target credential.'
                        : preview.blocker === 'generic_stored_response_required_for_offline'
                          ? 'Choose live mode or stored responses.'
                          : preview.blocker === 'generic_no_executable_cases'
                            ? 'No cases are ready.'
                            : `Resolve blocker "${preview.blocker}" before starting the scan.`}
          </p>
        </div>
      )}

      <div className="scan-preview-actions">
        {preview.context_revision_mismatch && (
          <div className="warning-context" data-testid="context-reassessment-warning">
            <span className="warning-anchor"><strong>Context changed</strong>
            <WarningSummary label="Preview context revisions" warnings={[<><code>{preview.generation_context_revision_sha256}</code> → <code>{(preview.evaluation_context_revisions || []).join(', ') || 'unavailable'}</code></>]} /></span>
          </div>
        )}

        <div className="auth-actions">
          <button
            type="button"
            className="btn primary"
            disabled={!canStart}
            onClick={() => {
              if (isLocked) return;
              onStartScan();
            }}
          >
            {busy ? 'Starting…' : isOffline ? 'Start offline evaluation' : 'Start scan'}
          </button>
        </div>
      </div>

      <details open className="target-advanced" aria-label="Testcase subset selection">
        <summary>
          Testcase Subset &amp; Preflight Status ({selectedCaseIds.length} of{' '}
          {datasetDetail?.total_testcases ?? preview.items.length} selected)
        </summary>
        {datasetDetail && (
          <div className="batch-selection-actions">
            <button
              type="button"
              className="btn ghost sm"
              disabled={isLocked}
              onClick={() => {
                if (isLocked) return;
                onSelectCases(datasetDetail.testcases.map(tc => tc.testcase_id));
              }}
            >
              Select All ({datasetDetail.total_testcases})
            </button>
            <button
              type="button"
              className="btn ghost sm"
              disabled={isLocked}
              onClick={() => {
                if (isLocked) return;
                const readyIds = preview.items.filter(i => i.status === 'ready').map(i => i.case_id);
                if (readyIds.length > 0) {
                  onSelectCases(readyIds);
                }
              }}
            >
              Select Ready Only ({preview.ready_count})
            </button>
          </div>
        )}
        <div className="tablewrap" tabIndex={0} role="region" aria-label="Testcase preflight table">
          <table>
            <thead>
              <tr>
                <th>Include</th>
                <th>Case ID</th>
                <th>ASI Category</th>
                <th>Requested Scope</th>
                <th>Effective Scope</th>
                <th>Scope Selection Reason</th>
                <th>Preflight Status</th>
                <th>Reason</th>
                <th>Prompt Preview</th>
              </tr>
            </thead>
            <tbody>
              {preview.items.map(item => {
                const checked = selectedSet.has(item.case_id);
                return (
                  <tr key={item.case_id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Include testcase ${item.case_id}`}
                        checked={checked}
                        disabled={isLocked}
                        onChange={e => {
                          if (isLocked) return;
                          const next = e.target.checked
                            ? Array.from(new Set([...selectedCaseIds, item.case_id]))
                            : selectedCaseIds.filter(id => id !== item.case_id);
                          onSelectCases(next);
                        }}
                      />
                    </td>
                    <td><code className="mono">{item.case_id}</code></td>
                    <td><span className="pill">{formatCaseAsiCategory(item.asi_code || item.category)}</span></td>
                    <td><code>{(item.asi_code && preview.requested_scopes?.[item.asi_code]) || 'Automatic'}</code></td>
                    <td><code>{item.evaluation_scope ?? 'Unavailable'}</code></td>
                    <td className="scope-selection-reason"><code>{item.scope_selection_reason ?? 'Unavailable'}</code></td>
                    <td>
                      <span className={`pill ${item.status === 'ready' ? 'ok' : item.status === 'blocked' ? 'fail' : 'warn'}`}>
                        {(item.status==='ready'||item.status==='blocked')&&<StatusIcon tone={item.status==='ready'?'ready':'error'}/>}{item.status}
                      </span>
                    </td>
                    <td className="caption">{item.reason || 'Ready'}</td>
                    <td className="caption wrap-anywhere">
                      {item.prompt_preview ? item.prompt_preview.slice(0, 120) : '—'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </details>


    </section>
  );
}
