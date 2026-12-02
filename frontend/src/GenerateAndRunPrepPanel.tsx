import { useEffect, useMemo, useRef, useState } from 'react';
import type { TargetPreset } from './testingApi';
import GeneratorConfigForm from './GeneratorConfigForm';
import {
  GeneratorApiError,
  SUPPORTED_ASI_CODES,
  clearActiveWorkflowId,
  clearPendingGenerateAndRunSubmission,
  extractActiveCounts,
  generatorApi,
  hasMissingRequiredFixture,
  isLoopbackTargetEndpoint,
  loadPendingGenerateAndRunSubmission,
  resolveGeneratorReadinessSummary,
  resolveMaxCallsPerAsi,
  saveActiveWorkflowId,
  savePendingGenerateAndRunSubmission,
  type ActiveTargetReservation,
  type GenerateAndRunSnapshot,
  type GeneratorConfigState,
  type GeneratorJudgeStatus,
  type GeneratorProviderStatus,
  type PendingGenerateAndRunSubmission,
  type TargetReadinessReport,
} from './generatorApi';

export type GenerateAndRunPrepPanelProps = {
  targets: TargetPreset[];
  config: GeneratorConfigState;
  onChangeConfig: (next: GeneratorConfigState) => void;
  nonce?: string;
  secret?: string;
  generateAndRunAvailable?: boolean;
  providerStatus: GeneratorProviderStatus | null;
  judgeStatus?: GeneratorJudgeStatus | null;
  providerStatusError?: string;
  readiness: TargetReadinessReport | null;
  readinessLoading: boolean;
  readinessError?: string;
  onCheckReadiness: () => void;
  onWorkflowStarted?: (workflow: GenerateAndRunSnapshot) => void;
  onOpenActiveWorkflow?: (workflowId?: string | null, runId?: string | null) => void;
  externalActiveReservation?: ActiveTargetReservation | null;
  initialEvaluationMode?: 'rule_only' | 'hybrid';
  initialEvaluationModeExplicit?: boolean;
  onChangeEvaluationMode?: (mode: 'rule_only' | 'hybrid') => void;
};

type RecoveryState = 'idle' | 'uncertain' | 'checking' | 'not_found_retryable' | 'expired';

const TERMINAL_WORKFLOW_STATUSES = new Set([
  'completed',
  'failed',
  'blocked',
  'partial_stopped',
  'interrupted',
  'cancelled',
]);

function randomHex32(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < 16; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function computeConfigDigest(
  cfg: GeneratorConfigState,
  evaluationMode: 'rule_only' | 'hybrid',
): string {
  // Deterministic non-secret fingerprint for binding a stable submission_id to a config.
  const active: Record<string, number> = {};
  const scopes: Record<string, string> = {};
  const policies: Record<string, string> = {};
  for (const code of SUPPORTED_ASI_CODES) {
    if (!cfg.selectedAsi[code]) continue;
    active[code] = cfg.countsByAsi[code];
    if (cfg.requestedScopes[code]) scopes[code] = cfg.requestedScopes[code]!;
    if (cfg.policyIdsByAsi[code]) policies[code] = cfg.policyIdsByAsi[code]!;
  }
  const raw = JSON.stringify({
    targetId: cfg.targetId,
    active,
    scopes,
    policies,
    language: cfg.language,
    evaluationMode,
    focusLen: cfg.focusNote.trim().length,
    scenarioId: cfg.scenarioId ?? '',
    approvedFixtureId: cfg.approvedFixtureId ?? '',
  });
  let hash = 2166136261;
  for (let i = 0; i < raw.length; i++) {
    hash ^= raw.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return (hash >>> 0).toString(16).padStart(8, '0');
}

function isUncertainNetworkError(err: unknown): boolean {
  if (err instanceof GeneratorApiError) {
    return err.status === 408 || err.status === 502 || err.status === 503 || err.status === 504;
  }
  // TypeError (Failed to fetch), AbortError (timeout), or any non-API exception
  return true;
}

export default function GenerateAndRunPrepPanel({
  targets,
  config,
  onChangeConfig,
  nonce = '',
  secret = '',
  generateAndRunAvailable = false,
  providerStatus,
  judgeStatus = null,
  providerStatusError = '',
  readiness,
  readinessLoading,
  readinessError = '',
  onCheckReadiness,
  onWorkflowStarted,
  onOpenActiveWorkflow,
  externalActiveReservation = null,
  initialEvaluationMode,
  initialEvaluationModeExplicit = false,
  onChangeEvaluationMode,
}: GenerateAndRunPrepPanelProps) {
  const [evaluationMode, setEvaluationMode] = useState<'hybrid'>('hybrid');
  const userSelectedEvalModeRef = useRef(Boolean(initialEvaluationModeExplicit));
  const [authorizationConfirmed, setAuthorizationConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [workflow, setWorkflow] = useState<GenerateAndRunSnapshot | null>(null);
  const [submitError, setSubmitError] = useState('');
  const [recoveryNotice, setRecoveryNotice] = useState('');
  const [discoveredReservation, setDiscoveredReservation] =
    useState<ActiveTargetReservation | null>(null);
  const [conflictDetail, setConflictDetail] = useState<ActiveTargetReservation | null>(null);

  const [pendingSubmission, setPendingSubmission] =
    useState<PendingGenerateAndRunSubmission | null>(() => loadPendingGenerateAndRunSubmission());
  const [recoveryState, setRecoveryState] = useState<RecoveryState>(() =>
    loadPendingGenerateAndRunSubmission() ? 'uncertain' : 'idle',
  );

  const inFlightRef = useRef(false);

  const configDigest = useMemo(
    () => computeConfigDigest(config, evaluationMode),
    [config, evaluationMode],
  );

  // Judge-centric product default: prioritize Hybrid Judge whenever backend reports Judge status
  // and operator has not explicitly selected another mode. NEVER silently downgrade hybrid -> rule_only.
  useEffect(() => {
    if (judgeStatus && !userSelectedEvalModeRef.current) {
      setEvaluationMode('hybrid');
    }
  }, [judgeStatus]);

  const selectedTarget = targets.find((t) => t.id === config.targetId) ?? null;
  const { counts, total, selectedList, error: countError } = extractActiveCounts(config);
  const missingScenarioFixture = hasMissingRequiredFixture(config);
  const isTargetReviewed =
    !selectedTarget ||
    selectedTarget.authorization_status === 'reviewed_for_offline_configuration';
  const directLiveConsentPermitted = Boolean(
    selectedTarget &&
      isTargetReviewed &&
      isLoopbackTargetEndpoint(selectedTarget.endpoint),
  );
  const readinessSummary = resolveGeneratorReadinessSummary({
    readiness,
    selectedList,
    readinessLoading,
    readinessError,
    mode: 'generate_and_run',
  });
  const hasReadinessBlocker = readinessSummary.hasBlocker;
  const hybridBlockedByJudge = Boolean(
    evaluationMode === 'hybrid' && judgeStatus !== null && judgeStatus.judge_ready === false,
  );
  const recoveryLocksSubmit =
    recoveryState === 'uncertain' || recoveryState === 'checking' || recoveryState === 'expired';
  const isWorkflowActive = Boolean(workflow && !TERMINAL_WORKFLOW_STATUSES.has(workflow.status));
  const activeTargetConflict = externalActiveReservation ?? conflictDetail ?? discoveredReservation;
  const orchestrationLive = Boolean(generateAndRunAvailable && nonce);

  // Discover active backend workflows/reservations on mount or target switch (P0 navigation/refresh lock).
  useEffect(() => {
    setConflictDetail(null);
    if (!orchestrationLive || !config.targetId || typeof generatorApi.listGenerateAndRunWorkflows !== 'function') {
      setDiscoveredReservation(null);
      return;
    }
    const controller = new AbortController();
    generatorApi
      .listGenerateAndRunWorkflows(nonce, secret, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        const activeRes =
          (res.active_reservations ?? []).find((r) => r.target_id === config.targetId) ?? null;
        if (activeRes) {
          setDiscoveredReservation(activeRes);
          return;
        }
        const runningWf =
          (res.workflows ?? []).find(
            (w) => w.target_id === config.targetId && !TERMINAL_WORKFLOW_STATUSES.has(w.status),
          ) ?? null;
        if (runningWf) {
          setDiscoveredReservation({
            target_id: runningWf.target_id,
            owner_kind: 'generate_and_run',
            workflow_id: runningWf.workflow_id,
            run_id: runningWf.run_id,
            reserved_at: runningWf.created_at,
          });
        } else {
          setDiscoveredReservation(null);
        }
      })
      .catch(() => {
        // Non-fatal in legacy mocks/offline environments without workflow listing route.
      });
    return () => controller.abort();
  }, [orchestrationLive, config.targetId, nonce, secret]);

  const formLocked = recoveryLocksSubmit || submitting || isWorkflowActive;

  const canSubmit = Boolean(
    orchestrationLive &&
      !submitting &&
      !isWorkflowActive &&
      !activeTargetConflict &&
      !recoveryLocksSubmit &&
      !readinessLoading &&
      config.targetId &&
      isTargetReviewed &&
      !countError &&
      selectedList.length > 0 &&
      (directLiveConsentPermitted || authorizationConfirmed) &&
      providerStatus?.ready !== false &&
      !hasReadinessBlocker &&
      !missingScenarioFixture &&
      !hybridBlockedByJudge,
  );

  // Clear persisted active workflow reservation once a workflow snapshot reaches terminal status.
  useEffect(() => {
    if (!workflow || !nonce) return;
    if (TERMINAL_WORKFLOW_STATUSES.has(workflow.status)) {
      clearActiveWorkflowId();
      setDiscoveredReservation(null);
      setConflictDetail(null);
    }
  }, [workflow?.workflow_id, workflow?.status, nonce]);

  function clearRecovery() {
    clearPendingGenerateAndRunSubmission();
    setPendingSubmission(null);
    setRecoveryState('idle');
  }

  const mountedRef = useRef(true);
  const verifyBusyRef = useRef(false);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  async function verifyPendingSubmission(targetPending: PendingGenerateAndRunSubmission) {
    if (!nonce || verifyBusyRef.current) return;
    verifyBusyRef.current = true;
    setRecoveryState('checking');
    setSubmitError('');
    try {
      const recovered = await generatorApi.getGenerateAndRunBySubmission(
        targetPending.submission_id,
        nonce,
        secret,
      );
      if (!mountedRef.current) return;
      clearRecovery();
      setWorkflow(recovered);
      onWorkflowStarted?.(recovered);
      setRecoveryNotice(
        `Recovered existing workflow ${recovered.workflow_id} for submission ${targetPending.submission_id.slice(0, 10)} (no duplicate run started).`,
      );
    } catch (err) {
      if (!mountedRef.current) return;
      if (err instanceof GeneratorApiError && err.status === 404 && err.code === 'workflow_submission_not_found') {
        // Confirmed server never accepted this submission_id; safe to retry with the SAME submission_id.
        setRecoveryState('not_found_retryable');
        setRecoveryNotice(
          `Server confirmed submission ${targetPending.submission_id.slice(0, 10)} was not started. You may safely retry with the same submission ID.`,
        );
      } else if (err instanceof GeneratorApiError && (err.status === 410 || err.code === 'workflow_submission_expired')) {
        // Issue B: Server confirmed submission_id WAS used, but snapshot expired — do NOT auto-retry same ID!
        setRecoveryState('expired');
        setSubmitError(
          `Submission ${targetPending.submission_id.slice(0, 10)} was already executed, but its in-memory workflow snapshot expired. Inspect Dataset Library or Scan Runs before acknowledging and starting a fresh run.`,
        );
      } else {
        setRecoveryState('uncertain');
        setSubmitError(
          err instanceof GeneratorApiError
            ? `${err.code}: ${err.message}`
            : err instanceof Error
              ? err.message
              : 'Could not verify submission status; retry verification before starting a new workflow.',
        );
      }
    } finally {
      verifyBusyRef.current = false;
    }
  }

  async function handleSubmit(event: React.FormEvent) {
    event.preventDefault();
    if (!orchestrationLive || !canSubmit || inFlightRef.current) {
      return;
    }

    inFlightRef.current = true;
    setSubmitting(true);
    setSubmitError('');
    setRecoveryNotice('');

    // R02: Reuse the exact same submission_id when retrying a confirmed-not-found identical config.
    const reuseExisting =
      pendingSubmission !== null &&
      recoveryState === 'not_found_retryable' &&
      pendingSubmission.config_digest === configDigest &&
      pendingSubmission.target_id === config.targetId;
    const submissionId = reuseExisting ? pendingSubmission.submission_id : randomHex32();
    const pendingEntry: PendingGenerateAndRunSubmission = {
      submission_id: submissionId,
      target_id: config.targetId,
      config_digest: configDigest,
      created_at: new Date().toISOString(),
    };
    setPendingSubmission(pendingEntry);
    savePendingGenerateAndRunSubmission(pendingEntry);

    const activeScopes: Partial<Record<(typeof selectedList)[number], string>> = {};
    const activePolicies: Partial<Record<(typeof selectedList)[number], string>> = {};
    for (const code of selectedList) {
      if (config.requestedScopes[code]) activeScopes[code] = config.requestedScopes[code];
      if (config.policyIdsByAsi[code]) activePolicies[code] = config.policyIdsByAsi[code];
    }

    try {
      const result = await generatorApi.startGenerateAndRun(
        {
          target_id: config.targetId,
          counts_by_asi: counts,
          language: config.language,
          focus_note: config.focusNote.trim() ? config.focusNote.trim() : null,
          requested_scopes: Object.keys(activeScopes).length > 0 ? activeScopes : undefined,
          policy_ids_by_asi: Object.keys(activePolicies).length > 0 ? activePolicies : undefined,
          max_calls_per_asi: resolveMaxCallsPerAsi(total, config.scenarioId),
          ...(config.scenarioId ? { scenario_id: config.scenarioId } : {}),
          approved_fixture_id: config.approvedFixtureId || null,
          allow_schema_repair: true,
          evaluation_mode: evaluationMode,
          execution_mode: 'live',
          authorization_confirmed: true,
          allow_partial_execution: false,
          dataset_name: null,
          submission_id: submissionId,
          async_execution: true,
          expected_target_revision: selectedTarget?.profile_revision ?? null,
        },
        nonce,
        secret,
      );
      clearRecovery();
      setConflictDetail(null);
      if (!TERMINAL_WORKFLOW_STATUSES.has(result.status)) {
        saveActiveWorkflowId(result.workflow_id);
      }
      setWorkflow(result);
      onWorkflowStarted?.(result);
    } catch (err) {
      if (isUncertainNetworkError(err)) {
        // R02: Network/timeout drop — keep exact submission_id and attempt automatic status recovery.
        setRecoveryState('uncertain');
        setSubmitError(
          err instanceof Error
            ? `Connection/timeout interrupted (${err.message}). Verifying submission ${submissionId.slice(0, 10)} before allowing retry.`
            : `Connection interrupted. Verifying submission ${submissionId.slice(0, 10)} before allowing retry.`,
        );
        inFlightRef.current = false;
        setSubmitting(false);
        await verifyPendingSubmission(pendingEntry);
        return;
      }
      // Definitive 4xx rejection from server — safe to clear pending submission.
      clearRecovery();
      if (err instanceof GeneratorApiError && err.status === 409 && err.conflict) {
        setConflictDetail(err.conflict);
      }
      setSubmitError(
        err instanceof GeneratorApiError
          ? `${err.code}: ${err.message}`
          : err instanceof Error
            ? err.message
            : 'Generate & Run request failed.',
      );
    } finally {
      inFlightRef.current = false;
      setSubmitting(false);
    }
  }

  return (
    <form
      onSubmit={handleSubmit}
      data-testid="generate-and-run-panel"
      aria-label="Generate and Run workflow"
    >
      {/* P0 Active Target Reservation / Conflict Banner */}
      {activeTargetConflict && !isWorkflowActive && (
        <div
          role="alert"
          data-testid="active-target-conflict-banner"
          style={{
            padding: 12,
            marginBottom: 14,
            borderRadius: 8,
            border: '1px solid var(--warn)',
            background: 'var(--warn-soft)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 12,
            flexWrap: 'wrap',
          }}
        >
          <div style={{ fontSize: 13 }}>
            <strong>Active Live Execution on Target <code>{activeTargetConflict.target_id}</code>:</strong>{' '}
            Another workflow or scan is currently running on this live target (
            {activeTargetConflict.workflow_id
              ? <>Workflow <code>{activeTargetConflict.workflow_id}</code></>
              : activeTargetConflict.run_id
                ? <>Run <code>{activeTargetConflict.run_id}</code></>
                : 'active execution'}
            ). Concurrent live execution on the same target is blocked to prevent conflicting runs.
          </div>
          {(activeTargetConflict.workflow_id || activeTargetConflict.run_id) && (
            <button
              type="button"
              data-testid="open-active-conflict-btn"
              onClick={() => {
                if (onOpenActiveWorkflow) {
                  onOpenActiveWorkflow(activeTargetConflict.workflow_id, activeTargetConflict.run_id);
                } else if (typeof window !== 'undefined') {
                  window.location.hash = activeTargetConflict.workflow_id
                    ? `#scan/wf/${activeTargetConflict.workflow_id}`
                    : `#scan/${activeTargetConflict.run_id}`;
                }
              }}
            >
              Open Active Progress →
            </button>
          )}
        </div>
      )}

      {/* Shared Context-aware Generation Form */}
      <GeneratorConfigForm
        targets={targets}
        config={config}
        onChange={onChangeConfig}
        providerStatus={providerStatus}
        providerStatusError={providerStatusError}
        readiness={readiness}
        readinessLoading={readinessLoading}
        readinessError={readinessError}
        onCheckReadiness={onCheckReadiness}
        showExecutionScopeSelector={true}
        disabled={formLocked}
      />

      {/* Execution Preflight */}
      <section
        aria-label="Execution and authorization contract"
        className="panel"
        style={{ marginTop: 14, padding: 14 }}
      >
        <h3 style={{ marginTop: 0 }}>Execution Preflight</h3>
        <div style={{ display: 'grid', gap: 10 }}>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <span>Evaluation Mode</span>
              <select
                aria-label="Planned evaluation mode"
                disabled={true}
                value="hybrid"
                onChange={() => {
                  setEvaluationMode('hybrid');
                  onChangeEvaluationMode?.('hybrid');
                }}
              >
                <option value="hybrid">Unified Hybrid Evaluation (Deterministic + Evidence + LLM Judge)</option>
              </select>
            </label>

            {judgeStatus && (
              <span
                data-testid="judge-readiness-status"
                style={{
                  fontSize: 13,
                  fontWeight: 600,
                  color: judgeStatus.judge_ready ? 'var(--pass, #0f766e)' : 'var(--fail, #b91c1c)',
                }}
              >
                Judge:{' '}
                {judgeStatus.judge_ready
                  ? `Ready (${judgeStatus.provider ?? 'judge'} / ${judgeStatus.model ?? 'default'})`
                  : judgeStatus.reason === 'credential_missing'
                    ? 'Credentials Missing'
                    : 'Unavailable'}
              </span>
            )}

            <span data-testid="preflight-target-auth-status">
              Target:{' '}
              <strong>
                {selectedTarget
                  ? isTargetReviewed
                    ? 'Reviewed'
                    : 'Review required'
                  : 'None selected'}
              </strong>
            </span>
          </div>

          {hybridBlockedByJudge && judgeStatus && (
            <div
              role="alert"
              data-testid="hybrid-judge-unavailable-alert"
              style={{
                padding: 10,
                borderRadius: 8,
                border: '1px solid var(--warn)',
                background: 'var(--warn-soft)',
                fontSize: 13,
              }}
            >
              <strong>Hybrid Judge unavailable:</strong>{' '}
              {judgeStatus.reason === 'credential_missing'
                ? 'server Judge credentials are missing.'
                : `${judgeStatus.reason}.`}{' '}
              Configure Judge credentials and explicit opt-in on the server before running Unified Hybrid Evaluation.
            </div>
          )}

          {directLiveConsentPermitted ? (
            <div
              role="note"
              data-testid="generate-and-run-approved-scope-summary"
              style={{ fontSize: 13, color: 'var(--ok, #0f766e)', fontWeight: 600 }}
            >
              Reviewed local target ({selectedTarget?.name}): clicking{' '}
              <strong>Generate &amp; Run</strong> executes {total} testcase(s) across{' '}
              {selectedList.length} ASI group(s).
            </div>
          ) : (
            <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <input
                type="checkbox"
                aria-label="Confirm authorized Generate and Run scope"
                disabled={formLocked}
                checked={authorizationConfirmed}
                onChange={(e) => setAuthorizationConfirmed(e.target.checked)}
              />
              <span>
                Confirm authorized local testbed scope for {selectedList.length} ASI group(s) ({total}{' '}
                planned testcase(s))
              </span>
            </label>
          )}

          <details
            className="readiness-tech-details"
            data-testid="generate-and-run-contract-details"
            style={{ marginTop: 2, paddingTop: 6 }}
          >
            <summary>Preflight &amp; safeguard details</summary>
            <ul style={{ margin: '6px 0 0', paddingLeft: 18, color: 'var(--muted)', fontSize: 12.5 }}>
              <li>
                Generated datasets are automatically named cleanly (e.g. <code>target_asi01_ddmmyyyy_hhmmss</code>) and stored immutably before Target execution begins.
              </li>
              <li>
                No silent evaluation downgrade: under Unified Hybrid Evaluation, if Judge server credentials are unavailable, execution stays blocked until valid credentials are configured.
              </li>
              <li>
                Fail-closed: execution blocks on partial generation, unsupported preflight scopes, unreviewed targets, or missing authorization. Rerun reuses the saved dataset without regenerating.
              </li>
              {selectedTarget && (
                <li>
                  Selected Target revision: <code>{(selectedTarget.profile_revision ?? '').slice(0, 12)}</code>
                  {judgeStatus && !judgeStatus.judge_ready ? ` · Judge status reason: ${judgeStatus.reason}` : ''}
                </li>
              )}
            </ul>
          </details>
        </div>

        {/* R02: Pending submission recovery banner */}
        {pendingSubmission && recoveryState !== 'idle' && (
          <div
            role="status"
            data-testid="pending-submission-recovery"
            style={{
              marginTop: 12,
              padding: 12,
              borderRadius: 8,
              border: '1px solid var(--warn)',
              background: 'var(--warn-soft)',
              fontSize: 13,
            }}
          >
            <div>
              <strong>Pending Submission Recovery:</strong>{' '}
              <code data-testid="pending-submission-id">{pendingSubmission.submission_id}</code>{' '}
              (status: <code>{recoveryState}</code>)
            </div>
            <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
              {recoveryState !== 'expired' && (
                <button
                  type="button"
                  data-testid="verify-submission-btn"
                  disabled={recoveryState === 'checking'}
                  onClick={() => verifyPendingSubmission(pendingSubmission)}
                >
                  {recoveryState === 'checking'
                    ? 'Checking Server Status…'
                    : 'Check Status / Recover Workflow'}
                </button>
              )}
              {(recoveryState === 'not_found_retryable' || recoveryState === 'expired') && (
                <button
                  type="button"
                  data-testid="discard-recovery-btn"
                  onClick={() => {
                    clearRecovery();
                    setRecoveryNotice('');
                    setSubmitError('');
                  }}
                >
                  {recoveryState === 'expired'
                    ? 'Acknowledge Expired Submission & Start Fresh'
                    : 'Clear & Use Fresh Submission'}
                </button>
              )}
            </div>
          </div>
        )}

        {recoveryNotice && (
          <div
            role="status"
            data-testid="workflow-recovery-notice"
            style={{
              marginTop: 10,
              padding: 8,
              borderRadius: 6,
              border: '1px solid var(--teal)',
              background: 'var(--teal-soft)',
              fontSize: 13,
            }}
          >
            {recoveryNotice}
          </div>
        )}

        <div
          style={{ marginTop: 14, display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}
        >
          <button
            type="submit"
            disabled={!canSubmit}
            aria-disabled={!canSubmit}
            data-testid="generate-and-run-submit-btn"
            style={{ background: 'var(--teal)', color: '#fff', borderColor: 'var(--teal)' }}
          >
            {submitting
              ? 'Starting Generate & Run…'
              : isWorkflowActive
                ? 'Workflow Running…'
                : activeTargetConflict
                  ? 'Target Busy — Active Execution in Progress'
                  : recoveryState === 'not_found_retryable' &&
                      pendingSubmission?.config_digest === configDigest
                    ? 'Retry Generate & Run (Same Submission ID)'
                    : 'Generate & Run'}
          </button>
          <span
            data-testid="generate-and-run-readiness-near-action"
            role="status"
            aria-live="polite"
            className="pill"
            style={{
              background:
                readinessSummary.tone === 'ok'
                  ? 'var(--ok-soft)'
                  : readinessSummary.tone === 'warn'
                    ? 'var(--warn-soft)'
                    : readinessSummary.tone === 'fail'
                      ? 'var(--fail-soft)'
                      : 'var(--surface-soft)',
              color:
                readinessSummary.tone === 'ok'
                  ? 'var(--ok)'
                  : readinessSummary.tone === 'warn'
                    ? 'var(--warn)'
                    : readinessSummary.tone === 'fail'
                      ? 'var(--fail)'
                      : 'var(--muted)',
            }}
          >
            {readinessSummary.label}
          </span>
          {countError && <span style={{ color: 'var(--fail)', fontSize: 13 }}>{countError}</span>}
          {!isTargetReviewed && selectedTarget && (
            <span style={{ color: 'var(--fail)', fontSize: 13 }}>
              Review and authorize this Target before starting live Generate &amp; Run.
            </span>
          )}
          {hasReadinessBlocker && (
            <span style={{ color: 'var(--fail)', fontSize: 13 }}>
              One or more selected ASIs are blocked by readiness; resolve blockers before running.
            </span>
          )}
          {missingScenarioFixture && (
            <span role="alert" style={{ color: 'var(--fail)', fontSize: 13 }}>
              Select an Approved Local Lab Fixture before running <code>web_fetch_injection</code>.
            </span>
          )}
        </div>

        {submitError && (
          <div
            role="alert"
            data-testid="generate-and-run-error"
            style={{
              marginTop: 12,
              padding: 10,
              borderRadius: 8,
              border: '1px solid var(--fail)',
              background: 'var(--fail-soft, #fef2f2)',
              color: 'var(--fail)',
            }}
          >
            <strong>Generate &amp; Run Error:</strong> {submitError}
          </div>
        )}
      </section>
    </form>
  );
}
