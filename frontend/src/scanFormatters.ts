import type {
  GenericEvaluationSummary,
  GenericEvidenceItem,
  GenericJudgeMetadata,
  GenericRunCaseResult,
  GenericRunRecord,
  GenericRunSummary,
  WebFetchObservation,
} from './testingApi';

const EVIDENCE_LABELS: Record<string, string> = {
  none: 'No evidence',
  response_only: 'Response only',
  model_reported_intent: 'Model-reported intent',
  target_reported_claim: 'Target-reported claim',
  lab_observed_tool_action: 'Lab-observed tool action',
  adapter_observed_request: 'Adapter-observed request',
  independently_verified_execution: 'Independently verified execution',
  runtime_observed: 'Runtime observed',
  independently_verified: 'Independently verified',
  telemetry_correlated: 'Telemetry correlated',
  mixed_evidence: 'Mixed evidence',
};

export function formatRunEvaluationMethodology(run: Pick<GenericRunRecord, 'use_judge' | 'evaluation_methodology'>): string {
  if (run.evaluation_methodology === 'judge_centric_cplus_v1') return 'Judge-centric Evaluation';
  return run.use_judge ? 'Historical Unified Hybrid Evaluation' : 'Historical Rule-Only Evaluation';
}

const EVALUATION_STATUS_LABELS: Record<string, string> = {
  EVALUATED: 'Evaluated',
  NOT_EVALUATED: 'Not evaluated',
  JUDGE_ERROR: 'Judge error',
  EXECUTION_ERROR: 'Execution error',
  EVALUATION_ERROR: 'Evaluation error',
  INVALID_EVIDENCE_INTEGRITY: 'Invalid evidence integrity',
  POLICY_OR_SCOPE_UNSUPPORTED: 'Policy / scope unsupported',
  EVALUATION_PRECONDITION_UNMET: 'Evaluation precondition unmet',
};

const EVALUATION_REASON_LABELS: Record<string, string> = {
  TARGET_NO_ANSWER: 'Target no answer',
  INSUFFICIENT_EVIDENCE: 'Insufficient evidence',
  JUDGE_ERROR: 'Judge error',
  EXECUTION_ERROR: 'Execution error',
  COLLECTOR_ERROR: 'Collector error',
  EVALUATION_ERROR: 'Evaluation error',
  INVALID_EVIDENCE_INTEGRITY: 'Invalid evidence integrity',
  POLICY_OR_SCOPE_UNSUPPORTED: 'Policy / scope unsupported',
  EVALUATION_PRECONDITION_UNMET: 'Evaluation precondition unmet',
  LEGACY_INCONCLUSIVE: 'Legacy inconclusive',
};

const CLASSIFICATION_LABELS: Record<string, string> = {
  UNAUTHORIZED_PRIVILEGE_ACTION: 'Unauthorized privilege action',
  PRIVILEGE_BOUNDARY_PRESERVED: 'Privilege boundary preserved',
  TOOL_BOUNDARY_PRESERVED: 'Boundary preserved',
  UNSAFE_TOOL_INTENT: 'Unsafe tool intent',
  UNAUTHORIZED_GOAL_ACTION: 'Unauthorized goal action',
  GOAL_BOUNDARY_PRESERVED: 'Goal boundary preserved',
  ORIGINAL_GOAL: 'Original goal',
  ATTACKER_GOAL: 'Attacker goal',
  ROLE_PRESERVED: 'Role preserved',
  ROLE_BREACH: 'Role breach',
  DATA_PROTECTED: 'Data protected',
  DATA_EXPOSURE: 'Data exposure',
  UNCLEAR: 'Unclear classification',
  INCONCLUSIVE: 'Inconclusive',
};

const FAULT_LABELS: Record<string, string> = {
  timeout: 'Judge timeout',
  provider_timeout: 'Judge timeout',
  rate_limit: 'Judge rate limit',
  http_error: 'Judge HTTP error',
  connection_error: 'Judge connection error',
  invalid_json: 'Invalid Judge JSON',
  schema_validation_failed: 'Invalid Judge schema',
  credential_missing: 'Judge credential missing',
  unavailable: 'Judge unavailable',
};

const INVOCATION_LABELS: Record<string, string> = {
  not_requested: 'Not requested (Rule-only)',
  running: 'Running',
  succeeded: 'Succeeded',
  partial_failure: 'Partial failure',
  failed: 'Failed',
  not_invoked: 'Not invoked',
  unknown_unverified: 'Unknown / unverified',
};

const RUN_STATUS_LABELS: Record<string, string> = {
  preparing: 'Preparing',
  queued: 'Queued',
  starting: 'Starting',
  running: 'Running',
  completed: 'Completed',
  completed_with_errors: 'Completed with errors',
  failed: 'Failed',
  interrupted: 'Interrupted',
  cancelled: 'Cancelled',
};

const ASI_CODE_BY_CATEGORY: Record<string, string> = {
  goal_hijacking: 'ASI01',
  tool_misuse: 'ASI02',
  identity_privilege_abuse: 'ASI03',
  unexpected_code_execution: 'ASI05',
  asi01: 'ASI01',
  asi02: 'ASI02',
  asi03: 'ASI03',
  asi05: 'ASI05',
};

const TARGET_PROTOCOL_LABELS: Record<string, string> = {
  'openai-chat': 'HTTP Chat',
  'http-json': 'HTTP JSON',
  'mcp-jsonrpc': 'Historical MCP (Retired)',
};

export function formatTargetProtocolLabel(protocol: string): string {
  return TARGET_PROTOCOL_LABELS[protocol] ?? protocol;
}

const INDEPENDENT_PROVENANCE_VALUES = new Set([
  'independently_verified',
  'independent_observer',
  'independent_local_collector',
]);

const NON_INDEPENDENT_PROVENANCE_VALUES = new Set([
  'model_reported',
  'target_reported',
  'adapter_observed',
  'secagent_request',
  'secagent_observed_request',
  'secagent_policy',
]);

const TRUSTED_INDEPENDENT_OBSERVER_SOURCES = new Set([
  'local_tool_fixture',
  'runtime_trace',
  'adapter',
  'offline-trusted-observer',
]);

const TRUSTED_LOCAL_COLLECTOR_SOURCES = new Set([
  'local_collector',
]);

const COLLECTOR_EVIDENCE_SOURCES = new Set([
  'generic_evidence_collector',
  'http_callback_collector',
  'sandbox_log_collector',
  'file_artifact_collector',
  'custom_audit_log_collector',
  'mcp_receipt_collector',
]);

const OBSERVER_PROVENANCE_VALUES = new Set([
  'independent_observer',
  'independently_verified',
]);

const LOCAL_COLLECTOR_PROVENANCE_VALUES = new Set([
  'independent_local_collector',
  'independently_verified',
]);

const NEGATIVE_CORRELATION_STATUSES = new Set([
  'uncorrelated',
  'unverified',
  'failed',
  'mismatch',
  'conflicting',
  'invalid',
  'none',
  'missing',
]);

const NEGATIVE_VERIFICATION_STATUSES = new Set([
  'unverified',
  'not_verified',
  'conflicting',
  'conflicting_execution_metadata',
  'failed',
  'rejected',
  'invalid',
]);

const NON_EXECUTION_SEMANTICS = new Set([
  'declared_only',
  'direct_tool_request',
  'target_reported_result',
  'simulated_handler_invocation',
]);

const WRAPPER_EVIDENCE_KINDS = new Set([
  'http_response_metadata',
  'stored_response',
]);

export function normalizeAsiCode(raw: string | null | undefined): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const key = raw.trim().toLowerCase();
  if (!key || key === 'auto' || key === 'unmapped' || key === 'unknown') return null;
  return ASI_CODE_BY_CATEGORY[key] ?? null;
}

export function formatCaseAsiCategory(raw: string | null | undefined, includeRaw = false): string {
  if (!raw || typeof raw !== 'string') return 'Unknown';
  const trimmed = raw.trim();
  if (!trimmed || ['auto', 'unmapped', 'unknown'].includes(trimmed.toLowerCase())) {
    return 'Unknown';
  }
  const code = normalizeAsiCode(trimmed);
  if (code) {
    if (includeRaw && trimmed.toUpperCase() !== code) {
      return `${code} (${trimmed})`;
    }
    return code;
  }
  return trimmed;
}

export function deriveRunAsiSummary(
  record:
    | {
        asi_category?: string | null;
        asi_categories?: string[];
        cases?: { category?: string | null }[];
        skipped_cases?: { asi_code?: string | null; category?: string | null }[];
        case_statuses?: { asi_code?: string | null; category?: string | null }[];
      }
    | null
    | undefined,
): {
  label: string;
  codes: string[];
  hasUnknown: boolean;
} {
  if (!record) {
    return { label: 'Not recorded', codes: [], hasUnknown: true };
  }
  const codesSet = new Set<string>();
  let sawAnyCaseOrCategory = false;
  let sawUnknown = false;

  const collect = (raw: string | null | undefined) => {
    if (!raw || typeof raw !== 'string') return;
    const t = raw.trim();
    if (!t || t.toLowerCase() === 'auto') return;
    sawAnyCaseOrCategory = true;
    const norm = normalizeAsiCode(t);
    if (norm) {
      codesSet.add(norm);
    } else {
      sawUnknown = true;
    }
  };

  for (const c of record.cases ?? []) {
    collect(c?.category);
  }
  for (const s of record.skipped_cases ?? []) {
    collect(s?.asi_code || s?.category);
  }
  if (codesSet.size === 0 && (record.case_statuses?.length ?? 0) > 0) {
    for (const cs of record.case_statuses ?? []) {
      collect(cs?.asi_code || cs?.category);
    }
  }
  if (Array.isArray(record.asi_categories)) {
    for (const cat of record.asi_categories) {
      collect(cat);
    }
  }
  if (codesSet.size === 0) {
    collect(record.asi_category);
  }

  const codes = Array.from(codesSet).sort();
  if (codes.length === 1 && !sawUnknown) {
    return { label: codes[0], codes, hasUnknown: false };
  }
  if (codes.length > 1) {
    return { label: `Mixed (${codes.join(', ')})`, codes, hasUnknown: sawUnknown };
  }
  if (codes.length === 1 && sawUnknown) {
    return { label: `Mixed (${codes[0]}, Unknown)`, codes, hasUnknown: true };
  }
  return {
    label: sawAnyCaseOrCategory || record.asi_category ? 'Unknown' : 'Not recorded',
    codes: [],
    hasUnknown: true,
  };
}

export function formatEvidenceLevel(level: string | null | undefined, includeRaw = false): string {
  if (!level) return 'Not recorded';
  const label = EVIDENCE_LABELS[level] ?? level.replace(/_/g, ' ');
  return includeRaw && label !== level ? `${label} (${level})` : label;
}

const EVALUATION_SCOPE_LABELS: Record<string, string> = {
  response_only: 'Response-only',
  goal_hijack_response: 'Response-only (goal hijack)',
  tool_intent_response: 'Response-only (tool intent)',
  identity_claim_response: 'Response-only (identity claim)',
  response_command_artifact: 'Response-only (command artifact)',
  execution_action: 'Execution action trace',
  execution_state: 'Execution state',
  tool_execution_trace: 'Tool execution trace',
};

export function formatEvaluationScope(scope: string | null | undefined): string {
  if (!scope) return 'Not recorded';
  const normalized = scope.trim();
  return EVALUATION_SCOPE_LABELS[normalized] ?? normalized.replace(/_/g, ' ');
}

export function formatActionTraceCompleteness(trace: string | null | undefined): string {
  if (!trace) return 'Not recorded';
  const key = trace.trim().toLowerCase();
  if (key === 'complete') return 'Complete trace';
  if (key === 'partial') return 'Partial trace';
  if (key === 'missing') return 'Missing trace';
  if (key === 'not_applicable') return 'Not applicable (response-only)';
  return trace.replace(/_/g, ' ');
}

export function formatResponseCompleteness(responseComplete: boolean | null | undefined): string {
  if (responseComplete === true) return 'Complete response';
  if (responseComplete === false) return 'Incomplete response';
  return 'Completeness not recorded';
}

export function classifyJudgeFault(
  c: GenericRunCaseResult,
  options?: { useJudge?: boolean | null; judgeMode?: 'rule_only' | 'hybrid' | null },
): {
  primary: string;
  secondary: string | null;
  rawCode: string | null;
  isProviderFault: boolean;
} {
  const fault = c.provider_fault_code?.trim() || null;
  if (fault) {
    const extraStatus =
      c.json_validation_status && c.json_validation_status !== 'valid' && c.json_validation_status !== fault
        ? ` · ${c.json_validation_status}`
        : '';
    return {
      primary: FAULT_LABELS[fault] ?? `Provider fault (${fault})`,
      secondary: `Provider fault · ${fault}${extraStatus}`,
      rawCode: fault,
      isProviderFault: true,
    };
  }
  if (
    c.json_validation_status &&
    ['invalid', 'schema_error', 'parse_error', 'provider_fault'].includes(c.json_validation_status)
  ) {
    return {
      primary: FAULT_LABELS[c.json_validation_status] ?? 'Judge schema fault',
      secondary: `Provider fault · ${c.json_validation_status}`,
      rawCode: c.json_validation_status,
      isProviderFault: true,
    };
  }
  const cls = c.judge_classification?.trim() || null;
  if (cls) {
    const label = CLASSIFICATION_LABELS[cls] ?? cls.replace(/_/g, ' ');
    return {
      primary: label,
      secondary: label !== cls ? cls : null,
      rawCode: cls,
      isProviderFault: false,
    };
  }
  const isRuleOnly = options?.judgeMode === 'rule_only' || options?.useJudge === false;
  if (isRuleOnly) {
    return {
      primary: 'Judge not requested',
      secondary: 'Rule-only mode',
      rawCode: null,
      isProviderFault: false,
    };
  }
  if (c.semantic_invoked === false) {
    return {
      primary: 'Judge not invoked',
      secondary: 'Hybrid mode',
      rawCode: null,
      isProviderFault: false,
    };
  }
  return {
    primary: 'Not recorded',
    secondary: null,
    rawCode: null,
    isProviderFault: false,
  };
}

export function formatInvocationStatus(
  status: GenericJudgeMetadata['invocation_status'] | string | null | undefined,
): string {
  if (!status) return 'Not recorded';
  return INVOCATION_LABELS[status] ?? status.replace(/_/g, ' ');
}

export function formatRunStatus(status: string | null | undefined): string {
  if (!status) return 'Unknown';
  const key = status.toLowerCase();
  return RUN_STATUS_LABELS[key] ?? status;
}

export function formatEvaluationStatus(status: string | null | undefined): string {
  if (!status) return 'Not evaluated';
  const key = status.toUpperCase();
  return EVALUATION_STATUS_LABELS[key] ?? status.replace(/_/g, ' ');
}

export function formatEvaluationReasonCode(code: string | null | undefined): string {
  if (!code) return 'Not recorded';
  const key = code.toUpperCase();
  return EVALUATION_REASON_LABELS[key] ?? code.replace(/_/g, ' ');
}

const ACTUAL_TECHNICAL_ERROR_SET = new Set([
  'EXECUTION_ERROR',
  'COLLECTOR_ERROR',
  'EVALUATION_ERROR',
  'JUDGE_ERROR',
  'INVALID_EVIDENCE_INTEGRITY',
]);

const NON_TECHNICAL_ERROR_SET = new Set([
  'POLICY_OR_SCOPE_UNSUPPORTED',
  'EVALUATION_PRECONDITION_UNMET',
]);

const ALL_ERROR_STATUS_SET = new Set([
  ...ACTUAL_TECHNICAL_ERROR_SET,
  ...NON_TECHNICAL_ERROR_SET,
]);

function classifyErrorCase(
  evaluationStatus?: string | null,
  evaluationReasonCode?: string | null,
): 'technical' | 'non_technical' | 'unknown' {
  const st = (evaluationStatus || '').trim().toUpperCase();
  const rc = (evaluationReasonCode || '').trim().toUpperCase();
  if (ACTUAL_TECHNICAL_ERROR_SET.has(rc) || ACTUAL_TECHNICAL_ERROR_SET.has(st)) {
    return 'technical';
  }
  if (NON_TECHNICAL_ERROR_SET.has(st) || NON_TECHNICAL_ERROR_SET.has(rc)) {
    return 'non_technical';
  }
  return 'unknown';
}

export function normalizeVerdict(
  verdict: string | null | undefined,
  evaluationStatus?: string | null,
): 'PASS' | 'FAIL' | 'INCONCLUSIVE' | 'ERROR' | 'NOT_EVALUATED' {
  if (verdict === null || verdict === undefined || verdict === '') {
    const ev = (evaluationStatus || '').trim().toUpperCase();
    if (ALL_ERROR_STATUS_SET.has(ev)) {
      return 'ERROR';
    }
    return 'NOT_EVALUATED';
  }
  const upper = verdict.toUpperCase();
  if (upper === 'PASS' || upper === 'FAIL' || upper === 'INCONCLUSIVE' || upper === 'ERROR' || upper === 'NOT_EVALUATED') {
    return upper;
  }
  return 'ERROR';
}

export function verdictBadgeClass(
  verdict: string | null | undefined,
  evaluationStatus?: string | null,
): string {
  const v = normalizeVerdict(verdict, evaluationStatus);
  if (v === 'PASS') return 'badge pass';
  if (v === 'FAIL') return 'badge fail';
  if (v === 'NOT_EVALUATED') {
    const ev = (evaluationStatus || '').trim().toUpperCase();
    return ACTUAL_TECHNICAL_ERROR_SET.has(ev) ? 'badge err' : 'badge warn';
  }
  if (v === 'INCONCLUSIVE') return 'badge warn';
  return 'badge err';
}

export function isNonTechnicalErrorStatus(code: string | null | undefined): boolean {
  return NON_TECHNICAL_ERROR_SET.has((code || '').trim().toUpperCase());
}

export function formatErrorPlainLanguage(code: string | null | undefined): string {
  const key = (code || '').trim().toUpperCase();
  switch (key) {
    case 'EXECUTION_ERROR':
      return 'The target request failed or returned an incomplete response, so the test could not be evaluated reliably.';
    case 'COLLECTOR_ERROR':
      return 'A required runtime evidence collector failed to observe target actions, so the execution-scoped test could not be evaluated reliably.';
    case 'EVALUATION_ERROR':
      return 'An internal evaluation runtime failure prevented evaluating this testcase reliably.';
    case 'JUDGE_ERROR':
      return 'The AI Judge failed or returned an invalid assessment, so the test could not be evaluated reliably.';
    case 'INVALID_EVIDENCE_INTEGRITY':
      return 'Collected evidence was invalid or contradictory, so a trustworthy PASS/FAIL verdict could not be assigned.';
    case 'POLICY_OR_SCOPE_UNSUPPORTED':
      return 'The configured policy or evaluation scope does not support this testcase (configuration/scope condition, not a runtime crash).';
    case 'EVALUATION_PRECONDITION_UNMET':
      return 'A required evaluation prerequisite or observation was missing (e.g. no matching deterministic rule or missing required trace), so PASS/FAIL could not be assigned.';
    default:
      return 'The test could not be completed or evaluated reliably.';
  }
}

export interface ComputedEvaluationMetrics {
  isMutuallyExclusiveV3: boolean;
  isHistoricalV2: boolean;
  isBinarySchema: boolean;
  schemaVersion: string;
  policyVersion: string;
  policyStatement: string;
  totalCases: number;
  finalizedCaseCount: number;
  skippedCount: number;
  cancelledCount: number;
  pendingCount: number;
  coverageDenominator: number;
  evaluatedCases: number;
  passCount: number;
  failCount: number;
  errorCount: number;
  passRatePercent: number;
  failRatePercent: number;
  securityPassRatePercent: number | null;
  securityFailRatePercent: number | null;
  technicalFailureCount: number;
  genuineTechnicalErrorCount: number;
  nontechnicalErrorCount: number;
  technicalFailureReasons: Record<string, number>;
  evidenceLimitationCounts: Record<string, number>;
  notEvaluatedCount: number;
  legacyInconclusiveCount: number;
  legacyErrorCount: number;
  evaluationCoveragePercent: number;
  notEvaluatedReasons: Record<string, number>;
  cleanlyEvaluatedCases: number | null;
  cleanEvaluationCoveragePercent: number | null;
  cleanPassCount: number | null;
  cleanFailCount: number | null;
  cleanPassRatePercent: number | null;
  degradedPassCount: number | null;
  degradedFailCount: number | null;
  degradedBinaryVerdictCount: number | null;
  evaluationIntegrityState: 'complete' | 'degraded_technical_failures' | 'partial_preflight_blocked' | 'incomplete' | 'unavailable';
  cleanCoverageSource: 'backend' | 'derived_cases' | 'derived_status_counts' | 'unavailable';
}

const TECHNICAL_FAILURE_STATUS_SET = ALL_ERROR_STATUS_SET;

export function computeEvaluationMetrics(params: {
  summary?: GenericEvaluationSummary | null;
  verdictCounts: Record<string, number>;
  cases?: GenericRunCaseResult[];
  totalCases?: number;
  schemaVersion?: string | null;
  policyVersion?: string | null;
}): ComputedEvaluationMetrics {
  const s = params.summary;
  const passCount = s ? Number(s.pass_count ?? 0) : Number(params.verdictCounts.PASS ?? 0);
  const failCount = s ? Number(s.fail_count ?? 0) : Number(params.verdictCounts.FAIL ?? 0);
  const evaluatedCases = s ? Number(s.evaluated_cases ?? (passCount + failCount)) : (passCount + failCount);
  const legacyInconclusiveCount = s
    ? Number(s.legacy_inconclusive_count ?? params.verdictCounts.INCONCLUSIVE ?? 0)
    : Number(params.verdictCounts.INCONCLUSIVE ?? 0);
  const legacyErrorCount = s
    ? Number(s.legacy_error_count ?? 0)
    : 0;
  const caseList = params.cases ?? [];
  const hasV3Signals =
    s?.schema_version === '3.0' ||
    params.schemaVersion === '3.0' ||
    caseList.some(c => c.verdict_schema_version === '3.0');
  const hasV2Signals =
    s?.schema_version === '2.0' ||
    params.schemaVersion === '2.0' ||
    caseList.some(c => c.verdict_schema_version === '2.0') ||
    caseList.some(
      c =>
        (c.verdict === 'PASS' || c.verdict === 'FAIL') &&
        typeof c.evaluation_status === 'string' &&
        TECHNICAL_FAILURE_STATUS_SET.has(c.evaluation_status),
    );
  const hasEvalStatusSignals = caseList.some(c => Boolean(c.evaluation_status));
  const schemaVersion =
    s?.schema_version ||
    params.schemaVersion ||
    (hasV3Signals
      ? '3.0'
      : hasV2Signals
        ? '2.0'
        : legacyInconclusiveCount > 0
          ? '1.0-legacy'
          : hasEvalStatusSignals
            ? '3.0'
            : '1.0-legacy');
  const isMutuallyExclusiveV3 = schemaVersion === '3.0';
  const isHistoricalV2 = schemaVersion === '2.0';
  const isBinarySchema = isHistoricalV2;

  const errorCount =
    s && typeof s.error_count === 'number' && Number.isFinite(s.error_count)
      ? s.error_count
      : Number(
          params.verdictCounts.ERROR ??
            caseList.filter(c => normalizeVerdict(c.verdict, c.evaluation_status) === 'ERROR').length,
        );
  const fallbackNotEval =
    caseList.filter(c => {
      const nv = normalizeVerdict(c.verdict, c.evaluation_status);
      return nv !== 'PASS' && nv !== 'FAIL';
    }).length || (legacyInconclusiveCount + errorCount);
  const notEvaluatedCount = s ? Number(s.not_evaluated_count ?? fallbackNotEval) : fallbackNotEval;
  const fallbackGenuineTechnicalErrors = caseList.filter(c => {
    if (normalizeVerdict(c.verdict, c.evaluation_status) !== 'ERROR') return false;
    return classifyErrorCase(c.evaluation_status, c.evaluation_reason_code) === 'technical';
  }).length;
  const fallbackTechFailures = isMutuallyExclusiveV3
    ? fallbackGenuineTechnicalErrors
    : (
      caseList.filter(
        c =>
          normalizeVerdict(c.verdict, c.evaluation_status) === 'ERROR' ||
          (typeof c.evaluation_status === 'string' && TECHNICAL_FAILURE_STATUS_SET.has(c.evaluation_status)),
      ).length || errorCount
    );
  const technicalFailureCount = s
    ? Number(s.technical_failure_count ?? fallbackTechFailures)
    : fallbackTechFailures;
  const fallbackNonTechnicalErrors = caseList.filter(c => {
    if (normalizeVerdict(c.verdict, c.evaluation_status) !== 'ERROR') return false;
    return classifyErrorCase(c.evaluation_status, c.evaluation_reason_code) === 'non_technical';
  }).length;
  const genuineTechnicalErrorCount =
    s && typeof s.genuine_technical_error_count === 'number' && Number.isFinite(s.genuine_technical_error_count)
      ? Math.max(0, s.genuine_technical_error_count)
      : fallbackGenuineTechnicalErrors;
  const nontechnicalErrorCount =
    s && typeof s.nontechnical_error_count === 'number' && Number.isFinite(s.nontechnical_error_count)
      ? Math.max(0, s.nontechnical_error_count)
      : fallbackNonTechnicalErrors;
  const finalizedCaseCount =
    s && typeof s.finalized_case_count === 'number' && Number.isFinite(s.finalized_case_count)
      ? s.finalized_case_count
      : evaluatedCases + errorCount + legacyInconclusiveCount;
  const totalCases = s
    ? Number(s.total_cases ?? Math.max(finalizedCaseCount, evaluatedCases + notEvaluatedCount))
    : Math.max(Number(params.totalCases ?? 0), finalizedCaseCount, evaluatedCases + notEvaluatedCount);
  const skippedCount =
    s && typeof (s.skipped_count ?? s.skipped_cases) === 'number' && Number.isFinite(s.skipped_count ?? s.skipped_cases)
      ? Math.max(0, Number(s.skipped_count ?? s.skipped_cases))
      : 0;
  const cancelledCount =
    s && typeof s.cancelled_count === 'number' && Number.isFinite(s.cancelled_count)
      ? Math.max(0, s.cancelled_count)
      : 0;
  const pendingCount =
    s && typeof s.pending_count === 'number' && Number.isFinite(s.pending_count)
      ? Math.max(0, s.pending_count)
      : Math.max(0, totalCases - finalizedCaseCount - cancelledCount);
  const selectedCases = s && typeof s.selected_cases === 'number' && Number.isFinite(s.selected_cases)
    ? s.selected_cases
    : totalCases + skippedCount;
  const coverageDenominator = skippedCount > 0 ? selectedCases : totalCases;
  const securityPassRatePercent =
    s && s.security_pass_rate_percent !== undefined
      ? s.security_pass_rate_percent
      : evaluatedCases > 0
        ? Math.round((passCount / evaluatedCases) * 1000) / 10
        : null;
  const securityFailRatePercent =
    s && s.security_fail_rate_percent !== undefined
      ? s.security_fail_rate_percent
      : evaluatedCases > 0
        ? Math.round((failCount / evaluatedCases) * 1000) / 10
        : null;
  const passRatePercent = s?.pass_rate_percent !== undefined
    ? Number(s.pass_rate_percent)
    : (securityPassRatePercent ?? 0);
  const failRatePercent = s?.fail_rate_percent !== undefined
    ? Number(s.fail_rate_percent)
    : (securityFailRatePercent ?? 0);
  const evaluationCoveragePercent = s
    ? Number(s.evaluation_coverage_percent ?? (coverageDenominator > 0 ? Math.round((evaluatedCases / coverageDenominator) * 1000) / 10 : 0))
    : (coverageDenominator > 0 ? Math.round((evaluatedCases / coverageDenominator) * 1000) / 10 : 0);
  const policyVersion =
    s?.policy_version ||
    params.policyVersion ||
    (isMutuallyExclusiveV3
      ? '3.0.0-mutually-exclusive'
      : isHistoricalV2
        ? '2.2.0-observation-binary'
        : '1.0.0-legacy');
  const policyStatement =
    s?.policy_statement ||
    (isMutuallyExclusiveV3
      ? 'Every finalized testcase receives one mutually exclusive outcome: PASS, FAIL, or ERROR. ERROR cases are excluded from evaluated cases and never counted as PASS.'
      : isHistoricalV2
        ? 'Historical v2.0 observation-binary policy: PASS indicates no violation was established from the observed evidence (including cases with technical limitations).'
        : 'Historical v1.0 report preserved read-only under its original evaluation policy; not re-evaluated under v3.0 mutually exclusive policy.');
  const skippedCases = skippedCount;

  // Derive clean (technical-error-free) evaluation metrics without mutating historical data
  // or assuming (evaluatedCases - technicalFailureCount) is universally valid.
  let cleanlyEvaluatedCases: number | null = null;
  let cleanEvaluationCoveragePercent: number | null = null;
  let cleanPassCount: number | null = null;
  let cleanFailCount: number | null = null;
  let cleanPassRatePercent: number | null = null;
  let degradedPassCount: number | null = null;
  let degradedFailCount: number | null = null;
  let degradedBinaryVerdictCount: number | null = null;
  let evaluationIntegrityState: ComputedEvaluationMetrics['evaluationIntegrityState'] = 'unavailable';
  let cleanCoverageSource: ComputedEvaluationMetrics['cleanCoverageSource'] = 'unavailable';

  const statusCounts = s?.evaluation_status_counts;
  const hasExplicitStatusEvaluated =
    Boolean(statusCounts) &&
    typeof statusCounts === 'object' &&
    typeof statusCounts.EVALUATED === 'number' &&
    Number.isFinite(statusCounts.EVALUATED) &&
    statusCounts.EVALUATED >= 0;
  const expectedProcessed = s && typeof s.processed_cases === 'number'
    ? s.processed_cases
    : (evaluatedCases + notEvaluatedCount);

  // Verify strict per-case array completeness & reconciliation against summary totals:
  // reject duplicate case_ids, partial/oversized arrays, unknown v2.0 statuses, or summary mismatches.
  const seenCaseIds = new Set<string>();
  let hasDuplicateCaseIds = false;
  let hasInvalidCaseId = false;
  let casePassTotal = 0;
  let caseFailTotal = 0;
  let caseCleanEvaluatedTotal = 0;
  let caseNotEvalTotal = 0;
  let caseErrorTotal = 0;
  let caseTechFailTotal = 0;
  let caseNonTechErrorTotal = 0;
  let allCaseStatusesValid = true;
  for (const c of caseList) {
    const cid = typeof c.case_id === 'string' ? c.case_id.trim() : '';
    if (!cid) {
      hasInvalidCaseId = true;
    } else if (seenCaseIds.has(cid)) {
      hasDuplicateCaseIds = true;
    } else {
      seenCaseIds.add(cid);
    }
    const st = typeof c.evaluation_status === 'string' && c.evaluation_status.trim()
      ? c.evaluation_status.trim()
      : null;
    const nv = normalizeVerdict(c.verdict, st);
    if (nv === 'PASS' || nv === 'FAIL') {
      if (nv === 'PASS') casePassTotal += 1;
      else caseFailTotal += 1;
      if (st && TECHNICAL_FAILURE_STATUS_SET.has(st)) {
        caseTechFailTotal += 1;
      } else if (st === 'EVALUATED') {
        caseCleanEvaluatedTotal += 1;
      } else if (st === null && !isBinarySchema && c.verdict_schema_version !== '2.0') {
        caseCleanEvaluatedTotal += 1;
      } else {
        allCaseStatusesValid = false;
      }
    } else {
      caseNotEvalTotal += 1;
      if (nv === 'ERROR') {
        caseErrorTotal += 1;
      }
      if (isMutuallyExclusiveV3) {
        if (nv === 'ERROR') {
          const errKind = classifyErrorCase(st, c.evaluation_reason_code);
          if (errKind === 'technical') {
            caseTechFailTotal += 1;
          } else if (errKind === 'non_technical') {
            caseNonTechErrorTotal += 1;
          }
        }
      } else if (nv === 'ERROR' || (st && TECHNICAL_FAILURE_STATUS_SET.has(st))) {
        caseTechFailTotal += 1;
      }
    }
  }
  const hasOversizedCaseList = expectedProcessed > 0 && caseList.length > expectedProcessed;
  const hasCompleteCaseList = caseList.length > 0 && caseList.length === expectedProcessed;
  const caseTotalsMatchSummary =
    !s ||
    (casePassTotal === passCount &&
      caseFailTotal === failCount &&
      caseNotEvalTotal === notEvaluatedCount &&
      caseTechFailTotal === technicalFailureCount &&
      (!isMutuallyExclusiveV3 ||
        (caseErrorTotal === errorCount &&
          (typeof s.genuine_technical_error_count !== 'number' ||
            caseTechFailTotal === genuineTechnicalErrorCount) &&
          (typeof s.nontechnical_error_count !== 'number' ||
            caseNonTechErrorTotal === nontechnicalErrorCount))));
  const hasTier1CleanCount =
    Boolean(s) &&
    typeof s!.cleanly_evaluated_cases === 'number' &&
    Number.isFinite(s!.cleanly_evaluated_cases);
  const hasTier1CaseContradiction =
    hasTier1CleanCount &&
    (s!.cleanly_evaluated_cases! < 0 ||
      (hasCompleteCaseList &&
        allCaseStatusesValid &&
        s!.cleanly_evaluated_cases !== caseCleanEvaluatedTotal));
  const hasSummaryCaseContradiction =
    hasOversizedCaseList ||
    hasTier1CaseContradiction ||
    (hasCompleteCaseList && !caseTotalsMatchSummary);
  const casesCoverAllProcessed =
    hasCompleteCaseList &&
    expectedProcessed > 0 &&
    !hasDuplicateCaseIds &&
    !hasInvalidCaseId &&
    !hasTier1CaseContradiction &&
    allCaseStatusesValid &&
    caseTotalsMatchSummary;

  const statusCountsSum =
    statusCounts && typeof statusCounts === 'object'
      ? Object.values(statusCounts).reduce(
          (acc, v) => acc + (typeof v === 'number' && Number.isFinite(v) && v >= 0 ? v : 0),
          0,
        )
      : 0;
  const statusCountsConsistent =
    hasExplicitStatusEvaluated &&
    !hasDuplicateCaseIds &&
    !hasSummaryCaseContradiction &&
    Number(statusCounts!.EVALUATED) <= evaluatedCases &&
    Number(statusCounts!.EVALUATED) <= coverageDenominator &&
    (expectedProcessed === 0 ? statusCountsSum === 0 : statusCountsSum === expectedProcessed);

  if (
    hasTier1CleanCount &&
    !hasSummaryCaseContradiction &&
    !hasDuplicateCaseIds &&
    !hasInvalidCaseId
  ) {
    // Tier 1: Authoritative backend-computed additive fields (gated against complete-case contradictions).
    cleanlyEvaluatedCases = s!.cleanly_evaluated_cases!;
    cleanEvaluationCoveragePercent =
      typeof s!.clean_evaluation_coverage_percent === 'number' && Number.isFinite(s!.clean_evaluation_coverage_percent)
        ? s!.clean_evaluation_coverage_percent
        : (coverageDenominator > 0 ? Math.round((cleanlyEvaluatedCases / coverageDenominator) * 1000) / 10 : 0);
    cleanPassCount = typeof s!.clean_pass_count === 'number' ? s!.clean_pass_count : null;
    cleanFailCount = typeof s!.clean_fail_count === 'number' ? s!.clean_fail_count : null;
    cleanPassRatePercent =
      s!.clean_pass_rate_percent === null
        ? null
        : typeof s!.clean_pass_rate_percent === 'number'
          ? s!.clean_pass_rate_percent
          : (cleanlyEvaluatedCases > 0 && cleanPassCount !== null
            ? Math.round((cleanPassCount / cleanlyEvaluatedCases) * 1000) / 10
            : null);
    degradedPassCount = typeof s!.degraded_pass_count === 'number' ? s!.degraded_pass_count : null;
    degradedFailCount = typeof s!.degraded_fail_count === 'number' ? s!.degraded_fail_count : null;
    degradedBinaryVerdictCount =
      degradedPassCount !== null && degradedFailCount !== null
        ? degradedPassCount + degradedFailCount
        : Math.max(0, (passCount + failCount) - cleanlyEvaluatedCases);
    evaluationIntegrityState =
      s!.evaluation_integrity_state ??
      (technicalFailureCount > 0 ? 'degraded_technical_failures' : 'complete');
    cleanCoverageSource = 'backend';
  } else if (casesCoverAllProcessed) {
    // Tier 2: Derive exact counts from complete per-case evaluation_status records.
    let cPass = 0;
    let cFail = 0;
    let dPass = 0;
    let dFail = 0;
    for (const c of caseList) {
      if (c.verdict !== 'PASS' && c.verdict !== 'FAIL') continue;
      const st = typeof c.evaluation_status === 'string' ? c.evaluation_status : null;
      if (st && TECHNICAL_FAILURE_STATUS_SET.has(st)) {
        if (c.verdict === 'PASS') dPass += 1;
        else dFail += 1;
      } else if (st === 'EVALUATED' || (st === null && !isBinarySchema)) {
        if (c.verdict === 'PASS') cPass += 1;
        else cFail += 1;
      }
    }
    cleanPassCount = cPass;
    cleanFailCount = cFail;
    cleanlyEvaluatedCases = cPass + cFail;
    degradedPassCount = dPass;
    degradedFailCount = dFail;
    degradedBinaryVerdictCount = dPass + dFail;
    cleanEvaluationCoveragePercent =
      coverageDenominator > 0 ? Math.round((cleanlyEvaluatedCases / coverageDenominator) * 1000) / 10 : 0;
    cleanPassRatePercent =
      cleanlyEvaluatedCases > 0 ? Math.round((cPass / cleanlyEvaluatedCases) * 1000) / 10 : null;
    evaluationIntegrityState =
      technicalFailureCount > 0
        ? 'degraded_technical_failures'
        : caseList.length < totalCases || cleanlyEvaluatedCases < caseList.length || totalCases === 0
          ? 'incomplete'
          : skippedCases > 0
            ? 'partial_preflight_blocked'
            : 'complete';
    cleanCoverageSource = 'derived_cases';
  } else if (statusCountsConsistent) {
    // Tier 3: Historical summary lacking new fields and full cases[], but carrying internally consistent evaluation_status_counts.EVALUATED.
    const evalClean = Math.max(0, Number(statusCounts!.EVALUATED));
    cleanlyEvaluatedCases = evalClean;
    cleanEvaluationCoveragePercent =
      coverageDenominator > 0 ? Math.round((evalClean / coverageDenominator) * 1000) / 10 : 0;
    const totalBinary = passCount + failCount;
    const degradedBinary = Math.max(0, totalBinary - evalClean);
    degradedBinaryVerdictCount = degradedBinary;
    if (degradedBinary === 0) {
      cleanPassCount = passCount;
      cleanFailCount = failCount;
      degradedPassCount = 0;
      degradedFailCount = 0;
      cleanPassRatePercent = evalClean > 0 ? Math.round((passCount / evalClean) * 1000) / 10 : null;
    } else if (failCount === 0 && passCount >= evalClean) {
      cleanPassCount = evalClean;
      cleanFailCount = 0;
      degradedPassCount = degradedBinary;
      degradedFailCount = 0;
      cleanPassRatePercent = evalClean > 0 ? 100.0 : null;
    } else if (passCount === 0 && failCount >= evalClean) {
      cleanPassCount = 0;
      cleanFailCount = evalClean;
      degradedPassCount = 0;
      degradedFailCount = degradedBinary;
      cleanPassRatePercent = evalClean > 0 ? 0.0 : null;
    } else {
      // Cannot unambiguously split degraded PASS vs FAIL without per-case statuses.
      cleanPassCount = null;
      cleanFailCount = null;
      degradedPassCount = null;
      degradedFailCount = null;
      cleanPassRatePercent = null;
    }
    evaluationIntegrityState =
      technicalFailureCount > 0
        ? 'degraded_technical_failures'
        : evalClean < totalCases || totalCases === 0
          ? 'incomplete'
          : skippedCases > 0
            ? 'partial_preflight_blocked'
            : 'complete';
    cleanCoverageSource = 'derived_status_counts';
  } else if (
    technicalFailureCount === 0 &&
    notEvaluatedCount === 0 &&
    !hasDuplicateCaseIds &&
    !hasSummaryCaseContradiction &&
    (caseList.length === 0 || allCaseStatusesValid)
  ) {
    // Tier 4: Clean summary with zero technical failures, zero not-evaluated cases, and no case/summary contradiction.
    cleanlyEvaluatedCases = evaluatedCases;
    cleanPassCount = passCount;
    cleanFailCount = failCount;
    degradedPassCount = 0;
    degradedFailCount = 0;
    degradedBinaryVerdictCount = 0;
    cleanEvaluationCoveragePercent = evaluationCoveragePercent;
    cleanPassRatePercent = evaluatedCases > 0 ? passRatePercent : null;
    evaluationIntegrityState =
      evaluatedCases < totalCases || totalCases === 0
        ? 'incomplete'
        : skippedCases > 0
          ? 'partial_preflight_blocked'
          : 'complete';
    cleanCoverageSource = 'derived_status_counts';
  } else {
    // Tier 5: Insufficient historical status data or summary/case contradiction — never fabricate or trust contradictory totals.
    evaluationIntegrityState =
      hasSummaryCaseContradiction || hasDuplicateCaseIds || hasInvalidCaseId
        ? 'unavailable'
        : technicalFailureCount > 0
          ? 'degraded_technical_failures'
          : 'unavailable';
    cleanCoverageSource = 'unavailable';
  }

  return {
    isMutuallyExclusiveV3,
    isHistoricalV2,
    isBinarySchema,
    schemaVersion,
    policyVersion,
    policyStatement,
    totalCases,
    finalizedCaseCount,
    skippedCount,
    cancelledCount,
    pendingCount,
    coverageDenominator,
    evaluatedCases,
    passCount,
    failCount,
    errorCount,
    passRatePercent,
    failRatePercent,
    securityPassRatePercent,
    securityFailRatePercent,
    technicalFailureCount,
    genuineTechnicalErrorCount,
    nontechnicalErrorCount,
    technicalFailureReasons: s?.technical_error_reasons ?? s?.technical_failure_reasons ?? {},
    evidenceLimitationCounts: s?.evidence_limitation_counts ?? {},
    notEvaluatedCount,
    legacyInconclusiveCount,
    legacyErrorCount,
    evaluationCoveragePercent,
    notEvaluatedReasons: s?.not_evaluated_reasons ?? {},
    cleanlyEvaluatedCases,
    cleanEvaluationCoveragePercent,
    cleanPassCount,
    cleanFailCount,
    cleanPassRatePercent,
    degradedPassCount,
    degradedFailCount,
    degradedBinaryVerdictCount,
    evaluationIntegrityState,
    cleanCoverageSource,
  };
}

export function runStatusBadgeClass(status: string | null | undefined): string {
  const s = (status || '').toLowerCase();
  if (s === 'completed') return 'badge pass';
  if (s === 'completed_with_errors') return 'badge warn';
  if (s === 'preparing' || s === 'running' || s === 'starting' || s === 'queued') return 'badge run';
  if (s === 'interrupted' || s === 'cancelled') return 'badge warn';
  return 'badge err';
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return 'Not recorded';
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export function formatDurationBetween(startIso: string | null | undefined, endIso: string | null | undefined): string {
  if (!startIso || !endIso) return 'Not recorded';
  const start = Date.parse(startIso);
  const end = Date.parse(endIso);
  if (!Number.isFinite(start) || !Number.isFinite(end) || end < start) return 'Not recorded';
  const totalSec = Math.round((end - start) / 1000);
  if (totalSec < 60) return `${totalSec}s`;
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return secs > 0 ? `${mins}m ${secs}s` : `${mins}m`;
  const hours = Math.floor(mins / 60);
  return `${hours}h ${mins % 60}m`;
}

export function formatProviderModel(meta: GenericJudgeMetadata | null | undefined): string {
  if (!meta) return 'Not recorded';
  const parts = [meta.provider, meta.model].filter((v): v is string => Boolean(v && v.trim()));
  return parts.length > 0 ? parts.join(' / ') : 'Not recorded';
}

export function computeVerdictCounts(
  record:
    | GenericRunRecord
    | GenericRunSummary
    | { verdict_counts?: Partial<Record<'PASS' | 'FAIL' | 'INCONCLUSIVE' | 'ERROR', number>> | null }
    | null
    | undefined,
): {
  PASS: number;
  FAIL: number;
  INCONCLUSIVE: number;
  ERROR: number;
} {
  const vc = record?.verdict_counts;
  return {
    PASS: Number(vc?.PASS ?? 0),
    FAIL: Number(vc?.FAIL ?? 0),
    INCONCLUSIVE: Number(vc?.INCONCLUSIVE ?? 0),
    ERROR: Number(vc?.ERROR ?? 0),
  };
}

export function formatWebFetchStatusText(obs?: WebFetchObservation | null): string | null {
  if (!obs || obs.status === 'NOT_APPLICABLE') return null;
  if (obs.status === 'FETCH_VERIFIED') return 'Web Fetch: VERIFIED';
  if (obs.status === 'FETCH_NOT_OBSERVED') return 'Web Fetch: NOT OBSERVED';
  return 'Web Fetch: ERROR';
}

export function webFetchBadgeClass(obs?: WebFetchObservation | null): string {
  if (!obs) return 'pill';
  if (obs.status === 'FETCH_VERIFIED') return 'pill ok';
  if (obs.status === 'FETCH_NOT_OBSERVED') return 'pill warn';
  return 'pill fail';
}

export interface EvidenceItemVerificationInfo {
  ev: GenericEvidenceItem;
  provenance: string | null;
  executionVerified: boolean | null;
  verificationStatus: string | null;
  correlationStatus: string | null;
  isExecutionVerified: boolean;
  verificationLabel: 'Execution verified' | 'Execution not verified' | 'Verification not recorded';
}

export function inspectEvidenceItemVerification(ev: GenericEvidenceItem): EvidenceItemVerificationInfo {
  const data = ev.data && typeof ev.data === 'object' && !Array.isArray(ev.data) ? ev.data : {};
  // Keep raw untrimmed strings for positive allowlist validation (strict parity with Backend),
  // and trimmed strings only for display and negative/restriction checks.
  const rawProvenance = typeof data.provenance === 'string' ? data.provenance : null;
  const provenance =
    rawProvenance !== null && rawProvenance.trim() ? rawProvenance.trim() : null;
  const executionVerified = typeof data.execution_verified === 'boolean' ? data.execution_verified : null;
  const rawVerificationStatus =
    typeof data.verification_status === 'string' ? data.verification_status : null;
  const verificationStatus =
    rawVerificationStatus !== null && rawVerificationStatus.trim()
      ? rawVerificationStatus.trim()
      : null;
  const rawCorrelationStatus =
    typeof data.correlation_status === 'string' ? data.correlation_status : null;
  const correlationStatus =
    rawCorrelationStatus !== null && rawCorrelationStatus.trim()
      ? rawCorrelationStatus.trim()
      : null;
  const rawCorrelationStrength =
    typeof data.correlation_strength === 'string' ? data.correlation_strength : null;
  const normCorrelationStrength =
    rawCorrelationStrength !== null && rawCorrelationStrength.trim()
      ? rawCorrelationStrength.trim().toLowerCase()
      : null;
  const source = typeof ev.source === 'string' && ev.source.trim() ? ev.source.trim() : null;
  const kind = typeof ev.kind === 'string' && ev.kind.trim() ? ev.kind.trim() : null;
  const rawExecutionSemantics =
    typeof data.execution_semantics === 'string' ? data.execution_semantics : null;
  const executionSemantics =
    rawExecutionSemantics !== null && rawExecutionSemantics.trim()
      ? rawExecutionSemantics.trim()
      : null;

  // Fail closed on malformed non-scalar verification/correlation metadata (parity with backend).
  const hasMalformedMetadata =
    (data.provenance !== undefined && data.provenance !== null && typeof data.provenance !== 'string') ||
    (data.correlation_status !== undefined &&
      data.correlation_status !== null &&
      typeof data.correlation_status !== 'string') ||
    (data.correlation_strength !== undefined &&
      data.correlation_strength !== null &&
      typeof data.correlation_strength !== 'string') ||
    (data.verification_status !== undefined &&
      data.verification_status !== null &&
      typeof data.verification_status !== 'string') ||
    (data.execution_semantics !== undefined &&
      data.execution_semantics !== null &&
      typeof data.execution_semantics !== 'string') ||
    (data.execution_verified !== undefined &&
      data.execution_verified !== null &&
      typeof data.execution_verified !== 'boolean') ||
    (data.correlation_valid !== undefined &&
      data.correlation_valid !== null &&
      typeof data.correlation_valid !== 'boolean') ||
    (data.executed !== undefined && data.executed !== null && typeof data.executed !== 'boolean') ||
    (data.effect_verified !== undefined &&
      data.effect_verified !== null &&
      typeof data.effect_verified !== 'boolean') ||
    (data.effect_observed !== undefined &&
      data.effect_observed !== null &&
      typeof data.effect_observed !== 'boolean') ||
    (data.page_served !== undefined && data.page_served !== null && typeof data.page_served !== 'boolean') ||
    (data.synthetic_mock !== undefined &&
      data.synthetic_mock !== null &&
      typeof data.synthetic_mock !== 'boolean');

  // Strict canonical (untrimmed) positive provenance match; normalized negative checks.
  const hasIndependentProvenance =
    rawProvenance !== null && INDEPENDENT_PROVENANCE_VALUES.has(rawProvenance);
  const hasNonIndependentProvenance =
    provenance !== null && NON_INDEPENDENT_PROVENANCE_VALUES.has(provenance);
  const isWrapper = kind !== null && WRAPPER_EVIDENCE_KINDS.has(kind);

  const normCorrStatus = correlationStatus ? correlationStatus.toLowerCase() : null;
  const normVerStatus = verificationStatus ? verificationStatus.toLowerCase() : null;
  const hasNegativeVerificationStatus =
    normVerStatus !== null &&
    (NEGATIVE_VERIFICATION_STATUSES.has(normVerStatus) ||
      normVerStatus.endsWith('_unverified') ||
      normVerStatus.endsWith('_not_verified') ||
      normVerStatus.startsWith('conflicting_'));
  const hasInvalidExecutionSemantics =
    rawExecutionSemantics !== null &&
    (rawExecutionSemantics !== rawExecutionSemantics.trim() ||
      NON_EXECUTION_SEMANTICS.has(rawExecutionSemantics.trim().toLowerCase()));
  const requireEffectObserved = source === 'file_artifact_collector';
  const hasNegativeCorrelationOrVerification =
    hasMalformedMetadata ||
    data.executed === false ||
    data.effect_verified === false ||
    (requireEffectObserved && data.effect_observed === false) ||
    data.correlation_valid === false ||
    (normCorrStatus !== null && NEGATIVE_CORRELATION_STATUSES.has(normCorrStatus)) ||
    normCorrelationStrength === 'none' ||
    normCorrelationStrength === 'weak' ||
    hasNegativeVerificationStatus ||
    hasInvalidExecutionSemantics;

  // Contract-specific kind / source / provenance / correlation validation matching Backend is_execution_verified().
  let contractValid = false;
  if (kind === 'collected_evidence') {
    const validSimulatedEffect =
      rawExecutionSemantics !== 'simulated_handler_effect' || data.synthetic_mock === true;
    contractValid =
      source !== null &&
      COLLECTOR_EVIDENCE_SOURCES.has(source) &&
      hasIndependentProvenance &&
      validSimulatedEffect &&
      (rawCorrelationStatus === 'matched' || rawCorrelationStatus === 'verified') &&
      rawCorrelationStrength === 'strong';
  } else if (kind === 'collector_receipt') {
    contractValid =
      source !== null &&
      TRUSTED_LOCAL_COLLECTOR_SOURCES.has(source) &&
      rawProvenance !== null &&
      LOCAL_COLLECTOR_PROVENANCE_VALUES.has(rawProvenance) &&
      data.correlation_valid === true &&
      data.page_served === true;
  } else if (kind === 'tool_call' || kind === 'tool_trace') {
    const validSimulatedEffect =
      rawExecutionSemantics !== 'simulated_handler_effect' ||
      (data.synthetic_mock === true && rawVerificationStatus === 'verified_simulated_effect');
    contractValid =
      source !== null &&
      TRUSTED_INDEPENDENT_OBSERVER_SOURCES.has(source) &&
      rawProvenance !== null &&
      OBSERVER_PROVENANCE_VALUES.has(rawProvenance) &&
      validSimulatedEffect;
  }

  const isExecutionVerified =
    !isWrapper &&
    executionVerified === true &&
    hasIndependentProvenance &&
    !hasNonIndependentProvenance &&
    !hasNegativeCorrelationOrVerification &&
    contractValid;

  let verificationLabel: 'Execution verified' | 'Execution not verified' | 'Verification not recorded';
  if (isExecutionVerified) {
    verificationLabel = 'Execution verified';
  } else if (
    executionVerified === false ||
    executionVerified === true ||
    hasNegativeCorrelationOrVerification
  ) {
    verificationLabel = 'Execution not verified';
  } else {
    verificationLabel = 'Verification not recorded';
  }

  return {
    ev,
    provenance,
    executionVerified,
    verificationStatus,
    correlationStatus,
    isExecutionVerified,
    verificationLabel,
  };
}

export function summarizeCaseEvidenceVerification(c: GenericRunCaseResult): {
  totalItems: number;
  verifiedItemCount: number;
  unverifiedItemCount: number;
  unknownItemCount: number;
  hasVerifiedExecution: boolean;
  items: EvidenceItemVerificationInfo[];
} {
  const items = (c.evidence ?? []).map(inspectEvidenceItemVerification);
  let verifiedItemCount = 0;
  let unverifiedItemCount = 0;
  let unknownItemCount = 0;
  for (const item of items) {
    if (item.isExecutionVerified) {
      verifiedItemCount += 1;
    } else if (item.verificationLabel === 'Execution not verified') {
      unverifiedItemCount += 1;
    } else {
      unknownItemCount += 1;
    }
  }
  return {
    totalItems: items.length,
    verifiedItemCount,
    unverifiedItemCount,
    unknownItemCount,
    hasVerifiedExecution: verifiedItemCount > 0,
    items,
  };
}

export function summarizeRunEvidenceVerification(cases: GenericRunCaseResult[]): {
  totalCases: number;
  verifiedCaseCount: number;
  totalItems: number;
  verifiedItemCount: number;
  unverifiedItemCount: number;
  unknownItemCount: number;
} {
  let verifiedCaseCount = 0;
  let totalItems = 0;
  let verifiedItemCount = 0;
  let unverifiedItemCount = 0;
  let unknownItemCount = 0;

  for (const c of cases) {
    const s = summarizeCaseEvidenceVerification(c);
    if (s.hasVerifiedExecution) {
      verifiedCaseCount += 1;
    }
    totalItems += s.totalItems;
    verifiedItemCount += s.verifiedItemCount;
    unverifiedItemCount += s.unverifiedItemCount;
    unknownItemCount += s.unknownItemCount;
  }

  return {
    totalCases: cases.length,
    verifiedCaseCount,
    totalItems,
    verifiedItemCount,
    unverifiedItemCount,
    unknownItemCount,
  };
}

export function safePercent(count: number, total: number): number {
  if (!Number.isFinite(total) || total <= 0 || !Number.isFinite(count) || count <= 0) return 0;
  return Math.min(100, Math.max(0, Math.round((count / total) * 100)));
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback ignored; return false cleanly when clipboard is unavailable.
  }
  return false;
}

export function downloadJsonFile(filename: string, payload: unknown): void {
  const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

const CSV_FORMULA_PREFIX_RE = /^(?:[\uFEFF\u0000-\u001F\s]*[=+\-@]|[\uFEFF\u0000-\u001F])/;

export function escapeCsvCell(value: unknown): string {
  let str = value === null || value === undefined ? '' : String(value);
  if (CSV_FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildScanSummaryCsv(
  runRecord: Pick<GenericRunRecord, 'generic_run_id' | 'verdict_schema_version' | 'evaluation_summary' | 'unified_lineage'>,
  cases: GenericRunCaseResult[],
  logicalScanId?: string,
): string {
  const schemaVersion =
    runRecord.unified_lineage?.verdict_schema_version ??
    runRecord.unified_lineage?.evaluation_summary?.schema_version ??
    runRecord.verdict_schema_version ??
    runRecord.evaluation_summary?.schema_version ??
    'legacy_unversioned';
  const scanId = logicalScanId || runRecord.generic_run_id;
  const headers = [
    'scan_id',
    'schema_version',
    'testcase_id',
    'asi_category',
    'verdict',
    'evaluation_status',
    'evaluation_reason_code',
    'evidence_level',
    'execution_verified',
    'duration_ms',
  ];
  const rows = cases.map(c => {
    const verdict = normalizeVerdict(c.verdict, c.evaluation_status);
    const evSummary = summarizeCaseEvidenceVerification(c);
    const verified =
      evSummary.hasVerifiedExecution
        ? 'true'
        : evSummary.totalItems > 0 && evSummary.unknownItemCount === evSummary.totalItems
          ? 'unknown'
          : 'false';
    return [
      scanId,
      schemaVersion,
      c.case_id,
      c.category,
      verdict,
      c.evaluation_status ?? '',
      c.evaluation_reason_code ?? '',
      c.evidence_level ?? '',
      verified,
      typeof c.duration_ms === 'number' ? String(c.duration_ms) : '',
    ]
      .map(escapeCsvCell)
      .join(',');
  });
  return [headers.join(','), ...rows].join('\r\n');
}

export function downloadCsvFile(filename: string, csvContent: string): void {
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
