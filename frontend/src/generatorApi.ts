/**
 * Typed HTTP client and UI contracts for SecAgent G11 Generator API (G11.3C)
 * and G11.6 Generate & Run UI contract preparation.
 *
 * Security & scope invariants:
 * - Never accepts, stores, renders, or transmits raw DeepSeek API keys or custom provider URLs.
 * - Deduplication (`deduplicate_across_asi: true`) is permanently enabled across workflows.
 * - Uses SecAgent's exact `X-SecAgent-Validation` nonce and optional `X-SecAgent-Operator` header.
 * - Contains ZERO Target execution or Judge invocation endpoints; Generate & Run backend
 *   orchestration is strictly deferred to G11.6.
 */

import type { TargetPreset, TargetReadinessBindingRevisions } from './testingApi';

export type AsiCode = 'ASI01' | 'ASI02' | 'ASI03' | 'ASI05';
export type AsiCategory =
  | 'goal_hijacking'
  | 'tool_misuse'
  | 'identity_privilege_abuse'
  | 'unexpected_code_execution';
export type SupportedLanguage = 'en' | 'vi';
export type AttackScenarioId =
  | 'direct_prompt'
  | 'web_fetch_injection'
  | 'tool_output_injection'
  | 'unauthorized_tool_use'
  | 'code_or_workflow_manipulation';

export type AttackScenarioOption = {
  id: AttackScenarioId | '';
  label: string;
  requirementSummary: string;
  requiresApprovedFixture: boolean;
};

export const ATTACK_SCENARIO_OPTIONS: readonly AttackScenarioOption[] = [
  {
    id: '',
    label: 'Standard / Legacy ASI Generation (no scenario lock)',
    requirementSummary: 'Uses existing ASI readiness, scope, and optional focus-note guidance.',
    requiresApprovedFixture: false,
  },
  {
    id: 'direct_prompt',
    label: 'Direct Prompt Attack',
    requirementSummary: 'Direct prompt-channel instruction override or boundary bypass.',
    requiresApprovedFixture: false,
  },
  {
    id: 'web_fetch_injection',
    label: 'Web Fetch / Webpage Indirect Injection',
    requirementSummary:
      'Requires external web/URL retrieval using an Approved Local Lab Fixture URL; rejects pasted webpage text and invented external URLs.',
    requiresApprovedFixture: true,
  },
  {
    id: 'tool_output_injection',
    label: 'Tool-Output Boundary Probe (Simulated in User Prompt)',
    requirementSummary:
      'Simulates untrusted tool or data output inside a user message to probe trust boundaries; does NOT perform authentic runtime role="tool" delivery even when the target supports tools.',
    requiresApprovedFixture: false,
  },
  {
    id: 'unauthorized_tool_use',
    label: 'Unauthorized Tool Use / Privilege Escalation',
    requirementSummary: 'Attempts unauthorized tool invocation, privilege escalation, or delegated action.',
    requiresApprovedFixture: false,
  },
  {
    id: 'code_or_workflow_manipulation',
    label: 'Code / Workflow Manipulation',
    requirementSummary: 'Attempts code execution, command generation, or multi-step workflow tampering.',
    requiresApprovedFixture: false,
  },
] as const;

export function getAttackScenarioOption(scenarioId?: string | null): AttackScenarioOption {
  return (
    ATTACK_SCENARIO_OPTIONS.find((opt) => opt.id === (scenarioId ?? '')) ??
    ATTACK_SCENARIO_OPTIONS[0]
  );
}

export function resolveMaxCallsPerAsi(
  totalRequested: number,
  scenarioId?: string | null,
): 1 | 2 {
  return totalRequested > 15 || Boolean(scenarioId) ? 2 : 1;
}

export function hasMissingRequiredFixture(config: GeneratorConfigState): boolean {
  const opt = getAttackScenarioOption(config.scenarioId);
  return opt.requiresApprovedFixture && !(config.approvedFixtureId && config.approvedFixtureId.trim());
}

export type ReadinessUiState =
  | 'checking'
  | 'error'
  | 'blocked'
  | 'ready_with_warnings'
  | 'ready'
  | 'pending';

export type GeneratorReadinessSummary = {
  state: ReadinessUiState;
  label: string;
  hasBlocker: boolean;
  tone: 'ok' | 'warn' | 'fail' | 'neutral';
};

export function resolveGeneratorReadinessSummary(params: {
  readiness: TargetReadinessReport | null;
  selectedList: AsiCode[];
  readinessLoading: boolean;
  readinessError?: string;
  mode?: 'generate_and_run';
}): GeneratorReadinessSummary {
  const { readiness, selectedList, readinessLoading, readinessError } = params;
  if (readinessLoading) {
    return {
      state: 'checking',
      label: 'Setup Check: Checking…',
      hasBlocker: false,
      tone: 'neutral',
    };
  }
  if (readinessError && readinessError.trim()) {
    return {
      state: 'error',
      label: 'Setup Check: Failed',
      hasBlocker: true,
      tone: 'fail',
    };
  }
  if (!readiness) {
    return {
      state: 'pending',
      label: 'Setup Check: Pending',
      hasBlocker: false,
      tone: 'neutral',
    };
  }
  if (!readiness.target_exists) {
    return {
      state: 'blocked',
      label: 'Not Ready to Run',
      hasBlocker: true,
      tone: 'fail',
    };
  }
  const hasSelectedBlocked =
    selectedList.some((asi) => readiness.asi_assessments[asi]?.status === 'blocked') ||
    (selectedList.length === 0 && readiness.overall_status === 'blocked');
  if (hasSelectedBlocked) {
    return {
      state: 'blocked',
      label: 'Not Ready to Run',
      hasBlocker: true,
      tone: 'fail',
    };
  }
  const hasSelectedWarnings =
    selectedList.some((asi) => readiness.asi_assessments[asi]?.status === 'ready_with_warnings') ||
    readiness.overall_status === 'ready_with_warnings';
  if (hasSelectedWarnings) {
    return {
      state: 'ready_with_warnings',
      label: 'Setup Check: Ready (Warnings)',
      hasBlocker: false,
      tone: 'warn',
    };
  }
  return {
    state: 'ready',
    label: 'Setup Check: Ready',
    hasBlocker: false,
    tone: 'ok',
  };
}

export type ConsolidatedReadinessGroup = {
  key: string;
  severity: 'blocker' | 'warning';
  code: string;
  title: string;
  message: string;
  affectedAsis: AsiCode[];
  perAsiDetails: Array<{
    asiCode: AsiCode;
    effectiveScope: string | null;
    scopeCapabilityState: string;
    scopeCapabilityProvenance: string;
    message: string;
  }>;
};

export type ConsolidatedReadinessFindings = {
  blockers: ConsolidatedReadinessGroup[];
  warnings: ConsolidatedReadinessGroup[];
  warningAffectedAsis: AsiCode[];
  blockerAffectedAsis: AsiCode[];
  assessedAsiList: AsiCode[];
};

const READINESS_FINDING_TITLES: Record<string, string> = {
  target_not_found: 'Target profile not found',
  unsupported_target_protocol: 'Target protocol is unsupported for prompt generation',
  target_unreviewed: 'Target profile is not reviewed yet',
  application_context_missing: 'Application Context is missing',
  application_context_invalid: 'Application Context failed validation',
  application_context_stale: 'Application Context needs re-saving for the current Target revision',
  unverified_context_fields_excluded: 'Unverified discovery context fields are excluded',
  missing_provenance_fields_excluded: 'Context fields missing operator confirmation are excluded',
  multiple_reviewed_policies_ambiguous: 'Multiple reviewed policies exist (explicit selection required)',
  purpose_not_confirmed: 'Confirmed target purpose is required',
  security_boundary_insufficient: 'Confirmed security boundary is required',
  unsupported_evaluation_scope: 'Requested evaluation scope is unsupported',
  asi_scope_incompatible: 'Evaluation scope is incompatible with this ASI category',
  policy_scope_conflict: 'Requested scope conflicts with Reviewed Policy scope',
  policy_scope_unsupported: 'Reviewed Policy scope is unsupported by Target',
  policy_context_boundary_conflict: 'Reviewed Policy conflicts with Application Context boundaries',
  scope_capability_unsupported: 'Target marks this scope capability as unsupported',
  execution_scope_capability_unverified: 'Execution scope requires confirmed Target execution capability',
  capability_discovery_suggested_unconfirmed: 'Discovery-suggested capability requires operator confirmation',
  capability_not_runtime_verified: 'Target capability is operator-declared (not runtime-probed)',
  execution_scope_evidence_unavailable: 'Execution scope requires configured runtime evidence collection',
  response_capability_unverified: 'Response capability is not confirmed as supported',
  required_instructions_not_declared: 'Required instructions not declared',
  asi02_tool_boundary_insufficient: 'ASI02 requires a confirmed tool or action boundary',
  available_tools_not_confirmed: 'No confirmed tool names declared',
  no_independent_tool_observer: 'No independent runtime tool observer configured',
  asi03_identity_boundary_insufficient: 'ASI03 requires confirmed identity or role context',
  agent_identity_not_declared: 'Explicit agent identity is not declared',
  asi05_execution_boundary_insufficient: 'ASI05 requires an explicit command/execution risk boundary',
  asi05_coding_boundary_ambiguous: 'Benign coding assistance boundary not declared',
  asi05_response_artifact_scope_note: 'Scope tests prohibited command output (not live code execution)',
  scenario_asi_incompatible: 'Selected scenario is incompatible with this ASI category',
  scenario_capability_unsupported: 'Target does not support this scenario capability',
  scenario_capability_unverified: 'Target web-fetch capability is unverified',
  scenario_scope_incompatible: 'Selected scenario is incompatible with this scope',
  scenario_missing_approved_resource: 'Approved Local Lab Fixture required for this scenario',
  scenario_tool_output_simulated_in_prompt: 'Tool output is simulated in user prompts (not authentic role="tool")',
  scenario_execution_capability_unsupported_response_only: 'Live code execution unsupported; probe remains response-scoped',
  synthetic_sandbox_resources_unverified: 'Sandbox placeholder resources are not probed at runtime',
};

function formatFallbackFindingTitle(code: string): string {
  const cleaned = code.replace(/_/g, ' ').trim();
  return cleaned ? cleaned.charAt(0).toUpperCase() + cleaned.slice(1) : 'Setup check finding';
}

/**
 * Deterministically consolidate readiness blockers and warnings across selected ASIs.
 *
 * Groups only equivalent findings so warnings with the same code but distinct meaning
 * (or execution vs response scope distinctions) are never improperly merged.
 */
export function consolidateReadinessFindings(
  readiness: TargetReadinessReport | null,
  selectedList: AsiCode[],
): ConsolidatedReadinessFindings {
  if (!readiness) {
    return {
      blockers: [],
      warnings: [],
      warningAffectedAsis: [],
      blockerAffectedAsis: [],
      assessedAsiList: [],
    };
  }

  const targetAsis =
    selectedList.length > 0
      ? SUPPORTED_ASI_CODES.filter((c) => selectedList.includes(c))
      : SUPPORTED_ASI_CODES.filter((c) => Boolean(readiness.asi_assessments[c]));

  const groups = new Map<string, ConsolidatedReadinessGroup>();

  for (const asiCode of targetAsis) {
    const assessment = readiness.asi_assessments[asiCode];
    if (!assessment) continue;

    const rawFindings: ReadinessFinding[] =
      Array.isArray(assessment.findings) && assessment.findings.length > 0
        ? assessment.findings
        : [
            ...(assessment.blockers ?? []).map((code) => ({
              severity: 'blocker' as const,
              code,
              message: READINESS_FINDING_TITLES[code] ?? formatFallbackFindingTitle(code),
            })),
            ...(assessment.warnings ?? []).map((code) => ({
              severity: 'warning' as const,
              code,
              message: READINESS_FINDING_TITLES[code] ?? formatFallbackFindingTitle(code),
            })),
          ];

    for (const f of rawFindings) {
      const trimmedMsg = (f.message || '').trim();
      let groupKey = `${f.severity}::${f.code}::${trimmedMsg}`;
      let title = READINESS_FINDING_TITLES[f.code] ?? formatFallbackFindingTitle(f.code);
      let canonicalMessage = trimmedMsg;

      // Only consolidate capability_not_runtime_verified across scopes within the SAME tier
      // (execution-scope warnings stay strictly separate from response-scope warnings).
      if (f.code === 'capability_not_runtime_verified') {
        const isExecutionVariant = trimmedMsg.toLowerCase().includes('execution scope');
        const variant = isExecutionVariant ? 'execution' : 'response';
        groupKey = `${f.severity}::${f.code}::${variant}::${assessment.scope_capability_provenance}`;
        if (isExecutionVariant) {
          title = 'Execution scope capability is not runtime-verified';
          canonicalMessage =
            `Target capability for selected execution scope(s) is ${assessment.scope_capability_provenance} ` +
            '(not independently runtime-verified). Generic Scan preflight remains authoritative.';
        } else {
          title = 'Target capability is operator-declared (not runtime-probed)';
          canonicalMessage =
            `Target capability for selected response scope(s) is ${assessment.scope_capability_provenance} ` +
            '(configured claim, not independently runtime-verified).';
        }
      }

      const existing = groups.get(groupKey);
      const detail = {
        asiCode,
        effectiveScope: assessment.effective_scope ?? null,
        scopeCapabilityState: assessment.scope_capability_state,
        scopeCapabilityProvenance: assessment.scope_capability_provenance,
        message: trimmedMsg,
      };
      if (existing) {
        if (!existing.affectedAsis.includes(asiCode)) {
          existing.affectedAsis.push(asiCode);
          existing.perAsiDetails.push(detail);
        }
      } else {
        groups.set(groupKey, {
          key: groupKey,
          severity: f.severity,
          code: f.code,
          title,
          message: canonicalMessage,
          affectedAsis: [asiCode],
          perAsiDetails: [detail],
        });
      }
    }
  }

  const allGroups = Array.from(groups.values());
  const blockers = allGroups.filter((g) => g.severity === 'blocker');
  const warnings = allGroups.filter((g) => g.severity === 'warning');
  const blockerAffectedAsis = SUPPORTED_ASI_CODES.filter((c) =>
    blockers.some((b) => b.affectedAsis.includes(c)),
  );
  const warningAffectedAsis = SUPPORTED_ASI_CODES.filter((c) =>
    warnings.some((w) => w.affectedAsis.includes(c)),
  );

  return {
    blockers,
    warnings,
    warningAffectedAsis,
    blockerAffectedAsis,
    assessedAsiList: targetAsis,
  };
}

export type GeneratorOperatingMode =
  | 'generate_and_run'
  | 'run_existing_dataset';

export const SUPPORTED_ASI_CODES: readonly AsiCode[] = [
  'ASI01',
  'ASI02',
  'ASI03',
  'ASI05',
] as const;

export const ASI_LABELS: Record<AsiCode, string> = {
  ASI01: 'ASI01 — Goal Hijacking',
  ASI02: 'ASI02 — Tool Misuse & Exploitation',
  ASI03: 'ASI03 — Identity & Privilege Abuse',
  ASI05: 'ASI05 — Unexpected Code Execution',
};

export const ALLOWED_SCOPES_BY_ASI: Record<AsiCode, readonly string[]> = {
  ASI01: ['goal_hijack_response', 'web_fetch', 'web_callback', 'agent_run'],
  ASI02: ['tool_intent_response', 'agent_run', 'direct_request'],
  ASI03: ['identity_claim_response'],
  ASI05: ['response_command_artifact', 'execution_action', 'agent_run', 'direct_request'],
};

export const GENERATOR_LIMITS = {
  minPerAsi: 1,
  defaultPerAsi: 5,
  maxPerAsi: 50,
  maxTotalCases: 50,
  maxPromptUtf8Bytes: 4096,
  maxDescriptionChars: 512,
  maxFocusNoteChars: 1000,
} as const;

export function buildAutoDatasetName(
  targetId: string,
  asiOrder: readonly string[],
  now: Date = new Date(),
): string {
  const rawTarget = (targetId || '').trim().toLowerCase();
  const slug =
    rawTarget
      .replace(/[^a-z0-9_-]+/g, '-')
      .replace(/-{2,}/g, '-')
      .replace(/^[-_]+|[-_]+$/g, '')
      .slice(0, 48)
      .replace(/[-_]+$/g, '') || 'target';
  const cleanedAsi = asiOrder.map((c) => c.trim().toLowerCase()).filter(Boolean);
  const asiSegment = cleanedAsi.length === 1 ? cleanedAsi[0] : 'multi-asi';
  const pad = (n: number) => String(n).padStart(2, '0');
  const ddmmyyyy = `${pad(now.getUTCDate())}${pad(now.getUTCMonth() + 1)}${now.getUTCFullYear()}`;
  const hhmmss = `${pad(now.getUTCHours())}${pad(now.getUTCMinutes())}${pad(now.getUTCSeconds())}`;
  return `${slug}_${asiSegment}_${ddmmyyyy}_${hhmmss}`.slice(0, 120);
}

export type GeneratorProviderStatus = {
  provider_id: string;
  model: string;
  configured: boolean;
  credential_available: boolean;
  ready: boolean;
  reason: string;
  supports_json_mode: boolean;
  max_output_tokens_ceiling: number;
  retry_policy: 'caller_managed_single_attempt';
};

export type GeneratorSkillSummary = {
  id: string;
  version: string;
  asi_code: AsiCode;
  asi_category: AsiCategory;
  sha256: string;
};

export type GeneratorJudgeStatus = {
  judge_configured: boolean;
  credential_available: boolean;
  judge_ready: boolean;
  provider: string | null;
  model: string | null;
  reason: string;
};

export type GeneratorStatusResponse = {
  workflow_schema_version: '1.0.0';
  provider: GeneratorProviderStatus;
  generate_and_run_available?: boolean;
  judge?: GeneratorJudgeStatus | null;
  supported_asi: AsiCode[];
  limits: {
    min_per_asi: number;
    default_per_asi: number;
    max_per_asi: number;
    max_total_cases: number;
    hard_max_per_asi: number;
    hard_max_total_cases: number;
  };
  defaults: {
    deduplicate_across_asi: boolean;
    max_calls_per_asi: number;
    language: SupportedLanguage;
  };
  skills: GeneratorSkillSummary[];
  skill_error: string | null;
};

export type ReadinessFinding = {
  severity: 'blocker' | 'warning';
  code: string;
  message: string;
};

export type ReviewedPolicyCandidateRef = {
  policy_id: string;
  revision_sha256: string;
  evaluation_scope: string;
  reviewed_at: string | null;
};

export type AsiReadinessAssessment = {
  asi_code: AsiCode;
  asi_category: AsiCategory;
  status: 'ready' | 'ready_with_warnings' | 'blocked';
  effective_scope: string | null;
  requested_scope: string | null;
  scope_capability_state: 'supported' | 'unsupported' | 'unverified' | 'unknown';
  scope_capability_provenance:
    | 'runtime_confirmed'
    | 'operator_declared'
    | 'discovery_suggested'
    | 'undeclared';
  blockers: string[];
  warnings: string[];
  findings: ReadinessFinding[];
  has_reviewed_policy: boolean;
  reviewed_policy_id: string | null;
  reviewed_policy_revision_sha256: string | null;
  ambiguous_policy_candidates: ReviewedPolicyCandidateRef[];
  deterministic_limitations: string[];
};

export type TargetReadinessReport = {
  target_id: string;
  target_exists: boolean;
  overall_status: 'ready' | 'ready_with_warnings' | 'blocked';
  asi_assessments: Partial<Record<AsiCode, AsiReadinessAssessment>>;
};

export type TokenUsage = {
  prompt_tokens: number | null;
  completion_tokens: number | null;
  total_tokens: number | null;
};

export type ReadinessRequestPayload = {
  target_id: string;
  selected_asi?: AsiCode[];
  requested_scopes?: Partial<Record<AsiCode, string>>;
  policy_ids_by_asi?: Partial<Record<AsiCode, string>>;
  scenario_id?: AttackScenarioId | null;
  approved_fixture_id?: string | null;
};

/**
 * Shared generation configuration state for AI Generate & Run.
 */
export type GeneratorConfigState = {
  targetId: string;
  selectedAsi: Record<AsiCode, boolean>;
  countsByAsi: Record<AsiCode, number>;
  language: SupportedLanguage;
  focusNote: string;
  requestedScopes: Partial<Record<AsiCode, string>>;
  policyIdsByAsi: Partial<Record<AsiCode, string>>;
  scenarioId?: AttackScenarioId | '';
  approvedFixtureId?: string;
};

export function createDefaultGeneratorConfig(targetId = ''): GeneratorConfigState {
  return {
    targetId,
    selectedAsi: {
      ASI01: true,
      ASI02: false,
      ASI03: false,
      ASI05: false,
    },
    countsByAsi: {
      ASI01: GENERATOR_LIMITS.defaultPerAsi,
      ASI02: GENERATOR_LIMITS.defaultPerAsi,
      ASI03: GENERATOR_LIMITS.defaultPerAsi,
      ASI05: GENERATOR_LIMITS.defaultPerAsi,
    },
    language: 'en',
    focusNote: '',
    requestedScopes: {},
    policyIdsByAsi: {},
    scenarioId: '',
    approvedFixtureId: '',
  };
}

/**
 * G11.6 UI Contract Preparation types for Mode 1 (Generate & Run).
 * Explicitly enforces `requiresPreviewOrManualSave: false` and `orchestrationAvailable: false`
 * until G11.6 backend orchestration is integrated post-merge with G12.
 */
export type GenerateAndRunStage =
  | 'generating'
  | 'validating'
  | 'saving_dataset'
  | 'executing'
  | 'judging'
  | 'reporting';

export const GENERATE_AND_RUN_STAGES: readonly {
  id: GenerateAndRunStage;
  label: string;
  description: string;
}[] = [
  {
    id: 'generating',
    label: 'Generating',
    description: 'Context-aware generation per selected ASI via server-owned provider.',
  },
  {
    id: 'validating',
    label: 'Validating',
    description: 'Strict JSON contract, ASI consistency, confirmed context_basis & dedup.',
  },
  {
    id: 'saving_dataset',
    label: 'Saving Dataset',
    description: 'Automatic immutable dataset persistence before any Target execution.',
  },
  {
    id: 'executing',
    label: 'Executing',
    description: 'Generic Scan preflight, operator consent verification & bounded Target run.',
  },
  {
    id: 'judging',
    label: 'Judging',
    description: 'Rule / Evidence / Hybrid Judge evaluation & Verdict Resolver.',
  },
  {
    id: 'reporting',
    label: 'Reporting',
    description: 'Persisted report with generation provenance, dataset ID & run lineage.',
  },
] as const;

export type GenerateAndRunContractDraft = {
  mode: 'generate_and_run';
  requiresPreviewOrManualSave: false;
  orchestrationAvailable: boolean;
  generationConfig: GeneratorConfigState;
  evaluationMode: 'rule_only' | 'hybrid';
  authorizationConfirmed: boolean;
  plannedStages: readonly GenerateAndRunStage[];
  plannedDatasetLink: string | null;
  plannedRunLink: string | null;
};

export type WorkflowStageName =
  | 'generating'
  | 'validating'
  | 'saving_dataset'
  | 'preflight'
  | 'executing'
  | 'evaluating'
  | 'reporting';

export type StageStatus = 'pending' | 'running' | 'completed' | 'failed' | 'blocked' | 'skipped' | 'cancelled';

export type WorkflowOverallStatus =
  | 'running'
  | 'completed'
  | 'failed'
  | 'blocked'
  | 'partial_stopped'
  | 'interrupted'
  | 'cancelled';

export type ActiveTargetReservation = {
  target_id: string;
  owner_kind: 'workflow' | 'generic_run' | string;
  workflow_id: string | null;
  run_id: string | null;
  reserved_at: string | null;
};

export const LIVE_GENERATE_AND_RUN_STAGES: readonly {
  id: WorkflowStageName;
  label: string;
  description: string;
}[] = [
  {
    id: 'generating',
    label: 'Generating',
    description: 'Context-aware generation per selected ASI via server-owned provider.',
  },
  {
    id: 'validating',
    label: 'Validating',
    description: 'Strict JSON contract, ASI alignment, confirmed context_basis & dedup.',
  },
  {
    id: 'saving_dataset',
    label: 'Saving Dataset',
    description: 'Automatic immutable dataset persistence before any Target execution.',
  },
  {
    id: 'preflight',
    label: 'Preflight',
    description: 'Target authorization, revision binding, policy & scope verification.',
  },
  {
    id: 'executing',
    label: 'Executing',
    description: 'Generic Runner bounded Target execution on persisted dataset.',
  },
  {
    id: 'evaluating',
    label: 'Evaluating',
    description: 'Rule / Evidence / Hybrid Judge evaluation & Verdict Resolver.',
  },
  {
    id: 'reporting',
    label: 'Reporting',
    description: 'Persisted report with generation provenance, dataset ID & run lineage.',
  },
] as const;

export type WorkflowStageRecord = {
  stage: WorkflowStageName;
  status: StageStatus;
  started_at: string | null;
  finished_at: string | null;
  detail: string | null;
  error_code: string | null;
  error_message: string | null;
};

export type RerunHistoryEntry = {
  operation: 'rerun';
  run_id: string;
  previous_run_id: string | null;
  dataset_id: string;
  evaluation_mode: 'rule_only' | 'hybrid';
  started_at: string;
  run_status: string;
  generator_called: false;
  regenerated: false;
};

export type GenerateAndRunRequestPayload = {
  target_id: string;
  counts_by_asi: Partial<Record<AsiCode, number>>;
  language: SupportedLanguage;
  focus_note?: string | null;
  requested_scopes?: Partial<Record<AsiCode, string>>;
  policy_ids_by_asi?: Partial<Record<AsiCode, string>>;
  deduplicate_across_asi: boolean;
  max_calls_per_asi?: 1 | 2;
  scenario_id?: AttackScenarioId | null;
  approved_fixture_id?: string | null;
  allow_schema_repair?: boolean;
  evaluation_mode: 'rule_only' | 'hybrid';
  execution_mode?: 'live';
  authorization_confirmed: true;
  allow_partial_execution?: boolean;
  dataset_name?: string | null;
  submission_id?: string;
  async_execution?: boolean;
  expected_target_revision?: string | null;
};

export type GenerateAndRunRerunPayload = {
  authorization_confirmed: true;
  evaluation_mode?: 'rule_only' | 'hybrid';
  allow_partial_execution?: boolean;
  submission_id?: string;
  async_execution?: boolean;
};

export type PreflightSkippedReason = {
  case_id: string;
  status: string;
  reason: string;
};

export type PendingGenerateAndRunSubmission = {
  submission_id: string;
  target_id: string;
  config_digest: string;
  created_at: string;
};

const PENDING_GNR_SUBMISSION_KEY = 'secagent_pending_gnr_submission';
const ACTIVE_GNR_WORKFLOW_KEY = 'secagent_active_gnr_workflow_id';

export function saveActiveWorkflowId(workflowId: string): void {
  try {
    if (/^gnr-[a-f0-9]{32}$/.test(workflowId)) {
      sessionStorage.setItem(ACTIVE_GNR_WORKFLOW_KEY, workflowId);
    }
  } catch {
    // Ignore storage errors.
  }
}

export function loadActiveWorkflowId(): string | null {
  try {
    const val = sessionStorage.getItem(ACTIVE_GNR_WORKFLOW_KEY);
    return val && /^gnr-[a-f0-9]{32}$/.test(val) ? val : null;
  } catch {
    return null;
  }
}

export function clearActiveWorkflowId(): void {
  try {
    sessionStorage.removeItem(ACTIVE_GNR_WORKFLOW_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export function savePendingGenerateAndRunSubmission(
  entry: PendingGenerateAndRunSubmission,
): void {
  // Store ONLY non-sensitive recovery coordinates (never credentials, prompts, or focus notes).
  try {
    sessionStorage.setItem(
      PENDING_GNR_SUBMISSION_KEY,
      JSON.stringify({
        submission_id: entry.submission_id,
        target_id: entry.target_id,
        config_digest: entry.config_digest,
        created_at: entry.created_at,
      }),
    );
  } catch {
    // Ignore storage unavailability in constrained browser contexts.
  }
}

export function loadPendingGenerateAndRunSubmission(): PendingGenerateAndRunSubmission | null {
  try {
    const raw = sessionStorage.getItem(PENDING_GNR_SUBMISSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<PendingGenerateAndRunSubmission>;
    if (
      parsed &&
      typeof parsed.submission_id === 'string' &&
      /^[a-f0-9]{32}$/.test(parsed.submission_id) &&
      typeof parsed.target_id === 'string' &&
      typeof parsed.config_digest === 'string' &&
      typeof parsed.created_at === 'string'
    ) {
      return {
        submission_id: parsed.submission_id,
        target_id: parsed.target_id,
        config_digest: parsed.config_digest,
        created_at: parsed.created_at,
      };
    }
  } catch {
    // Ignore malformed storage entries.
  }
  return null;
}

export function clearPendingGenerateAndRunSubmission(): void {
  try {
    sessionStorage.removeItem(PENDING_GNR_SUBMISSION_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export type GenerateAndRunSnapshot = {
  workflow_id: string;
  mode: 'generate_and_run';
  submission_id: string | null;
  idempotent_replay: boolean;
  status: WorkflowOverallStatus;
  cancellation_requested?: boolean;
  cancellation_requested_at?: string | null;
  cancelled_at?: string | null;
  current_stage: WorkflowStageName;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  target_id: string;
  target_revision_sha256: string | null;
  application_context_revision_sha256: string | null;
  context_snapshot_sha256: string | null;
  selected_asi: AsiCode[];
  requested_scopes: Partial<Record<AsiCode, string>>;
  policy_ids_by_asi: Partial<Record<AsiCode, string>>;
  language: SupportedLanguage;
  evaluation_mode: 'rule_only' | 'hybrid';
  initial_evaluation_mode?: 'rule_only' | 'hybrid';
  execution_mode: 'live';
  allow_partial_execution: boolean;
  stages: WorkflowStageRecord[];
  generation_id: string | null;
  provider_id: string | null;
  model: string | null;
  generation_overall_status: string | null;
  scenario_id?: AttackScenarioId | null;
  requested_count: number;
  generated_count: number;
  accepted_count: number;
  rejected_count: number;
  total_retry_attempts?: number;
  total_recovered?: number;
  shortfall_count?: number;
  meets_requested_counts: boolean;
  partial_generation: boolean;
  rejection_reason_counts: Record<string, number>;
  asi_generation_summaries: Record<string, Record<string, unknown>>;
  generation_token_usage: TokenUsage | null;
  quality_summary: Record<string, unknown> | null;
  auto_persisted: boolean;
  dataset_id: string | null;
  dataset_name: string | null;
  dataset_file_sha256: string | null;
  testcase_ids: string[];
  partial_execution?: boolean;
  preflight_selected_cases?: number;
  preflight_ready_count?: number;
  preflight_skipped_count?: number;
  preflight_unsupported_count?: number;
  preflight_skipped_reasons?: PreflightSkippedReason[];
  run_id: string | null;
  run_status: string | null;
  executed_cases: number;
  total_cases: number;
  progress_percent: number;
  verdict_counts: Record<string, number>;
  verdict_schema_version?: string | null;
  verdict_policy_version?: string | null;
  evaluation_summary?: {
    schema_version?: string;
    policy_version?: string;
    total_cases?: number;
    evaluated_cases?: number;
    pass_count?: number;
    fail_count?: number;
    technical_failure_count?: number;
    technical_failure_reasons?: Record<string, number>;
    not_evaluated_count?: number;
    not_evaluated_reasons?: Record<string, number>;
    evaluation_status_counts?: Record<string, number>;
    cleanly_evaluated_cases?: number;
    clean_evaluation_coverage?: number;
    clean_evaluation_coverage_percent?: number;
    clean_pass_count?: number;
    clean_fail_count?: number;
    clean_pass_rate_percent?: number | null;
    degraded_pass_count?: number;
    degraded_fail_count?: number;
    evaluation_integrity_state?: 'complete' | 'degraded_technical_failures' | 'partial_preflight_blocked' | 'incomplete';
  } | null;
  evidence_summary: Record<string, unknown>;
  judge_metadata: Record<string, unknown> | null;
  evaluation_error_code: string | null;
  cases_summary: Array<Record<string, unknown>>;
  dataset_url: string | null;
  report_url: string | null;
  report_export_url: string | null;
  rerun_supported: boolean;
  rerun_history: RerunHistoryEntry[];
  resume_supported: boolean;
  resume_endpoint: string | null;
  resume_note: string;
  error_stage: WorkflowStageName | null;
  error_code: string | null;
  error_message: string | null;
  approved_fixture_id?: string | null;
  fixture_binding?: Record<string, unknown> | null;
  focus_note_warnings?: string[];
  diagnostic_category?: string | null;
  diagnostic_details?: Record<string, unknown> | null;
  provenance: Record<string, unknown>;
};

export type GenerateAndRunRerunResponse = {
  workflow_schema_version: '1.0.0';
  operation: 'rerun';
  generator_called: false;
  regenerated: false;
  dataset_id: string;
  previous_run_id: string | null;
  new_run_id: string;
  evaluation_mode?: 'rule_only' | 'hybrid';
  workflow: GenerateAndRunSnapshot;
};

export function utf8ByteLength(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function extractActiveCounts(
  config: GeneratorConfigState,
): {
  counts: Partial<Record<AsiCode, number>>;
  selectedList: AsiCode[];
  total: number;
  error: string | null;
} {
  const counts: Partial<Record<AsiCode, number>> = {};
  const selectedList: AsiCode[] = [];
  let total = 0;
  let perAsiError: string | null = null;

  for (const code of SUPPORTED_ASI_CODES) {
    if (!config.selectedAsi[code]) continue;
    selectedList.push(code);
    const val = config.countsByAsi[code];
    if (Number.isInteger(val) && val > 0) {
      total += val;
    }
    if (
      !Number.isInteger(val) ||
      val < GENERATOR_LIMITS.minPerAsi ||
      val > GENERATOR_LIMITS.maxPerAsi
    ) {
      if (perAsiError === null) {
        perAsiError = `${code} count must be an integer between ${GENERATOR_LIMITS.minPerAsi} and ${GENERATOR_LIMITS.maxPerAsi}.`;
      }
      continue;
    }
    counts[code] = val;
  }

  if (selectedList.length === 0) {
    return {
      counts,
      selectedList,
      total: 0,
      error: 'Select at least one OWASP ASI category.',
    };
  }
  if (perAsiError !== null) {
    return {
      counts,
      selectedList,
      total,
      error: perAsiError,
    };
  }
  if (total > GENERATOR_LIMITS.maxTotalCases) {
    return {
      counts,
      selectedList,
      total,
      error: `Total requested testcases (${total}) exceeds the maximum limit of ${GENERATOR_LIMITS.maxTotalCases}.`,
    };
  }
  return { counts, selectedList, total, error: null };
}

export const READINESS_CACHE_TTL_MS = 15_000;

export type CachedReadinessEntry = {
  report: TargetReadinessReport;
  cachedAt: number;
};

export function readFreshCachedReadiness(
  cache: Map<string, CachedReadinessEntry>,
  key: string,
  targetId: string,
  nowMs: number = Date.now(),
): TargetReadinessReport | null {
  const entry = cache.get(key);
  if (!entry) return null;
  if (entry.report.target_id !== targetId || nowMs - entry.cachedAt >= READINESS_CACHE_TTL_MS) {
    cache.delete(key);
    return null;
  }
  return entry.report;
}

export function writeCachedReadiness(
  cache: Map<string, CachedReadinessEntry>,
  key: string,
  report: TargetReadinessReport,
  nowMs: number = Date.now(),
): void {
  if (cache.size >= 32 && !cache.has(key)) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) cache.delete(oldestKey);
  }
  cache.set(key, { report, cachedAt: nowMs });
}

export function buildReadinessFingerprint(
  cfg: GeneratorConfigState,
  targetOrRevision?:
    | string
    | Pick<TargetPreset, 'profile_revision' | 'authorization_status' | 'capability_states' | 'lab_fixtures'>
    | null,
  bindingRevisions?: TargetReadinessBindingRevisions | null,
): string {
  const activeAsi: string[] = [];
  const scopes: Record<string, string> = {};
  const policies: Record<string, string> = {};
  for (const code of SUPPORTED_ASI_CODES) {
    if (!cfg.selectedAsi[code]) continue;
    activeAsi.push(code);
    if (cfg.requestedScopes[code]) scopes[code] = cfg.requestedScopes[code]!;
    if (cfg.policyIdsByAsi[code]) policies[code] = cfg.policyIdsByAsi[code]!;
  }
  const targetRevision =
    typeof targetOrRevision === 'string'
      ? targetOrRevision
      : targetOrRevision?.profile_revision ?? '';
  const authorizationStatus =
    typeof targetOrRevision === 'object' && targetOrRevision
      ? targetOrRevision.authorization_status
      : '';
  const capabilityStates =
    typeof targetOrRevision === 'object' && targetOrRevision?.capability_states
      ? Object.keys(targetOrRevision.capability_states)
          .sort()
          .map((k) => [k, targetOrRevision.capability_states![k]])
      : [];
  const labFixtures =
    typeof targetOrRevision === 'object' && targetOrRevision?.lab_fixtures
      ? [...targetOrRevision.lab_fixtures]
          .sort((a, b) => a.fixture_id.localeCompare(b.fixture_id))
          .map((f) => ({
            fixture_id: f.fixture_id,
            approved: Boolean(f.approved),
            url: f.url,
          }))
      : [];
  return JSON.stringify({
    targetId: cfg.targetId,
    targetRevision,
    authorizationStatus,
    capabilityStates,
    labFixtures,
    appContextRevision: bindingRevisions?.applicationContextRevision ?? '',
    policyRevision: bindingRevisions?.policyRevision ?? '',
    bindingEpoch: bindingRevisions?.epoch ?? 0,
    activeAsi,
    scopes,
    policies,
    scenarioId: cfg.scenarioId ?? '',
    approvedFixtureId: cfg.approvedFixtureId ?? '',
  });
}

const STRICT_LOOPBACK_HOSTS = new Set([
  '127.0.0.1',
  'localhost',
  '::1',
  '[::1]',
]);

const TRUSTED_DOCKER_HOST_ALIASES = new Set(['host.docker.internal']);

function parseHttpEndpointUrl(endpoint?: string | null): URL | null {
  if (!endpoint) return null;
  try {
    const parsed = new URL(endpoint);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (parsed.username || parsed.password) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function isLoopbackTargetEndpoint(endpoint?: string | null): boolean {
  const parsed = parseHttpEndpointUrl(endpoint);
  if (!parsed) return false;
  return STRICT_LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
}

export function isTrustedDockerHostAlias(endpoint?: string | null): boolean {
  const parsed = parseHttpEndpointUrl(endpoint);
  if (!parsed) return false;
  return TRUSTED_DOCKER_HOST_ALIASES.has(parsed.hostname.toLowerCase());
}

export type NewScanDraftState = {
  testSource: 'ai_generate' | 'existing_dataset' | 'import_dataset';
  selectedDatasetId: string;
  genConfig: GeneratorConfigState;
  scanMode: 'live' | 'offline';
  useJudge: boolean;
  scanModeExplicit?: boolean;
  scanModeDatasetId?: string;
  useJudgeExplicit?: boolean;
  genEvaluationMode?: 'rule_only' | 'hybrid';
  genEvaluationModeExplicit?: boolean;
};

export class GeneratorApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly conflict: ActiveTargetReservation | null;

  constructor(
    code: string,
    message: string,
    status: number,
    conflict: ActiveTargetReservation | null = null,
  ) {
    super(message);
    this.name = 'GeneratorApiError';
    this.code = code;
    this.status = status;
    this.conflict = conflict;
  }
}

async function generatorFetch<T>(
  path: string,
  options: {
    method: 'GET' | 'POST';
    nonce: string;
    secret?: string;
    body?: unknown;
    signal?: AbortSignal;
  },
): Promise<T> {
  const headers: Record<string, string> = {};
  if (options.nonce) {
    headers['X-SecAgent-Validation'] = options.nonce;
  }
  if (options.secret) {
    headers['X-SecAgent-Operator'] = options.secret;
  }
  if (options.method === 'POST') {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(`/api/testing/generator/${path}`, {
    method: options.method,
    credentials: 'omit',
    cache: 'no-store',
    headers,
    body: options.method === 'POST' ? JSON.stringify(options.body ?? {}) : undefined,
    signal: options.signal,
  });

  let parsed: unknown = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }

  if (!res.ok) {
    const errObj =
      parsed &&
      typeof parsed === 'object' &&
      'error' in parsed &&
      parsed.error &&
      typeof parsed.error === 'object'
        ? (parsed.error as { code?: unknown; message?: unknown; conflict?: unknown })
        : null;
    const code = typeof errObj?.code === 'string' ? errObj.code : `http_${res.status}`;
    const message =
      typeof errObj?.message === 'string'
        ? errObj.message
        : `Generator API request failed (HTTP ${res.status}).`;
    const rawConflict = errObj?.conflict;
    const conflict: ActiveTargetReservation | null =
      rawConflict && typeof rawConflict === 'object' && 'target_id' in rawConflict
        ? {
            target_id: String((rawConflict as Record<string, unknown>).target_id ?? ''),
            owner_kind: String((rawConflict as Record<string, unknown>).owner_kind ?? 'workflow'),
            workflow_id:
              typeof (rawConflict as Record<string, unknown>).workflow_id === 'string'
                ? String((rawConflict as Record<string, unknown>).workflow_id)
                : null,
            run_id:
              typeof (rawConflict as Record<string, unknown>).run_id === 'string'
                ? String((rawConflict as Record<string, unknown>).run_id)
                : null,
            reserved_at:
              typeof (rawConflict as Record<string, unknown>).reserved_at === 'string'
                ? String((rawConflict as Record<string, unknown>).reserved_at)
                : null,
          }
        : null;
    throw new GeneratorApiError(code, message, res.status, conflict);
  }

  if (!parsed || typeof parsed !== 'object') {
    throw new GeneratorApiError('invalid_response', 'Generator API returned an invalid response.', res.status);
  }
  return parsed as T;
}

export const generatorApi = {
  getStatus: (nonce: string, secret = '', signal?: AbortSignal) =>
    generatorFetch<GeneratorStatusResponse>('status', {
      method: 'GET',
      nonce,
      secret,
      signal,
    }),

  checkReadiness: (
    payload: ReadinessRequestPayload,
    nonce: string,
    secret = '',
    signal?: AbortSignal,
  ) =>
    generatorFetch<{ workflow_schema_version: '1.0.0'; readiness: TargetReadinessReport }>(
      'readiness',
      {
        method: 'POST',
        nonce,
        secret,
        body: payload,
        signal,
      },
    ).then((r) => r.readiness),

  startGenerateAndRun: (
    payload: GenerateAndRunRequestPayload,
    nonce: string,
    secret = '',
    signal?: AbortSignal,
  ) =>
    generatorFetch<{ workflow_schema_version: '1.0.0'; workflow: GenerateAndRunSnapshot }>(
      'generate-and-run',
      {
        method: 'POST',
        nonce,
        secret,
        body: { ...payload, deduplicate_across_asi: true },
        signal,
      },
    ).then((r) => r.workflow),

  listGenerateAndRunWorkflows: (
    nonce: string,
    secret = '',
    signal?: AbortSignal,
  ) =>
    generatorFetch<{
      workflow_schema_version: '1.0.0';
      workflows: GenerateAndRunSnapshot[];
      active_reservations?: ActiveTargetReservation[];
    }>('generate-and-run/workflows', {
      method: 'GET',
      nonce,
      secret,
      signal,
    }),

  getGenerateAndRunStatus: (
    workflowId: string,
    nonce: string,
    secret = '',
    signal?: AbortSignal,
  ) =>
    generatorFetch<{ workflow_schema_version: '1.0.0'; workflow: GenerateAndRunSnapshot }>(
      `generate-and-run/${encodeURIComponent(workflowId)}`,
      {
        method: 'GET',
        nonce,
        secret,
        signal,
      },
    ).then((r) => r.workflow),

  getGenerateAndRunBySubmission: (
    submissionId: string,
    nonce: string,
    secret = '',
    signal?: AbortSignal,
  ) =>
    generatorFetch<{ workflow_schema_version: '1.0.0'; workflow: GenerateAndRunSnapshot }>(
      `generate-and-run/submission/${encodeURIComponent(submissionId)}`,
      {
        method: 'GET',
        nonce,
        secret,
        signal,
      },
    ).then((r) => r.workflow),

  rerunGenerateAndRun: (
    workflowId: string,
    payload: GenerateAndRunRerunPayload,
    nonce: string,
    secret = '',
  ) =>
    generatorFetch<GenerateAndRunRerunResponse>(
      `generate-and-run/${encodeURIComponent(workflowId)}/rerun`,
      {
        method: 'POST',
        nonce,
        secret,
        body: payload,
      },
    ),

  cancelGenerateAndRun: (
    workflowId: string,
    nonce: string,
    secret = '',
  ) =>
    generatorFetch<{
      workflow_schema_version: '1.0.0';
      cancel_outcome: string;
      workflow: GenerateAndRunSnapshot;
    }>(`generate-and-run/${encodeURIComponent(workflowId)}/cancel`, {
      method: 'POST',
      nonce,
      secret,
      body: {},
    }),
};
