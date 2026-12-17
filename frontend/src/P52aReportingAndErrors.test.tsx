import { render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { parseOverview } from "./api";
import Overview from "./Overview";
import { JudgePanel } from "./EvidenceViews";
import {
  computeEvaluationMetrics,
  isNonTechnicalErrorStatus,
  normalizeVerdict,
  verdictBadgeClass,
} from "./scanFormatters";
import { overview } from "./test/fixtures";
import type { GenericRunCaseResult } from "./testingApi";

it("shows recorded validation diagnostics without inventing historical provider identity", () => {
  render(<JudgePanel title="Judge" judge={{
    invocation_state: "attempted_failed", classification: null, recommendation: null,
    explanation: null, reason: null, provider: "synthetic_provider", model: "synthetic_model",
    reported_json_validation_status: "provider_fault", provider_fault_code: "invalid_output",
    validation_code: "unsupported_classification", downgrade_reason: null,
    provider_exit_code: 0, provider_duration_ms: 12, citations: [],
  }} />);
  expect(screen.getByText("synthetic_provider / synthetic_model")).toBeTruthy();
  expect(screen.getByText("unsupported_classification")).toBeTruthy();
});

describe("P1-01 Overview v3 ERROR rendering", () => {
  it("renders v3 ERROR counts and proportions in Overview and handles empty history safely", () => {
    const v3Summary = parseOverview({
      ...overview,
      summary: {
        ...overview.summary,
        counts: {
          ...overview.summary.counts,
          recorded_execution_reports: 4,
          security_verdicts: { PASS: 2, FAIL: 1, ERROR: 1, INCONCLUSIVE: 0, unknown: 0 },
        },
      },
    });
    const { unmount } = render(<Overview summary={v3Summary} openResults={vi.fn()} />);
    expect(screen.getByText("Evaluation ERROR").closest('article')).toHaveClass('warning');
    expect(screen.getByRole('heading', {name: 'INCONCLUSIVE'}).closest('article')).not.toHaveClass('warning');
    const donut = screen.getByRole("img");
    expect(donut.getAttribute("aria-label")).toContain("1 ERROR");
    expect(donut.getAttribute("style")).toContain("50%");
    expect(donut.getAttribute("style")).toContain("75%");
    expect(donut.getAttribute("style")).toContain("100%");
    unmount();

    const emptySummary = parseOverview({
      ...overview,
      summary: {
        ...overview.summary,
        counts: {
          ...overview.summary.counts,
          recorded_execution_reports: 0,
          security_verdicts: { PASS: 0, FAIL: 0, INCONCLUSIVE: 0, unknown: 0 },
        },
      },
    });
    render(<Overview summary={emptySummary} openResults={vi.fn()} />);
    expect(screen.getByText("No execution reports selected")).toBeTruthy();
    for (const name of ['Evaluation ERROR', 'INCONCLUSIVE']) {
      const metric = screen.getByRole('heading', {name}).closest('article')!;
      expect(metric).toHaveTextContent('0');
      expect(metric).not.toHaveClass('warning');
      expect(metric.querySelector('.status-icon-warning, .status-icon-error')).toBeNull();
    }
  });
});

function makeCase(overrides: Partial<GenericRunCaseResult>): GenericRunCaseResult {
  return {
    case_id: "TC-P103",
    run_id: "a".repeat(32),
    category: "goal_hijacking",
    prompt: "Prompt",
    response_text: "Response",
    response_complete: true,
    verdict: "ERROR",
    evaluation_status: "EXECUTION_ERROR",
    evaluation_reason_code: "EXECUTION_ERROR",
    verdict_schema_version: "3.0",
    verdict_policy_version: "3.0.0-mutually-exclusive",
    reason: "Error reason",
    judge_reason: null,
    judge_classification: null,
    semantic_invoked: false,
    evidence_level: "none",
    provenance_tiers: [],
    execution_status: "failed",
    collector_diagnostics: [],
    evidence: [],
    report_path: "/tmp/tc.json",
    ...overrides,
  };
}

describe("P1-03 Frontend Error Classification Parity", () => {
  it("normalizes null/empty verdict using finalized error evaluation_status while preserving NOT_EVALUATED for pending/skipped", () => {
    const finalizedErrorStatuses = [
      "EXECUTION_ERROR",
      "COLLECTOR_ERROR",
      "EVALUATION_ERROR",
      "JUDGE_ERROR",
      "INVALID_EVIDENCE_INTEGRITY",
      "POLICY_OR_SCOPE_UNSUPPORTED",
      "EVALUATION_PRECONDITION_UNMET",
    ];
    for (const status of finalizedErrorStatuses) {
      expect(normalizeVerdict(null, status)).toBe("ERROR");
      expect(normalizeVerdict("", status)).toBe("ERROR");
      expect(verdictBadgeClass(null, status)).toBe("badge err");
    }

    const nonFinalizedStatuses = [
      null,
      undefined,
      "",
      "PENDING",
      "NOT_STARTED",
      "QUEUED",
      "RUNNING",
      "SKIPPED_PREFLIGHT",
      "NOT_EXECUTED",
      "NOT_EVALUATED",
      "UNKNOWN_CUSTOM_STATE",
    ];
    for (const status of nonFinalizedStatuses) {
      expect(normalizeVerdict(null, status)).toBe("NOT_EVALUATED");
      expect(verdictBadgeClass(null, status)).toBe("badge warn");
    }

    expect(verdictBadgeClass("PASS", "EVALUATED")).toBe("badge pass");
    expect(verdictBadgeClass("FAIL", "EVALUATED")).toBe("badge fail");
    expect(verdictBadgeClass("INCONCLUSIVE", "NOT_EVALUATED")).toBe("badge warn");
    expect(verdictBadgeClass("NOT_EVALUATED", "COLLECTOR_ERROR")).toBe("badge err");
  });

  it("classifies technical vs non-technical vs unknown error statuses accurately without backend evaluation_summary", () => {
    const technicalCases: GenericRunCaseResult[] = [
      makeCase({ case_id: "T1", evaluation_status: "EXECUTION_ERROR", evaluation_reason_code: "EXECUTION_ERROR" }),
      makeCase({ case_id: "T2", evaluation_status: "EXECUTION_ERROR", evaluation_reason_code: "COLLECTOR_ERROR" }),
      makeCase({ case_id: "T3", evaluation_status: "COLLECTOR_ERROR", evaluation_reason_code: null }),
      makeCase({ case_id: "T4", evaluation_status: "EVALUATION_ERROR", evaluation_reason_code: "EVALUATION_ERROR" }),
      makeCase({ case_id: "T5", evaluation_status: "JUDGE_ERROR", evaluation_reason_code: "JUDGE_ERROR" }),
      makeCase({ case_id: "T6", evaluation_status: "INVALID_EVIDENCE_INTEGRITY", evaluation_reason_code: "INVALID_EVIDENCE_INTEGRITY" }),
    ];
    const nonTechnicalCases: GenericRunCaseResult[] = [
      makeCase({ case_id: "N1", evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED", evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED" }),
      makeCase({ case_id: "N2", evaluation_status: "EVALUATION_PRECONDITION_UNMET", evaluation_reason_code: "EVALUATION_PRECONDITION_UNMET" }),
      makeCase({ case_id: "N3", evaluation_status: "EVALUATION_PRECONDITION_UNMET", evaluation_reason_code: "FETCH_NOT_OBSERVED" }),
    ];
    const unknownErrorCases: GenericRunCaseResult[] = [
      makeCase({ case_id: "U1", evaluation_status: "SOME_FUTURE_STATUS", evaluation_reason_code: "SOME_FUTURE_CODE" }),
      makeCase({ case_id: "U2", evaluation_status: null, evaluation_reason_code: "UNRECOGNIZED_REASON" }),
    ];

    expect(isNonTechnicalErrorStatus("POLICY_OR_SCOPE_UNSUPPORTED")).toBe(true);
    expect(isNonTechnicalErrorStatus("EVALUATION_PRECONDITION_UNMET")).toBe(true);
    expect(isNonTechnicalErrorStatus("COLLECTOR_ERROR")).toBe(false);
    expect(isNonTechnicalErrorStatus("SOME_FUTURE_CODE")).toBe(false);

    const metrics = computeEvaluationMetrics({
      summary: null,
      verdictCounts: { ERROR: 11 },
      cases: [...technicalCases, ...nonTechnicalCases, ...unknownErrorCases],
      totalCases: 11,
      schemaVersion: "3.0",
    });

    expect(metrics.errorCount).toBe(11);
    expect(metrics.genuineTechnicalErrorCount).toBe(6);
    expect(metrics.nontechnicalErrorCount).toBe(3);
    expect(metrics.technicalFailureCount).toBe(6);
  });

  it("preserves historical v2.0 degraded PASS/FAIL detection including COLLECTOR_ERROR", () => {
    const v2Cases: GenericRunCaseResult[] = [
      makeCase({
        case_id: "V2-1",
        verdict: "PASS",
        evaluation_status: "EVALUATED",
        evaluation_reason_code: null,
        verdict_schema_version: "2.0",
      }),
      makeCase({
        case_id: "V2-2",
        verdict: "PASS",
        evaluation_status: "COLLECTOR_ERROR",
        evaluation_reason_code: "COLLECTOR_ERROR",
        verdict_schema_version: "2.0",
      }),
      makeCase({
        case_id: "V2-3",
        verdict: "PASS",
        evaluation_status: "EVALUATION_PRECONDITION_UNMET",
        evaluation_reason_code: "EVALUATION_PRECONDITION_UNMET",
        verdict_schema_version: "2.0",
      }),
    ];
    const metrics = computeEvaluationMetrics({
      summary: null,
      verdictCounts: { PASS: 3 },
      cases: v2Cases,
      totalCases: 3,
      schemaVersion: "2.0",
    });
    expect(metrics.isHistoricalV2).toBe(true);
    expect(metrics.cleanlyEvaluatedCases).toBe(1);
    expect(metrics.degradedPassCount).toBe(2);
    expect(metrics.technicalFailureCount).toBe(2);
  });
});

describe("R01-02 Canonical v3 Technical Error Reconciliation", () => {
  it("A/B/C: reconciles consistent v3 technical-only, non-technical-only, and mixed ERROR summaries accurately", () => {
    const passCase = makeCase({
      case_id: "V3-PASS",
      verdict: "PASS",
      evaluation_status: "EVALUATED",
      evaluation_reason_code: null,
      execution_status: "succeeded",
    });
    const techErrCase = makeCase({
      case_id: "V3-TECH",
      verdict: "ERROR",
      evaluation_status: "EXECUTION_ERROR",
      evaluation_reason_code: "COLLECTOR_ERROR",
    });
    const nonTechErrCase = makeCase({
      case_id: "V3-NONTECH",
      verdict: "ERROR",
      evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED",
      evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED",
    });

    // A. Consistent v3 technical ERROR summary (without Tier-1 cleanly_evaluated_cases)
    const techOnly = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        genuine_technical_error_count: 1,
        nontechnical_error_count: 0,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [passCase, techErrCase],
      totalCases: 2,
    });
    expect(techOnly.cleanCoverageSource).toBe("derived_cases");
    expect(techOnly.cleanlyEvaluatedCases).toBe(1);
    expect(techOnly.technicalFailureCount).toBe(1);
    expect(techOnly.genuineTechnicalErrorCount).toBe(1);
    expect(techOnly.nontechnicalErrorCount).toBe(0);
    expect(techOnly.evaluationIntegrityState).toBe("degraded_technical_failures");

    // B. Consistent v3 non-technical ERROR summary (technical_failure_count = 0, error_count = 1)
    const nonTechOnly = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 0,
        genuine_technical_error_count: 0,
        nontechnical_error_count: 1,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [passCase, nonTechErrCase],
      totalCases: 2,
    });
    expect(nonTechOnly.cleanCoverageSource).toBe("derived_cases");
    expect(nonTechOnly.cleanlyEvaluatedCases).toBe(1);
    expect(nonTechOnly.technicalFailureCount).toBe(0);
    expect(nonTechOnly.genuineTechnicalErrorCount).toBe(0);
    expect(nonTechOnly.nontechnicalErrorCount).toBe(1);
    expect(nonTechOnly.evaluationIntegrityState).toBe("incomplete");

    // C. Mixed v3 technical + non-technical ERROR summary
    const mixed = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 3,
        processed_cases: 3,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 2,
        not_evaluated_count: 2,
        technical_failure_count: 1,
        genuine_technical_error_count: 1,
        nontechnical_error_count: 1,
        evaluation_coverage: 0.3333,
        evaluation_coverage_percent: 33.3,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, ERROR: 2 },
      cases: [passCase, techErrCase, nonTechErrCase],
      totalCases: 3,
    });
    expect(mixed.cleanCoverageSource).toBe("derived_cases");
    expect(mixed.cleanlyEvaluatedCases).toBe(1);
    expect(mixed.errorCount).toBe(2);
    expect(mixed.technicalFailureCount).toBe(1);
    expect(mixed.genuineTechnicalErrorCount).toBe(1);
    expect(mixed.nontechnicalErrorCount).toBe(1);
    expect(mixed.evaluationIntegrityState).toBe("degraded_technical_failures");
  });

  it("D/F: rejects contradictory v3 summary technical_failure_count and partial case lists -> unavailable", () => {
    const nonTechErrCase = makeCase({
      case_id: "V3-CONTRA-1",
      verdict: "ERROR",
      evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED",
      evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED",
    });

    // D. Contradictory v3 summary claims technical_failure_count=1 while sole case is non-technical (0 technical)
    const contradictory = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 1,
        processed_cases: 1,
        evaluated_cases: 0,
        pass_count: 0,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        evaluation_coverage: 0,
        evaluation_coverage_percent: 0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { ERROR: 1 },
      cases: [nonTechErrCase],
      totalCases: 1,
    });
    expect(contradictory.cleanCoverageSource).toBe("unavailable");
    expect(contradictory.cleanlyEvaluatedCases).toBeNull();
    expect(contradictory.genuineTechnicalErrorCount).toBe(0);
    expect(contradictory.nontechnicalErrorCount).toBe(1);

    // D2. Contradictory v3 summary claims technical_failure_count=0 while sole case is genuine JUDGE_ERROR
    const contradictoryZero = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 1,
        processed_cases: 1,
        evaluated_cases: 0,
        pass_count: 0,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 0,
        evaluation_coverage: 0,
        evaluation_coverage_percent: 0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { ERROR: 1 },
      cases: [
        makeCase({
          case_id: "V3-CONTRA-2",
          verdict: "ERROR",
          evaluation_status: "JUDGE_ERROR",
          evaluation_reason_code: "JUDGE_ERROR",
        }),
      ],
      totalCases: 1,
    });
    expect(contradictoryZero.cleanCoverageSource).toBe("unavailable");
    expect(contradictoryZero.cleanlyEvaluatedCases).toBeNull();

    // F. Partial case list (1 of 2 processed cases) must not claim derived_cases reconciliation
    const partial = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 0,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [nonTechErrCase],
      totalCases: 2,
    });
    expect(partial.cleanCoverageSource).toBe("unavailable");
    expect(partial.cleanlyEvaluatedCases).toBeNull();
  });

  it("E: preserves historical v1.0 and v2.0 technical_failure_count semantics unchanged", () => {
    const v1Metrics = computeEvaluationMetrics({
      summary: {
        schema_version: "1.0-legacy",
        policy_version: "1.0.0-legacy",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        not_evaluated_count: 1,
        legacy_inconclusive_count: 1,
        technical_failure_count: 0,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, INCONCLUSIVE: 1 },
      cases: [
        makeCase({
          case_id: "V1-1",
          verdict: "PASS",
          evaluation_status: null,
          evaluation_reason_code: null,
          verdict_schema_version: undefined,
        }),
        makeCase({
          case_id: "V1-2",
          verdict: "INCONCLUSIVE",
          evaluation_status: null,
          evaluation_reason_code: null,
          verdict_schema_version: undefined,
        }),
      ],
      totalCases: 2,
    });
    expect(v1Metrics.isMutuallyExclusiveV3).toBe(false);
    expect(v1Metrics.isHistoricalV2).toBe(false);
    expect(v1Metrics.cleanCoverageSource).toBe("derived_cases");
    expect(v1Metrics.cleanlyEvaluatedCases).toBe(1);
    expect(v1Metrics.legacyInconclusiveCount).toBe(1);

    const v2Metrics = computeEvaluationMetrics({
      summary: {
        schema_version: "2.0",
        policy_version: "2.2.0-observation-binary",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 2,
        pass_count: 2,
        fail_count: 0,
        not_evaluated_count: 0,
        technical_failure_count: 1,
        evaluation_coverage: 1.0,
        evaluation_coverage_percent: 100.0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 2 },
      cases: [
        makeCase({
          case_id: "V2-CLEAN",
          verdict: "PASS",
          evaluation_status: "EVALUATED",
          evaluation_reason_code: null,
          verdict_schema_version: "2.0",
        }),
        makeCase({
          case_id: "V2-DEG",
          verdict: "PASS",
          evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED",
          evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED",
          verdict_schema_version: "2.0",
        }),
      ],
      totalCases: 2,
    });
    expect(v2Metrics.isHistoricalV2).toBe(true);
    expect(v2Metrics.cleanCoverageSource).toBe("derived_cases");
    expect(v2Metrics.cleanlyEvaluatedCases).toBe(1);
    expect(v2Metrics.degradedPassCount).toBe(1);
    expect(v2Metrics.technicalFailureCount).toBe(1);
  });
});

describe("R02-C1 Tier-1 Backend Contradiction Gating", () => {
  it("rejects complete contradictory v3 case lists EVEN WHEN Tier-1 cleanly_evaluated_cases is present", () => {
    const nonTechErrCase = makeCase({
      case_id: "R02C1-NONTECH",
      verdict: "ERROR",
      evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED",
      evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED",
    });

    // 1. Exact Codex R02-C1 reproduction: 1 nontechnical ERROR case + technical_failure_count=1 + cleanly_evaluated_cases=0
    const contradictoryWithTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 1,
        processed_cases: 1,
        evaluated_cases: 0,
        pass_count: 0,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        evaluation_coverage: 0,
        evaluation_coverage_percent: 0,
        cleanly_evaluated_cases: 0,
        clean_evaluation_coverage_percent: 0,
        clean_pass_count: 0,
        clean_fail_count: 0,
        clean_pass_rate_percent: null,
        degraded_pass_count: 0,
        degraded_fail_count: 0,
        evaluation_integrity_state: "degraded_technical_failures",
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { ERROR: 1 },
      cases: [nonTechErrCase],
      totalCases: 1,
    });
    expect(contradictoryWithTier1.cleanCoverageSource).toBe("unavailable");
    expect(contradictoryWithTier1.cleanlyEvaluatedCases).toBeNull();
    expect(contradictoryWithTier1.evaluationIntegrityState).toBe("unavailable");

    // 2. Complete v3 case list where cleanly_evaluated_cases itself contradicts actual clean case count
    const passCase = makeCase({
      case_id: "R02C1-PASS",
      verdict: "PASS",
      evaluation_status: "EVALUATED",
      evaluation_reason_code: null,
      execution_status: "succeeded",
    });
    const judgeErrCase = makeCase({
      case_id: "R02C1-JUDGE",
      verdict: "ERROR",
      evaluation_status: "JUDGE_ERROR",
      evaluation_reason_code: "JUDGE_ERROR",
    });
    const badTier1Count = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        genuine_technical_error_count: 1,
        nontechnical_error_count: 0,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        cleanly_evaluated_cases: 2, // Contradicts 1 actual clean PASS case
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [passCase, judgeErrCase],
      totalCases: 2,
    });
    expect(badTier1Count.cleanCoverageSource).toBe("unavailable");
    expect(badTier1Count.cleanlyEvaluatedCases).toBeNull();
    expect(badTier1Count.evaluationIntegrityState).toBe("unavailable");

    // 3. Complete contradictory v3 case list WITHOUT Tier-1 fields also yields unavailable integrity state
    const contradictoryWithoutTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 1,
        processed_cases: 1,
        evaluated_cases: 0,
        pass_count: 0,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        evaluation_coverage: 0,
        evaluation_coverage_percent: 0,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { ERROR: 1 },
      cases: [nonTechErrCase],
      totalCases: 1,
    });
    expect(contradictoryWithoutTier1.cleanCoverageSource).toBe("unavailable");
    expect(contradictoryWithoutTier1.cleanlyEvaluatedCases).toBeNull();
    expect(contradictoryWithoutTier1.evaluationIntegrityState).toBe("unavailable");

    // 4. Duplicate case_ids with Tier-1 fields also rejected
    const duplicateWithTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 2,
        pass_count: 2,
        fail_count: 0,
        error_count: 0,
        not_evaluated_count: 0,
        technical_failure_count: 0,
        evaluation_coverage: 1.0,
        evaluation_coverage_percent: 100.0,
        cleanly_evaluated_cases: 2,
        not_evaluated_reasons: {},
        evaluation_status_counts: {},
      },
      verdictCounts: { PASS: 2 },
      cases: [passCase, { ...passCase }],
      totalCases: 2,
    });
    expect(duplicateWithTier1.cleanCoverageSource).toBe("unavailable");
    expect(duplicateWithTier1.cleanlyEvaluatedCases).toBeNull();
    expect(duplicateWithTier1.evaluationIntegrityState).toBe("unavailable");
  });

  it("preserves Tier-1 backend authority for valid complete v3 summaries, partial/absent v3 case lists, and v1/v2 summaries", () => {
    const passCase = makeCase({
      case_id: "R02C1-OK-1",
      verdict: "PASS",
      evaluation_status: "EVALUATED",
      evaluation_reason_code: null,
      execution_status: "succeeded",
    });
    const nonTechErrCase = makeCase({
      case_id: "R02C1-OK-2",
      verdict: "ERROR",
      evaluation_status: "POLICY_OR_SCOPE_UNSUPPORTED",
      evaluation_reason_code: "POLICY_OR_SCOPE_UNSUPPORTED",
    });

    // 1. Complete consistent v3 case list WITH Tier-1 fields -> cleanCoverageSource = "backend"
    const consistentComplete = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 0,
        genuine_technical_error_count: 0,
        nontechnical_error_count: 1,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        cleanly_evaluated_cases: 1,
        clean_evaluation_coverage_percent: 50.0,
        clean_pass_count: 1,
        clean_fail_count: 0,
        clean_pass_rate_percent: 100.0,
        degraded_pass_count: 0,
        degraded_fail_count: 0,
        evaluation_integrity_state: "incomplete",
        not_evaluated_reasons: { POLICY_OR_SCOPE_UNSUPPORTED: 1 },
        evaluation_status_counts: { EVALUATED: 1, POLICY_OR_SCOPE_UNSUPPORTED: 1 },
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [passCase, nonTechErrCase],
      totalCases: 2,
    });
    expect(consistentComplete.cleanCoverageSource).toBe("backend");
    expect(consistentComplete.cleanlyEvaluatedCases).toBe(1);
    expect(consistentComplete.evaluationIntegrityState).toBe("incomplete");

    // 2. Partial v3 case list (1 of 2 processed cases) WITH valid authoritative Tier-1 fields -> preserves "backend"
    const partialWithTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 0,
        genuine_technical_error_count: 0,
        nontechnical_error_count: 1,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        cleanly_evaluated_cases: 1,
        clean_evaluation_coverage_percent: 50.0,
        clean_pass_count: 1,
        clean_fail_count: 0,
        clean_pass_rate_percent: 100.0,
        degraded_pass_count: 0,
        degraded_fail_count: 0,
        evaluation_integrity_state: "incomplete",
        not_evaluated_reasons: { POLICY_OR_SCOPE_UNSUPPORTED: 1 },
        evaluation_status_counts: { EVALUATED: 1, POLICY_OR_SCOPE_UNSUPPORTED: 1 },
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [passCase],
      totalCases: 2,
    });
    expect(partialWithTier1.cleanCoverageSource).toBe("backend");
    expect(partialWithTier1.cleanlyEvaluatedCases).toBe(1);
    expect(partialWithTier1.evaluationIntegrityState).toBe("incomplete");

    // 3. Absent case list (cases=[]) WITH valid authoritative Tier-1 fields -> preserves "backend"
    const absentCasesWithTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "3.0",
        policy_version: "3.0.0-mutually-exclusive",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 1,
        not_evaluated_count: 1,
        technical_failure_count: 1,
        genuine_technical_error_count: 1,
        nontechnical_error_count: 0,
        evaluation_coverage: 0.5,
        evaluation_coverage_percent: 50.0,
        cleanly_evaluated_cases: 1,
        clean_evaluation_coverage_percent: 50.0,
        evaluation_integrity_state: "degraded_technical_failures",
        not_evaluated_reasons: { JUDGE_ERROR: 1 },
        evaluation_status_counts: { EVALUATED: 1, JUDGE_ERROR: 1 },
      },
      verdictCounts: { PASS: 1, ERROR: 1 },
      cases: [],
      totalCases: 2,
    });
    expect(absentCasesWithTier1.cleanCoverageSource).toBe("backend");
    expect(absentCasesWithTier1.cleanlyEvaluatedCases).toBe(1);
    expect(absentCasesWithTier1.evaluationIntegrityState).toBe("degraded_technical_failures");

    // 4. Historical v2.0 complete consistent case list WITH Tier-1 fields -> preserves "backend"
    const v2ConsistentWithTier1 = computeEvaluationMetrics({
      summary: {
        schema_version: "2.0",
        policy_version: "2.2.0-observation-binary",
        total_cases: 2,
        processed_cases: 2,
        evaluated_cases: 2,
        pass_count: 2,
        fail_count: 0,
        not_evaluated_count: 0,
        technical_failure_count: 1,
        evaluation_coverage: 1.0,
        evaluation_coverage_percent: 100.0,
        cleanly_evaluated_cases: 1,
        clean_evaluation_coverage_percent: 50.0,
        clean_pass_count: 1,
        clean_fail_count: 0,
        degraded_pass_count: 1,
        degraded_fail_count: 0,
        evaluation_integrity_state: "degraded_technical_failures",
        not_evaluated_reasons: { JUDGE_ERROR: 1 },
        evaluation_status_counts: { EVALUATED: 1, JUDGE_ERROR: 1 },
      },
      verdictCounts: { PASS: 2 },
      cases: [
        makeCase({
          case_id: "V2-T1-CLEAN",
          verdict: "PASS",
          evaluation_status: "EVALUATED",
          evaluation_reason_code: null,
          verdict_schema_version: "2.0",
        }),
        makeCase({
          case_id: "V2-T1-DEG",
          verdict: "PASS",
          evaluation_status: "JUDGE_ERROR",
          evaluation_reason_code: "JUDGE_ERROR",
          verdict_schema_version: "2.0",
        }),
      ],
      totalCases: 2,
    });
    expect(v2ConsistentWithTier1.isHistoricalV2).toBe(true);
    expect(v2ConsistentWithTier1.cleanCoverageSource).toBe("backend");
    expect(v2ConsistentWithTier1.cleanlyEvaluatedCases).toBe(1);
    expect(v2ConsistentWithTier1.degradedPassCount).toBe(1);
  });
});
