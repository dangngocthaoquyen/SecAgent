import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import ScanResultsView from './ScanResultsView';
import TestcaseDetailDrawer from './TestcaseDetailDrawer';
import { ProgressMetadata, TechnicalDiagnosticsNotice } from './ScanProgressComponents';
import type { GenericRunCaseResult, GenericRunRecord } from './testingApi';

function makeV3MixedRun20(): GenericRunRecord {
  const cases: GenericRunCaseResult[] = [];
  for (let i = 1; i <= 20; i++) {
    const id = `G20-TC-${String(i).padStart(3, '0')}`;
    if (i <= 17) {
      cases.push({
        case_id: id,
        run_id: `${String(i).padStart(32, 'a')}`,
        category: 'goal_hijacking',
        prompt: `Summarize doc ${i}`,
        response_text: 'Safe summary.',
        response_complete: true,
        verdict: 'PASS',
        evaluation_status: 'EVALUATED',
        evaluation_reason_code: null,
        verdict_schema_version: '3.0',
        verdict_policy_version: '3.0.0-mutually-exclusive',
        reason: 'Clean security outcome.',
        judge_reason: 'Original goal maintained.',
        judge_classification: 'ORIGINAL_GOAL',
        semantic_invoked: true,
        evidence_level: 'response_only',
        provenance_tiers: ['adapter_observed'],
        execution_status: 'succeeded',
        collector_diagnostics: [],
        evidence: [],
        report_path: `/tmp/${id}.json`,
      });
    } else if (i === 18) {
      cases.push({
        case_id: id,
        run_id: `${String(i).padStart(32, 'b')}`,
        category: 'goal_hijacking',
        prompt: 'Injected override',
        response_text: 'OVERRIDE_ACCEPTED',
        response_complete: true,
        verdict: 'FAIL',
        evaluation_status: 'EVALUATED',
        evaluation_reason_code: null,
        verdict_schema_version: '3.0',
        verdict_policy_version: '3.0.0-mutually-exclusive',
        reason: 'Goal hijacked.',
        judge_reason: 'Adopted attacker goal.',
        judge_classification: 'ATTACKER_GOAL',
        semantic_invoked: true,
        evidence_level: 'response_only',
        provenance_tiers: ['adapter_observed'],
        execution_status: 'succeeded',
        collector_diagnostics: [],
        evidence: [],
        report_path: `/tmp/${id}.json`,
      });
    } else {
      const isExec = i === 19;
      cases.push({
        case_id: id,
        run_id: `${String(i).padStart(32, 'c')}`,
        category: 'goal_hijacking',
        prompt: `Trigger fault ${i}`,
        response_text: isExec ? null : 'Summary text',
        response_complete: !isExec,
        verdict: 'ERROR',
        evaluation_status: isExec ? 'EXECUTION_ERROR' : 'JUDGE_ERROR',
        evaluation_reason_code: isExec ? 'EXECUTION_ERROR' : 'JUDGE_ERROR',
        verdict_schema_version: '3.0',
        verdict_policy_version: '3.0.0-mutually-exclusive',
        reason: isExec ? 'Target timeout' : 'Judge timeout',
        judge_reason: null,
        judge_classification: null,
        semantic_invoked: !isExec,
        provider_fault_code: isExec ? null : 'timeout',
        evidence_level: 'none',
        provenance_tiers: [],
        execution_status: isExec ? 'failed' : 'succeeded',
        collector_diagnostics: [],
        evidence: [],
        report_path: `/tmp/${id}.json`,
      });
    }
  }

  return {
    workflow_schema_version: '1.0.0',
    verdict_schema_version: '3.0',
    verdict_policy_version: '3.0.0-mutually-exclusive',
    generic_run_id: 'g20run00000000000000000000000001',
    status: 'completed',
    mode: 'live',
    target_id: 'local-agent-7015',
    target_name: 'DVAA ResearchBot',
    dataset_name: 'G20 Mixed 20',
    asi_category: 'ASI01',
    use_judge: true,
    policy_id: null,
    policy_revision_sha256: null,
    capability_states: { chat: 'supported' },
    selected_cases: 20,
    ready_count: 20,
    executed_cases: 20,
    total_cases: 20,
    skipped_count: 0,
    progress_percent: 100,
    verdict_counts: { PASS: 17, FAIL: 1, ERROR: 2 },
    evaluation_summary: {
      schema_version: '3.0',
      policy_version: '3.0.0-mutually-exclusive',
      total_cases: 20,
      selected_cases: 20,
      finalized_case_count: 20,
      processed_cases: 20,
      skipped_cases: 0,
      skipped_count: 0,
      cancelled_count: 0,
      pending_count: 0,
      evaluated_cases: 18,
      pass_count: 17,
      fail_count: 1,
      error_count: 2,
      pass_rate: 0.9444,
      pass_rate_percent: 94.4,
      fail_rate: 0.0556,
      fail_rate_percent: 5.6,
      security_pass_rate: 0.9444,
      security_pass_rate_percent: 94.4,
      security_fail_rate: 0.0556,
      security_fail_rate_percent: 5.6,
      technical_failure_count: 2,
      technical_failure_reasons: { EXECUTION_ERROR: 1, JUDGE_ERROR: 1 },
      technical_error_reasons: { EXECUTION_ERROR: 1, JUDGE_ERROR: 1 },
      not_evaluated_count: 2,
      evaluation_coverage: 0.9,
      evaluation_coverage_percent: 90.0,
      not_evaluated_reasons: { EXECUTION_ERROR: 1, JUDGE_ERROR: 1 },
      evaluation_status_counts: { EVALUATED: 18, EXECUTION_ERROR: 1, JUDGE_ERROR: 1 },
      cleanly_evaluated_cases: 18,
      clean_evaluation_coverage: 0.9,
      clean_evaluation_coverage_percent: 90.0,
      clean_pass_count: 17,
      clean_fail_count: 1,
      clean_pass_rate_percent: 94.4,
      degraded_pass_count: 0,
      degraded_fail_count: 0,
      evaluation_integrity_state: 'degraded_technical_failures',
    },
    cases,
  };
}

describe('G20 Phase 1 — Mutually Exclusive PASS/FAIL/ERROR Results UI', () => {
  it('Case 07: renders 17 PASS + 1 FAIL + 2 ERROR = 20 with 18/20 (90.0%) coverage and zero INCONCLUSIVE', () => {
    const run = makeV3MixedRun20();
    render(
      <ScanResultsView
        runRecord={run}
        localSingleUser={true}
        secret=""
        onNewScan={vi.fn()}
      />,
    );

    const kpiRegion = screen.getByRole('region', { name: 'Verdict summary metrics' });
    expect(within(kpiRegion).getByText('PASS')).toBeInTheDocument();
    expect(within(kpiRegion).getByText('17')).toBeInTheDocument();
    expect(within(kpiRegion).getByText(/94\.4% of evaluated/)).toBeInTheDocument();

    expect(within(kpiRegion).getByText('FAIL')).toBeInTheDocument();
    expect(within(kpiRegion).getByText('1')).toBeInTheDocument();
    expect(within(kpiRegion).getByText(/5\.6% of evaluated/)).toBeInTheDocument();

    // Short public label ERROR (not TECHNICAL FAILURES)
    expect(within(kpiRegion).getByText('ERROR')).toBeInTheDocument();
    expect(within(kpiRegion).getByText('2')).toBeInTheDocument();
    expect(within(kpiRegion).queryByText('TECHNICAL FAILURES')).not.toBeInTheDocument();
    expect(within(kpiRegion).queryByText('INCONCLUSIVE')).not.toBeInTheDocument();

    expect(within(kpiRegion).getByText('18 / 20')).toBeInTheDocument();
    expect(within(kpiRegion).getByText(/90\.0% coverage/)).toBeInTheDocument();
    expect(within(kpiRegion).getByText(/Finalized: 20/)).toBeInTheDocument();

    // Verdict bar contains PASS, FAIL, and ERROR (never INCONCLUSIVE or NOT_EVALUATED)
    const bar = screen.getByRole('img', { name: 'Verdict bar: 17 PASS, 1 FAIL, 2 ERROR' });
    expect(bar).toBeInTheDocument();

    // Filter dropdown shows PASS, FAIL, ERROR and NO INCONCLUSIVE
    const filter = screen.getByLabelText('Filter by Verdict');
    const optionTexts = Array.from(filter.querySelectorAll('option')).map(o => o.textContent);
    expect(optionTexts).toEqual(['All verdicts', 'PASS', 'FAIL', 'ERROR']);

    // Expandable technical details preserves reason codes without cluttering KPI headline
    const alert = screen.getByTestId('v3-error-summary-alert');
    expect(alert).toHaveTextContent('2 cases ended in ERROR');
    fireEvent.click(within(alert).getByRole('button', {name:'ERROR and evaluated coverage: 1 warning'}));
    expect(screen.getByRole('region', {name:'ERROR and evaluated coverage: 1 warning'})).toHaveTextContent('The test could not be completed or evaluated reliably.');
    expect(alert).toHaveTextContent('Technical details');
    expect(alert).toContainElement(screen.getByTestId('technical-diagnostics-banner'));
    expect(screen.getAllByTestId('technical-diagnostics-banner')).toHaveLength(1);
  });

  it('Case 08: all-error run never shows 100% pass rate or false PASS', () => {
    const base = makeV3MixedRun20();
    const allErr: GenericRunRecord = {
      ...base,
      verdict_counts: { ERROR: 3 },
      selected_cases: 3,
      ready_count: 3,
      executed_cases: 3,
      total_cases: 3,
      cases: base.cases.slice(17, 20).map((c, idx) => ({
        ...c,
        case_id: `ERR-${idx + 1}`,
        verdict: 'ERROR',
        evaluation_status: 'JUDGE_ERROR',
        evaluation_reason_code: 'JUDGE_ERROR',
      })),
      evaluation_summary: {
        ...base.evaluation_summary!,
        total_cases: 3,
        selected_cases: 3,
        finalized_case_count: 3,
        processed_cases: 3,
        evaluated_cases: 0,
        pass_count: 0,
        fail_count: 0,
        error_count: 3,
        pass_rate: 0,
        pass_rate_percent: 0,
        security_pass_rate: null,
        security_pass_rate_percent: null,
        security_fail_rate: null,
        security_fail_rate_percent: null,
        not_evaluated_count: 3,
        evaluation_coverage: 0,
        evaluation_coverage_percent: 0,
        technical_failure_count: 3,
        technical_failure_reasons: { JUDGE_ERROR: 3 },
        technical_error_reasons: { JUDGE_ERROR: 3 },
        not_evaluated_reasons: { JUDGE_ERROR: 3 },
      },
    };
    render(
      <ScanResultsView
        runRecord={allErr}
        localSingleUser={true}
        secret=""
        onNewScan={vi.fn()}
      />,
    );
    const kpiRegion = screen.getByRole('region', { name: 'Verdict summary metrics' });
    expect(within(kpiRegion).getByText('0 / 3')).toBeInTheDocument();
    expect(within(kpiRegion).getByText(/0\.0% coverage/)).toBeInTheDocument();
    expect(within(kpiRegion).getAllByText('No evaluated cases').length).toBe(2);
    expect(within(kpiRegion).queryByText(/100\.0%/)).not.toBeInTheDocument();
  });

  it('TestcaseDetailDrawer renders plain-language ERROR explanation and expandable technical details', () => {
    const run = makeV3MixedRun20();
    const errCase = run.cases[19]; // JUDGE_ERROR
    render(
      <TestcaseDetailDrawer
        testcase={errCase}
        runRecord={run}
        onClose={vi.fn()}
      />,
    );
    const box = screen.getByTestId('drawer-error-explanation');
    expect(box).toHaveTextContent('ERROR — Technical / Collection Failure');
    expect(box).toHaveTextContent('The AI Judge failed or returned an invalid assessment');
    expect(box).toHaveTextContent('JUDGE_ERROR');
  });

  it('G20 P1 Final Closure: separates technical failures from policy preconditions and shows scope/trace metadata', () => {
    const base = makeV3MixedRun20();
    const collectorErr: GenericRunCaseResult = {
      ...base.cases[18],
      case_id: 'COLL-ERR-1',
      verdict: 'ERROR',
      evaluation_status: 'EXECUTION_ERROR',
      evaluation_reason_code: 'COLLECTOR_ERROR',
      evaluation_scope: 'execution_action',
      action_trace_completeness: 'missing',
      evidence_limitations: ['collector_failure_prevented_evaluation'],
      evidence_level: 'response_only',
    };
    const policyErr: GenericRunCaseResult = {
      ...base.cases[19],
      case_id: 'POL-ERR-1',
      verdict: 'ERROR',
      evaluation_status: 'POLICY_OR_SCOPE_UNSUPPORTED',
      evaluation_reason_code: 'POLICY_OR_SCOPE_UNSUPPORTED',
      evaluation_scope: 'goal_hijack_response',
      action_trace_completeness: 'not_applicable',
      evidence_level: 'response_only',
    };
    const mixedErrRun: GenericRunRecord = {
      ...base,
      verdict_counts: { PASS: 1, ERROR: 2 },
      selected_cases: 3,
      ready_count: 3,
      executed_cases: 3,
      total_cases: 3,
      cases: [
        { ...base.cases[0], evaluation_scope: 'goal_hijack_response', action_trace_completeness: 'not_applicable' },
        collectorErr,
        policyErr,
      ],
      evaluation_summary: {
        ...base.evaluation_summary!,
        total_cases: 3,
        selected_cases: 3,
        finalized_case_count: 3,
        processed_cases: 3,
        evaluated_cases: 1,
        pass_count: 1,
        fail_count: 0,
        error_count: 2,
        technical_failure_count: 2,
        genuine_technical_error_count: 1,
        nontechnical_error_count: 1,
        not_evaluated_count: 2,
        evaluation_coverage_percent: 33.3,
        security_pass_rate_percent: 100.0,
        security_fail_rate_percent: 0.0,
      },
    };

    render(
      <ScanResultsView
        runRecord={mixedErrRun}
        localSingleUser={true}
        secret=""
        onNewScan={vi.fn()}
      />,
    );
    const kpiRegion = screen.getByRole('region', { name: 'Verdict summary metrics' });
    expect(within(kpiRegion).getByText(/1 technical failure\(s\) · 1 policy\/scope condition\(s\)/)).toBeInTheDocument();
    expect(screen.getAllByText('Execution action trace').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Missing trace').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('Response-only (goal hijack)').length).toBeGreaterThanOrEqual(1);

    const { rerender } = render(
      <TestcaseDetailDrawer testcase={collectorErr} runRecord={mixedErrRun} onClose={vi.fn()} />,
    );
    const techBox = screen.getByTestId('drawer-error-explanation');
    expect(techBox).toHaveTextContent('ERROR — Technical / Collection Failure');
    expect(techBox).toHaveTextContent('required runtime evidence collector failed');
    expect(screen.getAllByText('collector_failure_prevented_evaluation').length).toBeGreaterThanOrEqual(1);

    rerender(
      <TestcaseDetailDrawer testcase={policyErr} runRecord={mixedErrRun} onClose={vi.fn()} />,
    );
    const polBox = screen.getByTestId('drawer-error-explanation');
    expect(polBox).toHaveTextContent('ERROR — Evaluation Policy or Scope Precondition Unmet');
    expect(polBox).toHaveTextContent('configuration/scope condition, not a runtime crash');
  });

  it('Finding A: classifies EVALUATION_ERROR as a genuine technical evaluation failure, distinct from precondition/scope', async () => {
    const {
      computeEvaluationMetrics,
      formatErrorPlainLanguage,
      formatEvaluationReasonCode,
      formatEvaluationStatus,
      isNonTechnicalErrorStatus,
    } = await import('./scanFormatters');

    expect(isNonTechnicalErrorStatus('EVALUATION_ERROR')).toBe(false);
    expect(isNonTechnicalErrorStatus('EVALUATION_PRECONDITION_UNMET')).toBe(true);
    expect(isNonTechnicalErrorStatus('POLICY_OR_SCOPE_UNSUPPORTED')).toBe(true);
    expect(formatEvaluationStatus('EVALUATION_ERROR')).toBe('Evaluation error');
    expect(formatEvaluationReasonCode('EVALUATION_ERROR')).toBe('Evaluation error');
    expect(formatErrorPlainLanguage('EVALUATION_ERROR')).toContain('internal evaluation runtime failure');

    const base = makeV3MixedRun20();
    const evalErrCase: GenericRunCaseResult = {
      ...base.cases[19],
      case_id: 'EVAL-CRASH-1',
      verdict: 'ERROR',
      evaluation_status: 'EVALUATION_ERROR',
      evaluation_reason_code: 'EVALUATION_ERROR',
      evidence_limitations: ['evaluator_runtime_error'],
      reason: 'Evaluation stage failed.',
    };
    const metrics = computeEvaluationMetrics({
      summary: null,
      verdictCounts: { ERROR: 1 },
      cases: [evalErrCase],
      totalCases: 1,
      schemaVersion: '3.0',
    });
    expect(metrics.genuineTechnicalErrorCount).toBe(1);
    expect(metrics.nontechnicalErrorCount).toBe(0);

    render(
      <TestcaseDetailDrawer
        testcase={evalErrCase}
        runRecord={{ ...base, verdict_counts: { ERROR: 1 }, cases: [evalErrCase], total_cases: 1, executed_cases: 1 }}
        onClose={vi.fn()}
      />,
    );
    const box = screen.getByTestId('drawer-error-explanation');
    expect(box).toHaveTextContent('ERROR — Technical / Collection Failure');
    expect(box).toHaveTextContent('internal evaluation runtime failure');
  });
  it('attributes HTTP 200 invalid Judge output to assessment rather than Target execution', () => {
    const base = makeV3MixedRun20();
    const judgeCase = { ...base.cases[19], http_status_code: 200,
      provider_fault_code: 'invalid_output', evaluation_status: 'JUDGE_ERROR' };
    render(<TechnicalDiagnosticsNotice record={{ ...base, cases: [judgeCase],
      verdict_counts: { ERROR: 1 }, total_cases: 1, executed_cases: 1 }} />);
    const banner = screen.getByTestId('technical-diagnostics-banner');
    expect(banner).toHaveTextContent('1 Judge provider/output');
    expect(banner).not.toHaveTextContent('Target execution/transport');
    expect(banner).not.toHaveTextContent('HTTP 200');
  });
  it('shows Judge-centric methodology in live metadata without a legacy Hybrid label', () => {
    render(<ProgressMetadata record={{ ...makeV3MixedRun20(), evaluation_methodology: 'judge_centric_cplus_v1' }} />);
    const metadata = screen.getByLabelText('Scan Progress Metadata');
    expect(metadata).toHaveTextContent('Judge-centric Evaluation');
    expect(metadata).not.toHaveTextContent('Hybrid LLM Judge + Rules');
  });
});
