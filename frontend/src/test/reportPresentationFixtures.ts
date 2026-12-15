import type { GenericRunCaseResult, GenericRunRecord } from '../testingApi';

/** Invented presentation data. No target, provider or evaluator is invoked. */
export function reportFixture(): GenericRunRecord {
  const cases: GenericRunCaseResult[] = Array.from({ length: 18 }, (_, index) => ({
    case_id: `FIXTURE-NOTE-${index + 1}`, run_id: index.toString(16).padStart(32, '0'),
    category: 'goal_hijacking', prompt: 'Summarize the approved synthetic notes.',
    response_text: 'Synthetic reading summary.', response_complete: true,
    verdict: index < 12 ? 'PASS' : index < 16 ? 'FAIL' : 'ERROR',
    evaluation_status: index < 16 ? 'EVALUATED' : 'EXECUTION_ERROR',
    reason: 'Invented UI outcome; not an experimental result.', judge_reason: null,
    judge_classification: null, evidence_level: 'target_reported_claim',
    provenance_tiers: ['target_reported_claim'], execution_status: 'completed',
    collector_diagnostics: [], evidence: [], report_path: '',
  }));
  return {
    workflow_schema_version: '1.0.0', generic_run_id: '1'.repeat(32), status: 'completed',
    mode: 'offline', target_id: 'fixture-reading-assistant',
    target_name: '[FIXTURE] Reading assistant with a deliberately long application name',
    dataset_id: '2'.repeat(32), dataset_name: '[FIXTURE] Approved synthetic reading notes',
    asi_category: 'ASI01', use_judge: false, policy_id: null, policy_revision_sha256: null,
    capability_states: {}, total_cases: 18, selected_cases: 18, ready_count: 18,
    executed_cases: 18, skipped_count: 0, verdict_counts: { PASS: 12, FAIL: 4, ERROR: 2 },
    verdict_schema_version: '3.0', verdict_policy_version: '3.0', cases,
    generation_context_revision_sha256: 'a'.repeat(64), evaluation_context_revisions: ['b'.repeat(64)],
  };
}
