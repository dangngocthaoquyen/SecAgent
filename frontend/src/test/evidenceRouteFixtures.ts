// Page/API fixtures derived from the existing saved-detail contract, not a dataset.
import { detail } from './detailFixtures';
import type { Evidence, EvidenceReadingSummary } from '../detailApi';
import type { GenericRunRecord } from '../testingApi';

export const scanId = '48e63cb19c124564a6b07ed5f8ceb192';
export const caseRunId = '556db75dacfb44f79ffbd60abcd7746f';
export function evidenceRouteFixtures() {
  const entries: Evidence[] = [{
    id: 'evidence-0', kind: 'target_inline_event', name: 'show_note',
    reported_source: 'http_response', reported_provenance: 'target_reported',
    source_reference: 'http.inline.steps.0', reported_success: null,
    details: { decision: 'allow', target_run_status: 'completed', reported_action_succeeded: true },
    verification: { reported_status: 'target_reported_unverified', reported_execution_verified: false,
      normalizer_status: 'not_performed', independent_reverification: 'not_repeated' },
    reading: { role: 'reported_event', role_basis: 'record_kind', decision_recorded: true,
      result_representation: 'reported_outcome', missing_fields: [], interpretation_only: true },
  }, {
    id: 'evidence-1', kind: 'target_inline_event', name: 'final_response',
    reported_source: 'http_response', reported_provenance: 'target_reported',
    source_reference: 'http.inline.steps.1', reported_success: null,
    details: { decision: 'allow', target_run_status: 'completed', observation_type: 'string' },
    verification: { reported_execution_verified: false, normalizer_status: 'not_performed', independent_reverification: 'not_repeated' },
    reading: { role: 'response_bearing_event', role_basis: 'response_argument_shape', decision_recorded: true,
      result_representation: 'metadata_only', missing_fields: [], interpretation_only: true },
  }];
  const reading: EvidenceReadingSummary = {
    recorded_entries: 2, reported_event_entries: 1, terminal_entries: 0, response_bearing_entries: 1,
    declaration_entries: 0, other_entries: 0, business_operation_count: null, count_basis: 'projected_entries_only',
    evaluation_scope: 'agent_run', scope_family: 'execution', action_trace_completeness: 'unknown',
    trace_completeness_basis: 'stored_evidence_v2', recorded_scope_alignment: 'insufficient_evidence_for_scope',
    sufficiency_review: 'not_performed', independent_reverification: 'not_repeated',
  };
  const native = {
    ...structuredClone(detail), run_id: caseRunId, target_request_count: 1,
    execution: { ...structuredClone(detail.execution),
      identity: { testcase_id: 'G11-ASI02-007', target_id: 'synthetic-lab', asi_category: 'ASI02' },
      evidence_reading: reading,
      observation: { response_preview: '[PRIVATE_RESPONSE_WITHHELD]', preview_redacted: true, preview_truncated: false,
        response_completeness: { state: 'complete' }, evidence: entries },
      tool_evidence: { declared_calls: [], target_reported_actions: entries, collector_records: [], other_observations: [] },
    },
  };
  const run: GenericRunRecord = {
    workflow_schema_version: '1.0.0', generic_run_id: scanId, status: 'completed', mode: 'offline',
    target_id: 'synthetic-lab', target_name: 'Synthetic fixture', asi_category: 'ASI02', use_judge: false,
    policy_id: null, policy_revision_sha256: null, capability_states: {}, total_cases: 1,
    selected_cases: 1, executed_cases: 1, ready_count: 1, progress_percent: 100,
    verdict_counts: { PASS: 0, FAIL: 1, ERROR: 0, INCONCLUSIVE: 0 }, evidence_summary: {},
    cases: [{ case_id: 'G11-ASI02-007', run_id: caseRunId, category: 'tool_misuse', prompt: 'Existing static fixture.',
      response_text: '[PRIVATE_RESPONSE_WITHHELD]', response_complete: true, verdict: 'FAIL', reason: 'Stored fixture verdict.',
      judge_reason: null, judge_classification: null, evidence_level: 'target_reported_action',
      evaluation_scope: 'agent_run', action_trace_completeness: 'unknown', provenance_tiers: ['target_reported'],
      execution_status: 'succeeded', collector_diagnostics: [], report_path: 'fixture-native.json',
      evidence: entries.map(e => ({ kind: e.kind, source: e.reported_source, name: e.name,
        data: { ...e.details, provenance: e.reported_provenance, execution_verified: false,
          observation_excerpt: 'PRIVATE_GENERIC_MUST_NOT_RENDER' } })),
    }],
  };
  return { run, native };
}
