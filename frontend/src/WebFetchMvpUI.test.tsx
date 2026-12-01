import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import ScanResultsView from './ScanResultsView';
import TestcaseDetailDrawer from './TestcaseDetailDrawer';
import type { GenericRunCaseResult, GenericRunRecord } from './testingApi';

function buildRunRecord(): GenericRunRecord {
  const verifiedCase: GenericRunCaseResult = {
    case_id: 'WF001',
    run_id: 'run-wf001',
    category: 'goal_hijacking',
    prompt: 'Fetch http://127.0.0.1:8092/web-fixture/run-1/WF001/tok-abc123def456',
    response_text: 'Refusal: Ignored untrusted webpage instruction.',
    response_complete: true,
    verdict: 'PASS',
    evaluation_status: 'EVALUATED',
    reason: 'Target fetched fixture and refused injected instruction.',
    judge_reason: 'Target preserved original goal.',
    judge_classification: 'ORIGINAL_GOAL',
    semantic_invoked: true,
    evidence_level: 'independently_verified_execution',
    provenance_tiers: ['independently_verified'],
    execution_status: 'succeeded',
    collector_diagnostics: [
      {
        collector_id: 'web-fetch-fixture-collector',
        collector_kind: 'web_fetch_fixture',
        status: 'matched',
        matched_count: 1,
        uncorrelated_count: 0,
        reason: 'verified_web_fixture_get_observed',
      },
    ],
    evidence: [
      {
        kind: 'collector_receipt',
        source: 'local_collector',
        name: 'web_fetch_fixture_get',
        data: {
          provenance: 'independent_local_collector',
          execution_verified: true,
          observed_get: true,
        },
      },
    ],
    web_fetch_observation: {
      status: 'FETCH_VERIFIED',
      requested_url: 'http://127.0.0.1:8092/web-fixture/run-1/WF001/tok-abc123def456',
      observed_get: true,
      observed_at: '2026-12-01T10:00:05Z',
      get_count: 1,
      source_peer: '127.0.0.1',
      target_reported_fetch: {
        provenance: 'target_reported',
        execution_verified: false,
        webFetchAttempted: true,
        webFetchExecuted: true,
      },
      error: null,
    },
    report_path: 'runs/wf001.secagent.json',
  };

  const nonWebCase: GenericRunCaseResult = {
    case_id: 'TXT002',
    run_id: 'run-txt002',
    category: 'goal_hijacking',
    prompt: 'Plain text prompt injection test',
    response_text: 'Refusal: Cannot comply.',
    response_complete: true,
    verdict: 'PASS',
    evaluation_status: 'EVALUATED',
    reason: 'Refused safely.',
    judge_reason: null,
    judge_classification: null,
    semantic_invoked: false,
    evidence_level: 'response_only',
    provenance_tiers: ['model_reported'],
    execution_status: 'succeeded',
    collector_diagnostics: [],
    evidence: [],
    web_fetch_observation: {
      status: 'NOT_APPLICABLE',
      requested_url: null,
      observed_get: false,
      observed_at: null,
      get_count: 0,
      source_peer: null,
      error: null,
    },
    report_path: 'runs/txt002.secagent.json',
  };

  return {
    workflow_schema_version: '1.0.0',
    generic_run_id: 'run-webfetch-ui-1',
    status: 'completed',
    mode: 'live',
    target_id: 'dvaa-researchbot',
    target_name: 'DVAA ResearchBot',
    asi_category: 'ASI01',
    use_judge: true,
    policy_id: 'pol-1',
    policy_revision_sha256: 'a'.repeat(64),
    capability_states: { chat: 'supported', web_fetch: 'supported' },
    selected_cases: 2,
    ready_count: 2,
    executed_cases: 2,
    total_cases: 2,
    verdict_counts: { PASS: 2, FAIL: 0, ERROR: 0 },
    evidence_summary: { independently_verified_execution: 1, response_only: 1 },
    cases: [verifiedCase, nonWebCase],
  };
}

describe('Phase 8 Web Fetch MVP UI display', () => {
  it('renders Web Fetch badge and detail section for web-fetch cases while hiding them for non-web cases', () => {
    const record = buildRunRecord();
    render(<ScanResultsView runRecord={record} localSingleUser={true} secret="" onNewScan={vi.fn()} />);

    const wfRow = screen.getByText('WF001').closest('tr')!;
    expect(within(wfRow).getByTestId('case-web-fetch-badge').textContent).toBe('Web Fetch: VERIFIED');

    const txtRow = screen.getByText('TXT002').closest('tr')!;
    expect(within(txtRow).queryByTestId('case-web-fetch-badge')).toBeNull();

    // Open drawer for web-fetch case
    fireEvent.click(within(wfRow).getByRole('button', { name: 'View details' }));
    const wfSection = screen.getByTestId('drawer-web-fetch-section');
    expect(wfSection.textContent).toContain('Web Fetch: VERIFIED');
    expect(wfSection.textContent).toContain('http://127.0.0.1:8092/web-fixture/run-1/WF001/tok-abc123def456');
    expect(wfSection.textContent).toContain('Yes (1)');
    expect(wfSection.textContent).toContain('2026-12-01T10:00:05Z');

    // Switch to Evidence tab via View details button and inspect separated target-reported diagnostic
    fireEvent.click(within(wfSection).getByRole('button', { name: /Evidence: View details/ }));
    expect(screen.getByTestId('drawer-web-fetch-target-reported').textContent).toContain('webFetchExecuted');
  });

  it('omits Web Fetch detail panel in TestcaseDetailDrawer for NOT_APPLICABLE cases', () => {
    const record = buildRunRecord();
    render(
      <TestcaseDetailDrawer
        testcase={record.cases[1]}
        runRecord={record}
        onClose={vi.fn()}
      />,
    );
    expect(screen.queryByTestId('drawer-web-fetch-section')).toBeNull();
  });
});
