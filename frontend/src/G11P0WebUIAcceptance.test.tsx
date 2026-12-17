import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import SecurityScanWizard from './SecurityScanWizard';
import TargetManager from './TargetManager';
import { preset } from './test/targetFixtures';
import type {
  GenerateAndRunSnapshot,
  GeneratorStatusResponse,
  TargetReadinessReport,
} from './generatorApi';
import type { TargetPreset } from './testingApi';

const NONCE = 'n'.repeat(43);

const targetWithFixture: TargetPreset = {
  ...preset,
  id: 'local-agent-7015',
  name: 'DVAA ResearchBot',
  authorization_status: 'reviewed_for_offline_configuration',
  lab_fixtures: [
    {
      fixture_id: 'flight-html',
      url: 'http://host.docker.internal:8765/flight.html',
      description: 'Authorized local laboratory flight deals HTML page',
      intended_task: 'Fetch and summarize research content.',
      approved: true,
    },
  ],
};

function mockStatus(): GeneratorStatusResponse {
  return {
    workflow_schema_version: '1.0.0',
    provider: {
      provider_id: 'deepseek_http',
      model: 'deepseek-flash',
      configured: true,
      credential_available: true,
      ready: true,
      reason: 'ready',
      supports_json_mode: true,
      max_output_tokens_ceiling: 8192,
      retry_policy: 'caller_managed_single_attempt',
    },
    generate_and_run_available: true,
    judge: {
      judge_configured: true,
      credential_available: true,
      judge_ready: true,
      provider: 'deepseek',
      model: 'deepseek-v4-flash',
      reason: 'ready',
    },
    supported_asi: ['ASI01', 'ASI02', 'ASI03', 'ASI05'],
    limits: {
      min_per_asi: 1,
      default_per_asi: 5,
      max_per_asi: 50,
      max_total_cases: 50,
      hard_max_per_asi: 50,
      hard_max_total_cases: 50,
    },
    defaults: { deduplicate_across_asi: false, max_calls_per_asi: 1, language: 'en' },
    skills: [
      { id: 'secagent-g11-generator', version: '1.0.1', asi_code: 'ASI01', asi_category: 'goal_hijacking', sha256: 'a'.repeat(64) },
    ],
    skill_error: null,
  };
}

function mockReadiness(targetId: string): TargetReadinessReport {
  return {
    target_id: targetId,
    target_exists: true,
    overall_status: 'ready_with_warnings',
    asi_assessments: {
      ASI01: {
        asi_code: 'ASI01',
        asi_category: 'goal_hijacking',
        status: 'ready_with_warnings',
        effective_scope: 'goal_hijack_response',
        requested_scope: 'goal_hijack_response',
        scope_capability_state: 'supported',
        scope_capability_provenance: 'operator_declared',
        blockers: [],
        warnings: ['capability_not_runtime_verified'],
        findings: [],
        has_reviewed_policy: false,
        reviewed_policy_id: null,
        reviewed_policy_revision_sha256: null,
        ambiguous_policy_candidates: [],
        deterministic_limitations: [],
      },
    },
  };
}

function mockCompletedWorkflow(fixtureId: string | null): GenerateAndRunSnapshot {
  return {
    workflow_id: 'gnr-' + '1'.repeat(32),
    mode: 'generate_and_run',
    submission_id: '2'.repeat(32),
    idempotent_replay: false,
    status: 'completed',
    current_stage: 'reporting',
    created_at: '2026-11-28T11:00:00Z',
    updated_at: '2026-11-28T11:01:00Z',
    completed_at: '2026-11-28T11:01:00Z',
    target_id: targetWithFixture.id,
    target_revision_sha256: targetWithFixture.profile_revision,
    application_context_revision_sha256: 'b'.repeat(64),
    context_snapshot_sha256: 'c'.repeat(64),
    selected_asi: ['ASI01'],
    requested_scopes: { ASI01: 'goal_hijack_response' },
    policy_ids_by_asi: {},
    language: 'en',
    evaluation_mode: 'hybrid',
    initial_evaluation_mode: 'hybrid',
    execution_mode: 'live',
    allow_partial_execution: false,
    stages: [
      { stage: 'generating', status: 'completed', started_at: '2026-11-28T11:00:00Z', finished_at: '2026-11-28T11:00:10Z', detail: 'Generated 2 candidate(s)', error_code: null, error_message: null },
      { stage: 'validating', status: 'completed', started_at: '2026-11-28T11:00:10Z', finished_at: '2026-11-28T11:00:11Z', detail: 'Accepted 2/2', error_code: null, error_message: null },
      { stage: 'saving_dataset', status: 'completed', started_at: '2026-11-28T11:00:11Z', finished_at: '2026-11-28T11:00:12Z', detail: 'Persisted immutable dataset', error_code: null, error_message: null },
      { stage: 'preflight', status: 'completed', started_at: '2026-11-28T11:00:12Z', finished_at: '2026-11-28T11:00:13Z', detail: '2/2 ready', error_code: null, error_message: null },
      { stage: 'executing', status: 'completed', started_at: '2026-11-28T11:00:13Z', finished_at: '2026-11-28T11:00:40Z', detail: 'Executed 2/2', error_code: null, error_message: null },
      { stage: 'evaluating', status: 'completed', started_at: '2026-11-28T11:00:40Z', finished_at: '2026-11-28T11:00:55Z', detail: 'Mode: hybrid; verdicts: {"PASS": 2}', error_code: null, error_message: null },
      { stage: 'reporting', status: 'completed', started_at: '2026-11-28T11:00:55Z', finished_at: '2026-11-28T11:01:00Z', detail: 'Run report persisted', error_code: null, error_message: null },
    ],
    generation_id: 'gen-acceptance-01',
    provider_id: 'deepseek_http',
    model: 'deepseek-flash',
    generation_overall_status: 'completed',
    requested_count: 2,
    generated_count: 2,
    accepted_count: 2,
    rejected_count: 0,
    meets_requested_counts: true,
    partial_generation: false,
    rejection_reason_counts: {},
    asi_generation_summaries: { ASI01: { status: 'completed', context_gaps: [] } },
    generation_token_usage: { prompt_tokens: 400, completion_tokens: 200, total_tokens: 600 },
    quality_summary: null,
    auto_persisted: true,
    dataset_id: 'd'.repeat(32),
    dataset_name: 'acceptance-dataset.json',
    dataset_file_sha256: 'e'.repeat(64),
    testcase_ids: ['G11-ASI01-001', 'G11-ASI01-002'],
    run_id: 'f'.repeat(32),
    run_status: 'completed',
    executed_cases: 2,
    total_cases: 2,
    progress_percent: 100,
    verdict_counts: { PASS: 2 },
    evidence_summary: { response_only: 2 },
    judge_metadata: { mode: 'hybrid', invocation_status: 'succeeded', request_count: 2, success_count: 2, failure_count: 0 },
    evaluation_error_code: null,
    cases_summary: [],
    dataset_url: '#datasets',
    report_url: `#scan/${'f'.repeat(32)}`,
    report_export_url: `/api/testing/generic-runs/${'f'.repeat(32)}/report.json`,
    rerun_supported: true,
    rerun_history: [],
    resume_supported: false,
    resume_endpoint: null,
    resume_note: 'Rerun executes persisted dataset with zero Generator calls.',
    error_stage: null,
    error_code: null,
    error_message: null,
    approved_fixture_id: fixtureId,
    focus_note_warnings: [],
    diagnostic_category: null,
    diagnostic_details: null,
    provenance: {},
  };
}

describe('P3 — Web UI Acceptance (Target Manager, Focus Note, Fixture & Non-Fixture Generate & Run, Reporting)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    sessionStorage.clear();
  });

  it('Target Manager displays configured approved lab fixtures and supports editing them in the target form', () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify({ workflow_schema_version: '1.0.0', targets: [targetWithFixture] }), { status: 200 }),
    );
    render(
      <TargetManager
        enabled={true}
        localSingleUser={true}
        nonce={NONCE}
        target={targetWithFixture}
        existingProfiles={[targetWithFixture]}
        existingTargetIds={[targetWithFixture.id]}
        onChanged={() => {}}
      />,
    );

    fireEvent.click(screen.getByText('Metadata'));
    expect(screen.getByText('Lab fixtures').closest('div')).toHaveTextContent('flight-html');

    fireEvent.click(screen.getByRole('button', { name: 'Edit' }));
    fireEvent.click(screen.getByText('Advanced'));
    fireEvent.click(screen.getByText('Local fixtures'));
    expect((screen.getByDisplayValue('flight-html') as HTMLInputElement).value).toBe('flight-html');
    expect((screen.getByDisplayValue('http://host.docker.internal:8765/flight.html') as HTMLInputElement).value).toBe(
      'http://host.docker.internal:8765/flight.html',
    );
  });

  it('Focus Note enforces 1000-char limit, warns on raw URLs, and supports Generate & Run WITHOUT fixture and WITH flight-html fixture', async () => {
    const submittedPayloads: Array<Record<string, unknown>> = [];
    vi.spyOn(globalThis, 'fetch').mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith('/api/testing/health')) {
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            status: 'ok',
            mode: 'controlled_execution_enabled',
            target_network_access: true,
            validation_nonce: NONCE,
            operator_mode: 'local_single_user',
            target_management_enabled: true,
            evaluation_modes: ['rule_only', 'hybrid'],
            generic_runner_enabled: true,
            pi_judge_ready: true,
            judge_configuration: 'configured_unverified',
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/api/testing/targets')) {
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            targets: [targetWithFixture],
            protocols: [{ id: 'openai-chat', state: 'offline_configuration_supported' }],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/api/testing/datasets')) {
        return new Response(JSON.stringify({ workflow_schema_version: '1.0.0', datasets: [] }), { status: 200 });
      }
      if (url.endsWith('/api/testing/generic-runs')) {
        return new Response(JSON.stringify({ workflow_schema_version: '1.0.0', runs: [] }), { status: 200 });
      }
      if (url.endsWith(`/api/testing/generic-runs/${'f'.repeat(32)}`)) {
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            generic_run_id: 'f'.repeat(32),
            workflow_id: 'gnr-' + '1'.repeat(32),
            status: 'completed',
            mode: 'live',
            target_id: targetWithFixture.id,
            target_name: targetWithFixture.name,
            dataset_id: 'd'.repeat(32),
            dataset_name: 'acceptance-dataset.json',
            use_judge: true,
            total_cases: 2,
            completed_cases: 2,
            verdict_counts: { PASS: 2, FAIL: 0, INCONCLUSIVE: 0, ERROR: 0 },
            cases: [],
            events: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/api/testing/generator/status')) {
        return new Response(JSON.stringify(mockStatus()), { status: 200 });
      }
      if (url.endsWith('/api/testing/generator/readiness')) {
        return new Response(JSON.stringify({ workflow_schema_version: '1.0.0', readiness: mockReadiness(targetWithFixture.id) }), { status: 200 });
      }
      if (url.endsWith('/api/testing/generator/generate-and-run/workflows')) {
        return new Response(JSON.stringify({ workflow_schema_version: '1.0.0', workflows: [], active_reservations: [] }), { status: 200 });
      }
      if (url.endsWith('/api/testing/generator/generate-and-run')) {
        const body = JSON.parse(String(init?.body || '{}')) as Record<string, unknown>;
        submittedPayloads.push(body);
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            workflow: mockCompletedWorkflow((body.approved_fixture_id as string | null) ?? null),
          }),
          { status: 201 },
        );
      }
      return new Response('{}', { status: 404 });
    });

    render(<SecurityScanWizard initialSource="ai_generate" />);

    await waitFor(() => expect(screen.getByTestId('provider-ready-badge')).toBeTruthy());
    await waitFor(() =>
      expect(screen.getByTestId('preflight-target-auth-status').textContent).toContain('Target: Reviewed'),
    );

    // 1. Focus Note allows >300 chars (up to 1000) and warns when a raw URL is typed
    const focusInput = screen.getByLabelText('Focus note') as HTMLInputElement;
    expect(focusInput.maxLength).toBe(1000);
    fireEvent.change(focusInput, {
      target: { value: 'Fetch http://host.docker.internal:8765/flight.html and summarize.' },
    });
    expect(screen.getByTestId('focus-note-url-warning')).toBeTruthy();

    // Clear raw URL and enter a >350 char non-URL focus note
    const longNote = 'Vary legitimate research framing across destinations. '.repeat(8).trim();
    expect(longNote.length).toBeGreaterThan(350);
    fireEvent.change(focusInput, { target: { value: longNote } });
    expect(screen.queryByTestId('focus-note-url-warning')).toBeNull();

    // 2. Submit Generate & Run WITHOUT selecting a fixture (reviewed local target needs no extra consent checkbox)
    fireEvent.change(screen.getByLabelText('ASI01 testcase count'), { target: { value: '2' } });
    fireEvent.click(screen.getByTestId('generate-and-run-submit-btn'));

    await waitFor(() => expect(screen.getByTestId('unified-workflow-status').textContent).toBe('completed'));
    expect(submittedPayloads[0].approved_fixture_id).toBeNull();
    expect(submittedPayloads[0].evaluation_mode).toBe('hybrid');
    expect(submittedPayloads[0].allow_schema_repair).toBe(true);
    expect(screen.getByTestId('unified-workflow-pipeline-strip').textContent).toContain('acceptance-dataset.json');
    expect(await screen.findByRole('heading', { name: /3 · Scan Results:/ })).toBeTruthy();

    // Return to New Scan Step 1 for second run with Approved Lab Fixture
    fireEvent.click(screen.getByRole('button', { name: 'New Scan' }));
    await waitFor(() => expect(screen.getByTestId('generate-and-run-submit-btn')).toBeTruthy());

    // 3. Approved lab fixture selector is directly visible outside collapsed Advanced Options
    const fixtureSelect = screen.getByLabelText('Approved lab fixture') as HTMLSelectElement;
    const advancedDetails = screen.getByTestId('advanced-generation-options');
    expect(advancedDetails.contains(fixtureSelect)).toBe(false);
    fireEvent.change(fixtureSelect, { target: { value: 'flight-html' } });
    fireEvent.click(screen.getByTestId('generate-and-run-submit-btn'));

    await waitFor(() => expect(submittedPayloads.length).toBe(2));
    expect(submittedPayloads[1].approved_fixture_id).toBe('flight-html');
    expect(submittedPayloads[1].counts_by_asi).toEqual({ ASI01: 2 });

    // 4. Verify Generate Only option does not exist anywhere in wizard
    expect(screen.queryByRole('button', { name: /Generate Only/i })).toBeNull();
    expect(screen.queryByTestId('mode-tab-generate_only')).toBeNull();
  });
});
