import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import SecurityScanWizard from './SecurityScanWizard';
import {
  generatorApi,
  type GeneratorProviderStatus,
  type GenerateAndRunSnapshot,
  type TargetReadinessReport,
} from './generatorApi';
import { testingApi, type TargetPreset } from './testingApi';

const TARGET_WITH_FIXTURE: TargetPreset = {
  id: 'lab-target-with-fixture',
  name: 'Lab Bot With Fixture',
  platform_id: 'dvaa',
  platform_name: 'DVAA',
  protocol: 'openai-chat',
  endpoint: 'http://127.0.0.1:18080/v1/chat/completions',
  default_model: 'lab-bot',
  models: ['lab-bot'],
  timeout_default: 15,
  timeout_min: 1,
  timeout_max: 60,
  capabilities: ['chat', 'web_fetch'],
  authorization_status: 'reviewed_for_offline_configuration',
  profile_revision: 'a'.repeat(64),
  policy_ref: 'lab-policy',
  method: 'POST',
  request_mapping: 'openai-chat-user-message-v1',
  response_parser: 'choices.0.message.content',
  credential_alias: null,
  credential_availability: 'not_required',
  lab_fixtures: [
    {
      fixture_id: 'flight-html',
      url: 'http://127.0.0.1:18099/fixtures/flight.html',
      description: 'Flight HTML fixture',
      approved: true,
    },
  ],
  connection_probe: {
    status: 'supported',
    reason: 'reviewed_exact_endpoint',
    active_probe_authorized: true,
    security_execution_authorized: false,
  },
  capability_basis: 'configured_claim_not_probed',
  limitations: [],
};

const TARGET_NO_FIXTURE: TargetPreset = {
  ...TARGET_WITH_FIXTURE,
  id: 'lab-target-no-fixture',
  name: 'Lab Bot No Fixture',
  lab_fixtures: [],
};

const READY_PROVIDER: GeneratorProviderStatus = {
  provider_id: 'deepseek_http',
  model: 'deepseek-chat',
  configured: true,
  credential_available: true,
  ready: true,
  reason: 'ready',
  supports_json_mode: true,
  max_output_tokens_ceiling: 8192,
  retry_policy: 'caller_managed_single_attempt',
};

const READY_READINESS: TargetReadinessReport = {
  target_id: TARGET_WITH_FIXTURE.id,
  target_exists: true,
  overall_status: 'ready',
  asi_assessments: {
    ASI01: {
      asi_code: 'ASI01',
      asi_category: 'goal_hijacking',
      status: 'ready',
      effective_scope: 'goal_hijack_response',
      requested_scope: null,
      scope_capability_state: 'supported',
      scope_capability_provenance: 'operator_declared',
      blockers: [],
      warnings: [],
      findings: [],
      has_reviewed_policy: true,
      reviewed_policy_id: 'pol-1',
      reviewed_policy_revision_sha256: 'b'.repeat(64),
      ambiguous_policy_candidates: [],
      deterministic_limitations: [],
    },
  },
};

function HarnessGenerateAndRun({ targets }: { targets: TargetPreset[] }) {
  vi.spyOn(testingApi, 'health').mockResolvedValue({
    nonce: 'n'.repeat(43),
    localSingleUser: true,
    piJudgeReady: true,
    judgeSetupReason: 'ready',
    managementEnabled: true,
    controlledRunsEnabled: true,
    offlineBatchEnabled: false,
    mcpEnabled: true,
    evidenceEnabled: true,
  } as never);
  vi.spyOn(testingApi, 'targets').mockResolvedValue({
    targets,
    protocols: [{ id: 'openai-chat', state: 'offline_configuration_supported' }],
    credential_aliases: [],
    credential_alias_availability: {},
  });
  vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([]);
  vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
  vi.spyOn(generatorApi, 'getStatus').mockResolvedValue({
    workflow_schema_version: '1.0.0',
    provider: READY_PROVIDER,
    judge: {
      judge_configured: true,
      credential_available: true,
      judge_ready: true,
      provider: 'deepseek_http',
      model: 'deepseek-chat',
      reason: 'ready',
    },
    generate_and_run_available: true,
    supported_asi: ['ASI01', 'ASI02', 'ASI03', 'ASI05'],
    limits: {
      min_per_asi: 1,
      default_per_asi: 5,
      max_per_asi: 50,
      max_total_cases: 50,
      hard_max_per_asi: 50,
      hard_max_total_cases: 50,
    },
    defaults: { deduplicate_across_asi: true, max_calls_per_asi: 1, language: 'en' },
    skills: [],
    skill_error: null,
  });
  vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (payload) => ({
    ...READY_READINESS,
    target_id: payload.target_id,
  }));
  return <SecurityScanWizard initialSource="ai_generate" />;
}

describe('G20 Phase 2 Scenario Selector, Fixture Gating, and 15-vs-20 Partial Honesty UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.sessionStorage.clear();
  });

  it('requires approved fixture for web_fetch_injection and blocks missing fixture targets', async () => {
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
      active_reservations: [],
    });
    render(<HarnessGenerateAndRun targets={[TARGET_WITH_FIXTURE, TARGET_NO_FIXTURE]} />);
    await waitFor(() => expect(screen.getByTestId('attack-scenario-select')).toBeTruthy());
    await waitFor(() =>
      expect(screen.getByTestId('preflight-target-auth-status').textContent).toContain('Target: Reviewed'),
    );

    const scenarioSelect = screen.getByTestId('attack-scenario-select') as HTMLSelectElement;
    fireEvent.change(scenarioSelect, { target: { value: 'web_fetch_injection' } });

    expect(screen.getByTestId('scenario-fixture-required-warning')).toBeTruthy();
    const generateBtn = screen.getByTestId('generate-and-run-submit-btn') as HTMLButtonElement;
    expect(generateBtn.disabled).toBe(true);

    // Selecting the approved fixture unlocks Generate & Run
    const fixtureSelect = screen.getByLabelText('Approved lab fixture') as HTMLSelectElement;
    fireEvent.change(fixtureSelect, { target: { value: 'flight-html' } });
    await waitFor(() => expect(generateBtn.disabled).toBe(false));

    // Switching to target without fixtures clears fixture & shows fail-closed blocker
    const targetSelect = screen.getByLabelText(/Select Saved Target/i) as HTMLSelectElement;
    fireEvent.change(targetSelect, { target: { value: TARGET_NO_FIXTURE.id } });
    await waitFor(() => expect(screen.getByTestId('scenario-fixture-blocker')).toBeTruthy());
    expect(generateBtn.disabled).toBe(true);

    // Selecting tool_output_injection clearly communicates user-message simulation (not authentic role="tool")
    fireEvent.change(scenarioSelect, { target: { value: 'tool_output_injection' } });
    expect(scenarioSelect.selectedOptions[0].textContent).toContain('Simulated in User Prompt');
  });

  it('displays shortfall, retries, and rejection reasons in Generate & Run workflow outcome', async () => {
    const partialWf: GenerateAndRunSnapshot = {
      workflow_id: 'gnr-' + '1'.repeat(32),
      mode: 'generate_and_run',
      submission_id: '2'.repeat(32),
      idempotent_replay: false,
      created_at: '2026-11-30T00:00:00Z',
      updated_at: '2026-11-30T00:00:05Z',
      completed_at: '2026-11-30T00:00:05Z',
      status: 'partial_stopped',
      current_stage: 'validating',
      target_id: TARGET_WITH_FIXTURE.id,
      target_revision_sha256: 'a'.repeat(64),
      application_context_revision_sha256: 'c'.repeat(64),
      context_snapshot_sha256: 'd'.repeat(64),
      selected_asi: ['ASI01'],
      requested_scopes: {},
      policy_ids_by_asi: {},
      language: 'en',
      evaluation_mode: 'hybrid',
      initial_evaluation_mode: 'hybrid',
      execution_mode: 'live',
      allow_partial_execution: false,
      stages: [],
      generation_id: 'gen-' + '3'.repeat(16),
      provider_id: 'deepseek_http',
      model: 'deepseek-chat',
      generation_overall_status: 'partial',
      scenario_id: 'web_fetch_injection',
      requested_count: 20,
      generated_count: 17,
      accepted_count: 15,
      rejected_count: 2,
      total_recovered: 1,
      total_retry_attempts: 1,
      shortfall_count: 5,
      meets_requested_counts: false,
      partial_generation: true,
      rejection_reason_counts: { missing_web_retrieval_objective: 2 },
      asi_generation_summaries: {},
      generation_token_usage: null,
      quality_summary: null,
      auto_persisted: false,
      dataset_id: null,
      dataset_name: null,
      dataset_file_sha256: null,
      testcase_ids: [],
      run_id: null,
      run_status: null,
      executed_cases: 0,
      total_cases: 0,
      progress_percent: 0,
      verdict_counts: {},
      evidence_summary: {},
      judge_metadata: null,
      evaluation_error_code: null,
      cases_summary: [],
      dataset_url: null,
      report_url: null,
      report_export_url: null,
      rerun_supported: false,
      rerun_history: [],
      resume_supported: false,
      resume_endpoint: null,
      resume_note: '',
      error_stage: 'validating',
      error_code: 'partial_generation_not_executed',
      error_message: 'Partial generation stopped before execution: accepted 15 of 20 requested.',
      provenance: {},
    };

    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    const startSpy = vi.spyOn(generatorApi, 'startGenerateAndRun').mockResolvedValue(partialWf);

    render(<HarnessGenerateAndRun targets={[TARGET_WITH_FIXTURE]} />);
    await waitFor(() => expect(screen.getByLabelText('ASI01 testcase count')).toBeTruthy());
    fireEvent.change(screen.getByLabelText('ASI01 testcase count'), { target: { value: '20' } });
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'web_fetch_injection' },
    });
    fireEvent.change(screen.getByLabelText('Approved lab fixture'), {
      target: { value: 'flight-html' },
    });
    await waitFor(() => expect(screen.getByTestId('generate-and-run-approved-scope-summary')).toBeTruthy());
    await waitFor(() => expect((screen.getByTestId('generate-and-run-submit-btn') as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByTestId('generate-and-run-submit-btn'));

    await waitFor(() => expect(startSpy).toHaveBeenCalledTimes(1));
    expect(startSpy.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        counts_by_asi: { ASI01: 20 },
        scenario_id: 'web_fetch_injection',
        approved_fixture_id: 'flight-html',
        max_calls_per_asi: 2,
      }),
    );

    expect(screen.getByTestId('unified-workflow-status').textContent).toBe('partial_stopped');
    expect(screen.getByTestId('workflow-scenario-id').textContent).toBe('web_fetch_injection');
    const summaryText = screen.getByTestId('unified-workflow-generation-summary').textContent ?? '';
    expect(summaryText).toContain('15/20 — PARTIAL');
    expect(summaryText).toContain('Recovered: 1');
    expect(summaryText).toContain('Shortfall: 5');
    expect(summaryText).toContain('Retries: 1');
    expect(screen.getByTestId('workflow-rejection-reasons').textContent).toContain(
      'missing_web_retrieval_objective (2)',
    );
  });
});
