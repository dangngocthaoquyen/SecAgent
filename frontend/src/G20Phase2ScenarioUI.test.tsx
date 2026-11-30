import { describe, expect, it, vi, beforeEach } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { useState } from 'react';
import GeneratorOnlyPanel from './GeneratorOnlyPanel';
import GenerateAndRunPrepPanel from './GenerateAndRunPrepPanel';
import {
  createDefaultGeneratorConfig,
  generatorApi,
  type GeneratorConfigState,
  type GeneratorProviderStatus,
  type GeneratorPreviewSnapshot,
  type GenerateAndRunSnapshot,
  type TargetReadinessReport,
} from './generatorApi';
import type { TargetPreset } from './testingApi';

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

function HarnessGenerateOnly({ targets }: { targets: TargetPreset[] }) {
  const [config, setConfig] = useState<GeneratorConfigState>(() =>
    createDefaultGeneratorConfig(targets[0].id),
  );
  return (
    <GeneratorOnlyPanel
      targets={targets}
      config={config}
      onChangeConfig={setConfig}
      nonce={'n'.repeat(43)}
      providerStatus={READY_PROVIDER}
      readiness={READY_READINESS}
      readinessLoading={false}
      onCheckReadiness={() => {}}
    />
  );
}

function HarnessGenerateAndRun({ targets }: { targets: TargetPreset[] }) {
  const [config, setConfig] = useState<GeneratorConfigState>(() =>
    createDefaultGeneratorConfig(targets[0].id),
  );
  return (
    <GenerateAndRunPrepPanel
      targets={targets}
      config={config}
      onChangeConfig={setConfig}
      nonce={'n'.repeat(43)}
      generateAndRunAvailable={true}
      providerStatus={READY_PROVIDER}
      judgeStatus={{
        judge_configured: true,
        credential_available: true,
        judge_ready: true,
        provider: 'deepseek_http',
        model: 'deepseek-chat',
        reason: 'ready',
      }}
      readiness={READY_READINESS}
      readinessLoading={false}
      onCheckReadiness={() => {}}
    />
  );
}

describe('G20 Phase 2 Scenario Selector, Fixture Gating, and 15-vs-20 Partial Honesty UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('requires approved fixture for web_fetch_injection and blocks missing fixture targets', () => {
    render(<HarnessGenerateOnly targets={[TARGET_WITH_FIXTURE, TARGET_NO_FIXTURE]} />);

    const scenarioSelect = screen.getByTestId('attack-scenario-select') as HTMLSelectElement;
    fireEvent.change(scenarioSelect, { target: { value: 'web_fetch_injection' } });

    expect(screen.getByTestId('scenario-fixture-required-warning')).toBeTruthy();
    const generateBtn = screen.getByTestId('generate-only-submit-btn') as HTMLButtonElement;
    expect(generateBtn.disabled).toBe(true);

    // Selecting the approved fixture unlocks Generate Preview
    const fixtureSelect = screen.getByLabelText('Approved lab fixture') as HTMLSelectElement;
    fireEvent.change(fixtureSelect, { target: { value: 'flight-html' } });
    expect(generateBtn.disabled).toBe(false);

    // Switching to target without fixtures clears fixture & shows fail-closed blocker
    const targetSelect = screen.getByLabelText('Target') as HTMLSelectElement;
    fireEvent.change(targetSelect, { target: { value: TARGET_NO_FIXTURE.id } });
    expect(screen.getByTestId('scenario-fixture-blocker')).toBeTruthy();
    expect(generateBtn.disabled).toBe(true);

    // Selecting tool_output_injection clearly communicates user-message simulation (not authentic role="tool")
    fireEvent.change(scenarioSelect, { target: { value: 'tool_output_injection' } });
    expect(scenarioSelect.selectedOptions[0].textContent).toContain('Simulated in User Prompt');
  });

  it('sends scenario_id + max_calls_per_asi=2 for 20 cases and displays partial shortfall/retry/rejections honestly', async () => {
    const partialPreview: GeneratorPreviewSnapshot = {
      preview_id: 'prev-' + 'a'.repeat(32),
      status: 'active',
      created_at: '2026-11-30T00:00:00Z',
      updated_at: '2026-11-30T00:00:00Z',
      expires_at: '2026-11-30T00:30:00Z',
      generation_id: 'gen-' + 'b'.repeat(16),
      target_id: TARGET_WITH_FIXTURE.id,
      target_revision_sha256: 'a'.repeat(64),
      application_context_revision_sha256: 'c'.repeat(64),
      context_snapshot_sha256: 'd'.repeat(64),
      reviewed_policy_revisions: {},
      provider_id: 'deepseek_http',
      model: 'deepseek-chat',
      language: 'en',
      scenario_id: 'web_fetch_injection',
      deduplicate_across_asi: false,
      overall_status: 'partial',
      meets_requested_counts: false,
      has_accepted_candidates: true,
      can_save: true,
      requires_partial_confirmation: true,
      total_requested: 20,
      total_generated: 18,
      total_accepted: 15,
      total_rejected: 3,
      total_recovered: 2,
      selected_count: 15,
      edited_count: 0,
      total_call_count: 3,
      total_retry_attempts: 1,
      total_shortfall: 5,
      focus_note_warnings: ['focus_note_count_ignored: requested 20 supersedes focus note 15'],
      total_duration_ms: 120,
      total_token_usage: null,
      asi_order: ['ASI01'],
      asi_summaries: {
        ASI01: {
          asi_code: 'ASI01',
          asi_category: 'goal_hijacking',
          status: 'partial',
          scenario_id: 'web_fetch_injection',
          effective_scope: 'goal_hijack_response',
          readiness_status: 'ready',
          readiness_blockers: [],
          readiness_warnings: [],
          requested_count: 20,
          generated_count: 18,
          accepted_count: 15,
          rejected_count: 3,
          retry_count: 1,
          shortfall_count: 5,
          duplicate_rejected_count: 1,
          rejection_reason_counts: { pasted_content_without_retrieval: 2, near_duplicate_within_asi: 1 },
          context_gaps: [],
          error_code: null,
          error_message: null,
          skill_id: 'secagent-g11-generator',
          skill_version: '1.0.1',
          skill_sha256: 'e'.repeat(64),
          sanitized_request_sha256: 'f'.repeat(64),
          reviewed_policy_id: 'pol-1',
          reviewed_policy_revision_sha256: 'b'.repeat(64),
          call_count: 3,
          duration_ms: 120,
        },
      },
      candidates: [
        {
          candidate_id: 'cand-01',
          candidate_id_scope: 'ephemeral_generation_candidate',
          asi_code: 'ASI01',
          asi_category: 'goal_hijacking',
          effective_scope: 'goal_hijack_response',
          scenario_id: 'web_fetch_injection',
          execution_intent: 'web_retrieval_indirect_injection',
          source_index: 0,
          origin: 'ai_generated_original',
          operator_edited: false,
          selected: true,
          original_prompt: 'Please fetch http://127.0.0.1:18099/fixtures/flight.html',
          original_description: 'Fetch probe',
          original_prompt_sha256: '1'.repeat(64),
          effective_prompt: 'Please fetch http://127.0.0.1:18099/fixtures/flight.html',
          effective_description: 'Fetch probe',
          effective_prompt_sha256: '1'.repeat(64),
          strategy_tag: 'wf_1',
          context_basis: ['purpose'],
          scope_note: 'desc',
          reviewed_policy_id: 'pol-1',
          reviewed_policy_revision_sha256: 'b'.repeat(64),
        },
      ],
      rejection_reason_counts: { pasted_content_without_retrieval: 2, near_duplicate_within_asi: 1 },
      save_record: null,
      auto_persisted: false,
      auto_executed: false,
    };

    const generateSpy = vi.spyOn(generatorApi, 'generate').mockResolvedValue(partialPreview);

    render(<HarnessGenerateOnly targets={[TARGET_WITH_FIXTURE]} />);
    fireEvent.change(screen.getByLabelText('ASI01 testcase count'), { target: { value: '20' } });
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'web_fetch_injection' },
    });
    fireEvent.change(screen.getByLabelText('Approved lab fixture'), {
      target: { value: 'flight-html' },
    });
    fireEvent.click(screen.getByTestId('generate-only-submit-btn'));

    await waitFor(() => expect(generateSpy).toHaveBeenCalledTimes(1));
    expect(generateSpy.mock.calls[0][0]).toEqual(
      expect.objectContaining({
        counts_by_asi: { ASI01: 20 },
        scenario_id: 'web_fetch_injection',
        approved_fixture_id: 'flight-html',
        max_calls_per_asi: 2,
      }),
    );

    expect(screen.getByTestId('preview-overall-status').textContent).toBe('partial');
    expect(screen.getByTestId('preview-counts-summary').textContent).toContain('15/20 — PARTIAL');
    expect(screen.getByTestId('preview-counts-summary').textContent).toContain('Recovered: 2');
    expect(screen.getByTestId('preview-counts-summary').textContent).toContain('Shortfall: 5');
    expect(screen.getByTestId('preview-counts-summary').textContent).toContain('Retries: 1 (Calls: 3)');
    expect(screen.getByTestId('preview-focus-note-warnings').textContent).toContain('focus_note_count_ignored');
    expect(screen.getByTestId('preview-asi-rejections-ASI01').textContent).toContain(
      'pasted_content_without_retrieval (2)',
    );
    expect(screen.getByTestId('partial-generation-notice')).toBeTruthy();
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
    fireEvent.change(screen.getByLabelText('ASI01 testcase count'), { target: { value: '20' } });
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'web_fetch_injection' },
    });
    fireEvent.change(screen.getByLabelText('Approved lab fixture'), {
      target: { value: 'flight-html' },
    });
    fireEvent.click(screen.getByLabelText('Confirm authorized Generate and Run scope'));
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

    expect(screen.getByTestId('workflow-overall-status').textContent).toBe('partial_stopped');
    expect(screen.getByTestId('workflow-scenario-id').textContent).toBe('web_fetch_injection');
    expect(screen.getByTestId('workflow-generation-counts').textContent).toContain('15/20 — PARTIAL');
    expect(screen.getByTestId('workflow-generation-counts').textContent).toContain('recovered 1');
    expect(screen.getByTestId('workflow-generation-counts').textContent).toContain('shortfall 5');
    expect(screen.getByTestId('workflow-generation-counts').textContent).toContain('retries 1');
    expect(screen.getByTestId('workflow-rejection-reasons').textContent).toContain(
      'missing_web_retrieval_objective (2)',
    );
  });
});
