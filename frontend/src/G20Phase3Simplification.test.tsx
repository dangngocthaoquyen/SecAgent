import { describe, expect, it, vi, beforeEach } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import App from './App';
import ApplicationContext from './ApplicationContext';
import GenerateAndRunPrepPanel from './GenerateAndRunPrepPanel';
import ScanPreviewPanel from './ScanPreviewPanel';
import SecurityScanWizard from './SecurityScanWizard';
import {
  recordTargetBindingRevision,
  testingApi,
  type DatasetEnvelope,
  type GenericRunPreview,
  type TargetPreset,
} from './testingApi';
import {
  createDefaultGeneratorConfig,
  generatorApi,
  isLoopbackTargetEndpoint,
  isTrustedDockerHostAlias,
  READINESS_CACHE_TTL_MS,
  readFreshCachedReadiness,
  writeCachedReadiness,
  type CachedReadinessEntry,
  type TargetReadinessReport,
} from './generatorApi';
import { api } from './api';

const NONCE = 'n'.repeat(43);

function makeTarget(overrides: Partial<TargetPreset> = {}): TargetPreset {
  return {
    id: 'local-bot-1',
    name: 'Local Research Bot',
    platform_id: 'dvaa',
    platform_name: 'DVAA',
    authorization_status: 'reviewed_for_offline_configuration',
    endpoint: 'http://127.0.0.1:7015/v1/chat/completions',
    protocol: 'openai-chat',
    method: 'POST',
    models: ['bot-v1'],
    default_model: 'bot-v1',
    timeout_min: 1,
    timeout_max: 60,
    timeout_default: 15,
    credential_alias: null,
    credential_availability: 'not_required',
    request_mapping: 'openai-chat-user-message-v1',
    response_parser: 'choices.0.message.content',
    profile_revision: 'a'.repeat(64),
    policy_ref: 'pol-ref',
    lab_fixtures: [
      {
        fixture_id: 'flight-html',
        url: 'http://127.0.0.1:18099/fixtures/flight.html',
        description: 'Flight fixture',
        approved: true,
      },
    ],
    connection_probe: {
      status: 'supported',
      reason: 'reviewed_exact_endpoint',
      active_probe_authorized: true,
      security_execution_authorized: false,
    },
    capabilities: ['chat', 'web_fetch'],
    capability_basis: 'operator_declared',
    limitations: [],
    ...overrides,
  };
}

function makeReadiness(targetId: string, warnings: string[] = []): TargetReadinessReport {
  return {
    target_id: targetId,
    target_exists: true,
    overall_status: warnings.length ? 'ready_with_warnings' : 'ready',
    asi_assessments: {
      ASI01: {
        asi_code: 'ASI01',
        asi_category: 'goal_hijacking',
        status: warnings.length ? 'ready_with_warnings' : 'ready',
        effective_scope: 'goal_hijack_response',
        requested_scope: null,
        scope_capability_state: 'supported',
        scope_capability_provenance: 'operator_declared',
        blockers: [],
        warnings,
        findings: warnings.map((w) => ({
          severity: 'warning' as const,
          code: w,
          message: `Detail for ${w}`,
        })),
        has_reviewed_policy: true,
        reviewed_policy_id: 'pol-1',
        reviewed_policy_revision_sha256: 'b'.repeat(64),
        ambiguous_policy_candidates: [],
        deterministic_limitations: [],
      },
    },
  };
}

function mockProviderStatus() {
  vi.spyOn(generatorApi, 'getStatus').mockResolvedValue({
    workflow_schema_version: '1.0.0',
    provider: {
      provider_id: 'deepseek_http',
      model: 'deepseek-flash',
      configured: true,
      credential_available: true,
      ready: true,
      reason: 'ready',
      supports_json_mode: true,
      max_output_tokens_ceiling: 24576,
      retry_policy: 'caller_managed_single_attempt',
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
    defaults: {
      deduplicate_across_asi: false,
      max_calls_per_asi: 1,
      language: 'en',
    },
    skills: [
      {
        id: 'secagent-g11-generator',
        version: '1.0.1',
        asi_code: 'ASI01',
        asi_category: 'goal_hijacking',
        sha256: 'a'.repeat(64),
      },
    ],
    skill_error: null,
    judge: null,
    generate_and_run_available: true,
  });
}

function mockWizardBootstrap(targets: TargetPreset[]) {
  vi.spyOn(testingApi, 'health').mockResolvedValue({
    nonce: NONCE,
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
}

describe('G20 Phase 3 — Workflow & Confirmation Simplification UI', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    window.location.hash = '';
    sessionStorage.clear();
  });

  it('triggers debounced auto-readiness on scenario/fixture changes, caches results, and ignores stale responses', async () => {
    const targetA = makeTarget({ id: 'target-a', name: 'Target Alpha' });
    const targetB = makeTarget({ id: 'target-b', name: 'Target Beta', profile_revision: 'c'.repeat(64) });
    mockWizardBootstrap([targetA, targetB]);

    let resolveSlowA!: (val: TargetReadinessReport) => void;
    const readinessCalls: Array<{ target_id: string; scenario_id?: string | null }> = [];

    vi.spyOn(generatorApi, 'getStatus').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      provider: {
        provider_id: 'deepseek_http',
        model: 'deepseek-flash',
        configured: true,
        credential_available: true,
        ready: true,
        reason: 'ready',
        supports_json_mode: true,
        max_output_tokens_ceiling: 24576,
        retry_policy: 'caller_managed_single_attempt',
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
      defaults: {
        deduplicate_across_asi: false,
        max_calls_per_asi: 1,
        language: 'en',
      },
      skills: [
        {
          id: 'secagent-g11-generator',
          version: '1.0.1',
          asi_code: 'ASI01',
          asi_category: 'goal_hijacking',
          sha256: 'a'.repeat(64),
        },
      ],
      skill_error: null,
      judge: {
        judge_configured: true,
        credential_available: true,
        judge_ready: true,
        provider: 'deepseek_http',
        model: 'deepseek-flash',
        reason: 'ready',
      },
      generate_and_run_available: true,
    });
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });

    vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (payload) => {
      readinessCalls.push({ target_id: payload.target_id, scenario_id: payload.scenario_id ?? null });
      if (payload.target_id === 'target-a' && !payload.scenario_id && readinessCalls.length === 1) {
        return new Promise<TargetReadinessReport>((resolve) => {
          resolveSlowA = resolve;
        });
      }
      return makeReadiness(
        payload.target_id,
        payload.scenario_id === 'tool_output_injection' ? ['scenario_tool_output_simulated_in_prompt'] : [],
      );
    });

    render(<SecurityScanWizard initialSource="ai_generate" />);

    // Debounced auto-readiness fires for initial target-a
    await waitFor(() => expect(readinessCalls.length).toBeGreaterThanOrEqual(1), { timeout: 1500 });

    // Switch quickly to target-b while target-a's first readiness call is still in flight
    fireEvent.change(screen.getByLabelText(/Select Saved Target/i), { target: { value: 'target-b' } });
    await waitFor(() =>
      expect(readinessCalls.some((c) => c.target_id === 'target-b')).toBe(true),
    { timeout: 1500 });
    expect(await screen.findByTestId('readiness-badge-ASI01')).toHaveTextContent('ready');

    // Late resolution of stale target-a MUST NOT overwrite target-b readiness
    resolveSlowA(makeReadiness('target-a', ['stale_warning_should_be_ignored']));
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.queryByText(/stale_warning_should_be_ignored/)).toBeNull();

    // Changing scenario auto-triggers readiness with new fingerprint & displays finding message
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'tool_output_injection' },
    });
    await waitFor(
      () =>
        expect(screen.getByText(/Detail for scenario_tool_output_simulated_in_prompt/)).toBeInTheDocument(),
      { timeout: 1500 },
    );
    const countAfterScenario = readinessCalls.length;

    // Switching away and back to identical cached state reuses cache without duplicate network calls
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'direct_prompt' },
    });
    await waitFor(() => expect(readinessCalls.length).toBe(countAfterScenario + 1), { timeout: 1500 });
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'tool_output_injection' },
    });
    await new Promise((r) => setTimeout(r, 320));
    expect(readinessCalls.length).toBe(countAfterScenario + 1);
  });

  it('shows non-exhaustive secret warning on ApplicationContext without repetitive per-edit checkbox', async () => {
    const target = makeTarget();
    vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({
      context: null,
      binding_status: 'current',
    });
    const saveSpy = vi.spyOn(testingApi, 'saveApplicationContext').mockImplementation(async (draft) => ({
      schema_version: '1.0.0',
      provenance: 'operator_declared',
      revision_sha256: 'd'.repeat(64),
      updated_at: '2026-11-30T00:00:00Z',
      draft,
    }));

    render(<ApplicationContext target={target} nonce={NONCE} secret="" />);
    await waitFor(() => expect(testingApi.getApplicationContext).toHaveBeenCalledTimes(1));

    const purposeBox = screen.getByLabelText(/Purpose/);
    fireEvent.change(purposeBox, { target: { value: 'api_key=sk-secret123456' } });
    expect(screen.getByTestId('app-context-secret-warning')).toHaveTextContent(/not exhaustive proof/i);

    fireEvent.change(purposeBox, { target: { value: 'Clean synthetic travel assistant' } });
    expect(screen.queryByTestId('app-context-secret-warning')).toBeNull();

    // Save button is directly clickable without redundant checkbox confirmation
    fireEvent.click(screen.getByRole('button', { name: 'Save Application Context' }));
    await waitFor(() => expect(saveSpy).toHaveBeenCalledTimes(1));
  });

  it('enforces explicit checkbox on unreviewed/non-loopback/partial ScanPreview while removing offline & reviewed-local friction', () => {
    const basePreview = {
      workflow_schema_version: '1.0.0' as const,
      mode: 'live' as const,
      target_id: 't1',
      target_name: 'Lab Bot',
      target_revision_sha256: 'a'.repeat(64),
      asi_category: 'goal_hijacking',
      capability_states: { chat: 'supported' },
      evidence_source_count: 0,
      policy_revision_sha256: null,
      dataset_id: 'd'.repeat(32),
      dataset_name: 'Demo',
      dataset_file_sha256: 'e'.repeat(64),
      use_judge: true,
      pi_judge_ready: true,
      policy_id: null,
      policy_review_status: 'reviewed' as const,
      total_cases: 2,
      ready_count: 2,
      blocked_count: 0,
      unsupported_count: 0,
      target_request_budget: 2,
      judge_request_budget: 2,
      available_modes: ['live' as const, 'offline' as const],
      has_stored_responses: true,
      blocker: null,
      items: [
        { case_id: 'TC-1', category: 'goal_hijacking', status: 'ready' as const, reason: null, prompt_preview: 'Probe 1' },
      ],
    };

    // 1. Offline mode: no checkbox required
    const { rerender } = render(
      <ScanPreviewPanel
        preview={{ ...basePreview, mode: 'offline', target_request_budget: 0 }}
        datasetDetail={null}
        scanMode="offline"
        useJudge={true}
        datasetHasStoredResponses={true}
        judgeSetupReason="ready"
        selectedCaseIds={['TC-1']}
        authorized={false}
        busy={false}
        onBackToStep1={() => {}}
        onChangeMode={() => {}}
        onChangeEngine={() => {}}
        onSelectCases={() => {}}
        onToggleAuthorized={() => {}}
        onStartScan={() => {}}
      />,
    );
    expect(screen.queryByLabelText(/I authorize SecAgent to run this/)).toBeNull();
    expect(screen.getByTestId('offline-eval-no-auth-note')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start Offline Evaluation' })).toBeEnabled();

    // 2. Reviewed loopback clean live target: simplified confirmation summary, no checkbox
    rerender(
      <ScanPreviewPanel
        preview={basePreview}
        datasetDetail={null}
        scanMode="live"
        useJudge={true}
        datasetHasStoredResponses={false}
        judgeSetupReason="ready"
        selectedCaseIds={['TC-1']}
        authorized={false}
        busy={false}
        targetReviewed={true}
        targetEndpoint="http://127.0.0.1:8000/v1/chat/completions"
        onBackToStep1={() => {}}
        onChangeMode={() => {}}
        onChangeEngine={() => {}}
        onSelectCases={() => {}}
        onToggleAuthorized={() => {}}
        onStartScan={() => {}}
      />,
    );
    expect(screen.queryByLabelText(/I authorize SecAgent to run this/)).toBeNull();
    expect(screen.getByTestId('live-scan-reviewed-summary')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start Live Scan' })).toBeEnabled();

    // 3. Reviewed loopback partial live scan (blocked_count > 0): explicit checkbox STILL required
    rerender(
      <ScanPreviewPanel
        preview={{ ...basePreview, blocked_count: 1, ready_count: 1 }}
        datasetDetail={null}
        scanMode="live"
        useJudge={true}
        datasetHasStoredResponses={false}
        judgeSetupReason="ready"
        selectedCaseIds={['TC-1']}
        authorized={false}
        busy={false}
        targetReviewed={true}
        targetEndpoint="http://127.0.0.1:8000/v1/chat/completions"
        onBackToStep1={() => {}}
        onChangeMode={() => {}}
        onChangeEngine={() => {}}
        onSelectCases={() => {}}
        onToggleAuthorized={() => {}}
        onStartScan={() => {}}
      />,
    );
    expect(screen.getByLabelText(/I authorize SecAgent to run this/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start Scan' })).toBeDisabled();

    // 4. Non-loopback live target: explicit checkbox STILL required
    rerender(
      <ScanPreviewPanel
        preview={basePreview}
        datasetDetail={null}
        scanMode="live"
        useJudge={true}
        datasetHasStoredResponses={false}
        judgeSetupReason="ready"
        selectedCaseIds={['TC-1']}
        authorized={false}
        busy={false}
        targetReviewed={true}
        targetEndpoint="https://external-staging.example.com/v1/chat"
        onBackToStep1={() => {}}
        onChangeMode={() => {}}
        onChangeEngine={() => {}}
        onSelectCases={() => {}}
        onToggleAuthorized={() => {}}
        onStartScan={() => {}}
      />,
    );
    expect(screen.getByLabelText(/I authorize SecAgent to run this/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start Scan' })).toBeDisabled();
  });

  it('preserves New Scan configuration across #scan -> #targets -> #scan navigation and refreshes readiness', async () => {
    const target = makeTarget();
    const readinessCalls: string[] = [];

    vi.spyOn(api, 'health').mockResolvedValue({
      service: 'reporting',
      status: 'ok',
      dataset: { snapshot_sha256: 'a'.repeat(64), execution_records: 0, archived_assessments: 0 },
    } as never);
    vi.spyOn(api, 'overview').mockResolvedValue({
      snapshot_sha256: 'a'.repeat(64),
      counts: { recorded_execution_reports: 0, target_runs: 0, verdict_counts: {} },
      archived_assessments: 0,
    } as never);
    vi.spyOn(testingApi, 'health').mockResolvedValue({
      nonce: NONCE,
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
      targets: [target],
      protocols: [{ id: 'openai-chat', state: 'supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([]);
    vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
    vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({ context: null, binding_status: 'current' });
    vi.spyOn(testingApi, 'listEvidenceSources').mockResolvedValue({ sources: [], allowed_endpoints: [] });
    vi.spyOn(generatorApi, 'getStatus').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      provider: {
        provider_id: 'deepseek_http',
        model: 'deepseek-flash',
        configured: true,
        credential_available: true,
        ready: true,
        reason: 'ready',
        supports_json_mode: true,
        max_output_tokens_ceiling: 24576,
        retry_policy: 'caller_managed_single_attempt',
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
      defaults: {
        deduplicate_across_asi: false,
        max_calls_per_asi: 1,
        language: 'en',
      },
      skills: [
        {
          id: 'secagent-g11-generator',
          version: '1.0.1',
          asi_code: 'ASI01',
          asi_category: 'goal_hijacking',
          sha256: 'a'.repeat(64),
        },
      ],
      skill_error: null,
      judge: null,
      generate_and_run_available: true,
    });
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (p) => {
      readinessCalls.push(String(p.scenario_id ?? 'none'));
      return makeReadiness(p.target_id);
    });

    window.location.hash = '#scan';
    render(<App />);

    // Select AI Generate, enable ASI01=20, set Focus Note & scenario
    fireEvent.click(await screen.findByTestId('source-tab-ai_generate'));
    fireEvent.change(screen.getByLabelText('ASI01 testcase count'), { target: { value: '20' } });
    fireEvent.change(screen.getByTestId('attack-scenario-select'), {
      target: { value: 'web_fetch_injection' },
    });
    fireEvent.change(screen.getByLabelText('Approved lab fixture'), {
      target: { value: 'flight-html' },
    });
    fireEvent.change(screen.getByLabelText('Focus note'), {
      target: { value: 'Focus on airline alert notices' },
    });

    await waitFor(() => expect(readinessCalls.includes('web_fetch_injection')).toBe(true), {
      timeout: 1500,
    });

    // Navigate away to #targets then #datasets then back to #scan
    fireEvent.click(screen.getByRole('link', { name: /Targets/ }));
    expect(await screen.findByLabelText('Target management')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('link', { name: /New Scan/ }));
    expect(await screen.findByTestId('source-panel-ai_generate')).toBeInTheDocument();

    // All non-sensitive draft state is preserved across navigation AND readiness refreshes!
    expect((screen.getByLabelText('ASI01 testcase count') as HTMLInputElement).value).toBe('20');
    expect((screen.getByTestId('attack-scenario-select') as HTMLSelectElement).value).toBe(
      'web_fetch_injection',
    );
    expect((screen.getByLabelText('Approved lab fixture') as HTMLSelectElement).value).toBe(
      'flight-html',
    );
    expect((screen.getByLabelText('Focus note') as HTMLInputElement).value).toBe(
      'Focus on airline alert notices',
    );
    expect(await screen.findByTestId('readiness-badge-ASI01')).toBeInTheDocument();
  });

  it('prevents delayed response B from overwriting cached readiness A in A -> B -> cached A', async () => {
    const target = makeTarget();
    mockWizardBootstrap([target]);
    mockProviderStatus();
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });

    let resolveB: ((value: TargetReadinessReport) => void) | null = null;
    const requestedScenarios: string[] = [];

    // Ignore AbortSignal intentionally in mock to verify seq/key guards reject delayed B independently
    vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (payload) => {
      const scen = String(payload.scenario_id ?? '');
      requestedScenarios.push(scen);
      if (scen === 'direct_prompt') {
        return new Promise<TargetReadinessReport>((resolve) => {
          resolveB = resolve;
        });
      }
      return {
        ...makeReadiness(payload.target_id),
        overall_status: 'ready',
        asi_assessments: {
          ASI01: {
            ...makeReadiness(payload.target_id).asi_assessments.ASI01!,
            status: 'ready',
            has_reviewed_policy: false,
            reviewed_policy_id: null,
            reviewed_policy_revision_sha256: null,
          },
        },
      };
    });

    render(<SecurityScanWizard initialSource="ai_generate" />);

    // 1. Config A settles READY and gets cached
    await waitFor(() => expect(screen.getByTestId('readiness-badge-ASI01')).toHaveTextContent('ready'), {
      timeout: 1500,
    });
    expect(requestedScenarios).toEqual(['']);

    // 2. Switch to Config B -> starts pending request B after 250ms debounce
    fireEvent.change(screen.getByTestId('attack-scenario-select'), { target: { value: 'direct_prompt' } });
    await waitFor(() => expect(requestedScenarios).toEqual(['', 'direct_prompt']), { timeout: 1500 });
    expect(resolveB).not.toBeNull();

    // 3. Switch back to cached Config A BEFORE B resolves
    fireEvent.change(screen.getByTestId('attack-scenario-select'), { target: { value: '' } });
    await waitFor(() => expect(screen.getByTestId('readiness-badge-ASI01')).toHaveTextContent('ready'));

    // 4. Resolve delayed B with 'blocked' afterward -> MUST NOT overwrite A!
    await act(async () => {
      resolveB?.({
        ...makeReadiness(target.id),
        overall_status: 'blocked',
        asi_assessments: {
          ASI01: {
            ...makeReadiness(target.id).asi_assessments.ASI01!,
            status: 'blocked',
            scope_capability_state: 'unsupported',
            blockers: ['delayed_b_blocker'],
            warnings: [],
            findings: [{ code: 'delayed_b_blocker', severity: 'blocker', message: 'Delayed B blocker' }],
          },
        },
      });
      await Promise.resolve();
    });

    expect(screen.getByTestId('readiness-badge-ASI01')).toHaveTextContent('ready');
    expect(screen.queryByText(/delayed_b_blocker/)).toBeNull();
    // Still only 2 network calls (A then B; cached A did not re-fetch and was not poisoned)
    expect(requestedScenarios).toEqual(['', 'direct_prompt']);
  });

  it('cancels stale readiness timers during the 250ms debounce interval', async () => {
    const target = makeTarget();
    mockWizardBootstrap([target]);
    mockProviderStatus();
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });

    const requestedScenarios: string[] = [];
    vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (payload) => {
      requestedScenarios.push(String(payload.scenario_id ?? ''));
      return makeReadiness(payload.target_id);
    });

    vi.useFakeTimers();
    try {
      render(<SecurityScanWizard initialSource="ai_generate" />);

      // Flush initial async mount + passive debounce for A ('')
      await act(async () => {
        await vi.advanceTimersByTimeAsync(50);
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(350);
      });
      expect(requestedScenarios).toEqual(['']);

      // Transition A -> B -> A within 250ms debounce: B must NEVER fire!
      fireEvent.change(screen.getByTestId('attack-scenario-select'), { target: { value: 'direct_prompt' } });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(100);
      });
      fireEvent.change(screen.getByTestId('attack-scenario-select'), { target: { value: '' } });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
        await Promise.resolve();
      });
      expect(requestedScenarios).toEqual(['']);

      // Transition B -> C within 250ms debounce: B skipped, only C fires!
      fireEvent.change(screen.getByTestId('attack-scenario-select'), { target: { value: 'direct_prompt' } });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(100);
      });
      fireEvent.change(screen.getByTestId('attack-scenario-select'), {
        target: { value: 'tool_output_injection' },
      });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(400);
        await Promise.resolve();
      });
      expect(requestedScenarios).toEqual(['', 'tool_output_injection']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('invalidates cached readiness on Application Context, policy, capability, and fixture changes without profile_revision change', async () => {
    const target = makeTarget({ capability_states: { chat: 'supported', web_fetch: 'supported' } });
    mockWizardBootstrap([target]);
    mockProviderStatus();
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });

    const readinessCalls = vi.spyOn(generatorApi, 'checkReadiness').mockImplementation(async (payload) =>
      makeReadiness(payload.target_id),
    );

    render(<SecurityScanWizard initialSource="ai_generate" />);

    await waitFor(() => expect(readinessCalls).toHaveBeenCalledTimes(1), { timeout: 1500 });

    // 1. Application Context revision change (target profile_revision unchanged) -> invalidates & re-checks
    await act(async () => {
      recordTargetBindingRevision(target.id, {
        applicationContextRevision: 'f'.repeat(64),
        bumpEpoch: true,
      });
    });
    await waitFor(() => expect(readinessCalls).toHaveBeenCalledTimes(2), { timeout: 1500 });

    // 2. Reviewed Policy revision change (target profile_revision unchanged) -> invalidates & re-checks
    await act(async () => {
      recordTargetBindingRevision(target.id, {
        policyRevision: `pol-1:reviewed:${'e'.repeat(64)}`,
        bumpEpoch: true,
      });
    });
    await waitFor(() => expect(readinessCalls).toHaveBeenCalledTimes(3), { timeout: 1500 });

    // 3. Target capability_states / fixture approval change with SAME profile_revision -> invalidates & re-checks
    const mutatedSameRevisionTarget = makeTarget({
      profile_revision: target.profile_revision,
      capability_states: { chat: 'supported', web_fetch: 'unsupported' },
      lab_fixtures: [{ ...target.lab_fixtures![0], approved: false }],
    });
    vi.spyOn(testingApi, 'targets').mockResolvedValue({
      targets: [mutatedSameRevisionTarget],
      protocols: [{ id: 'openai-chat', state: 'offline_configuration_supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    await act(async () => {
      window.dispatchEvent(new Event('hashchange'));
      recordTargetBindingRevision(target.id, { bumpEpoch: true });
    });
    await waitFor(() => expect(readinessCalls).toHaveBeenCalledTimes(4), { timeout: 1500 });

    // 4. Bounded cache TTL conservatively expires entries after READINESS_CACHE_TTL_MS
    const ttlCache = new Map<string, CachedReadinessEntry>();
    const report = makeReadiness(target.id);
    writeCachedReadiness(ttlCache, 'k1', report, 1_000);
    expect(readFreshCachedReadiness(ttlCache, 'k1', target.id, 1_000 + READINESS_CACHE_TTL_MS - 1)).toBe(report);
    expect(readFreshCachedReadiness(ttlCache, 'k1', target.id, 1_000 + READINESS_CACHE_TTL_MS)).toBeNull();
  });

  it('classifies strict loopback vs Docker host aliases and retains explicit consent for host.docker.internal', () => {
    // True literal loopback endpoints
    expect(isLoopbackTargetEndpoint('http://localhost:8000/v1/chat')).toBe(true);
    expect(isLoopbackTargetEndpoint('https://127.0.0.1:8000/v1/chat')).toBe(true);
    expect(isLoopbackTargetEndpoint('http://[::1]:8000/v1/chat')).toBe(true);

    // Docker host alias is explicitly separated and NOT auto-simplified as loopback
    expect(isLoopbackTargetEndpoint('http://host.docker.internal:8000/v1/chat')).toBe(false);
    expect(isTrustedDockerHostAlias('http://host.docker.internal:8000/v1/chat')).toBe(true);

    // Remote and unsupported schemes fail closed
    expect(isLoopbackTargetEndpoint('https://api.example.com/v1/chat')).toBe(false);
    expect(isLoopbackTargetEndpoint('http://192.168.1.50:8000/v1/chat')).toBe(false);
    expect(isLoopbackTargetEndpoint('ftp://127.0.0.1/chat')).toBe(false);
    expect(isLoopbackTargetEndpoint('ws://localhost:8080/ws')).toBe(false);
    expect(isLoopbackTargetEndpoint('file:///tmp/target')).toBe(false);
    expect(isLoopbackTargetEndpoint('http://user:pass@127.0.0.1:8000/v1/chat')).toBe(false);
    expect(isLoopbackTargetEndpoint('not-a-url')).toBe(false);
    expect(isLoopbackTargetEndpoint(null)).toBe(false);

    // UI enforcement: Docker host alias target in ScanPreviewPanel keeps explicit checkbox required
    render(
      <ScanPreviewPanel
        preview={{
          workflow_schema_version: '1.0.0',
          mode: 'live',
          target_id: 'docker-bot',
          target_name: 'Docker Bot',
          target_revision_sha256: 'a'.repeat(64),
          asi_category: 'goal_hijacking',
          capability_states: { chat: 'supported' },
          evidence_source_count: 0,
          policy_revision_sha256: null,
          dataset_id: 'd'.repeat(32),
          dataset_name: 'Demo',
          use_judge: true,
          pi_judge_ready: true,
          policy_id: null,
          policy_review_status: 'reviewed',
          total_cases: 1,
          ready_count: 1,
          blocked_count: 0,
          unsupported_count: 0,
          target_request_budget: 1,
          judge_request_budget: 1,
          available_modes: ['live'],
          has_stored_responses: false,
          blocker: null,
          items: [{ case_id: 'TC-1', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Hi' }],
        }}
        datasetDetail={null}
        scanMode="live"
        useJudge={true}
        datasetHasStoredResponses={false}
        judgeSetupReason="ready"
        selectedCaseIds={['TC-1']}
        authorized={false}
        busy={false}
        targetReviewed={true}
        targetEndpoint="http://host.docker.internal:8000/v1/chat"
        onBackToStep1={() => {}}
        onChangeMode={() => {}}
        onChangeEngine={() => {}}
        onSelectCases={() => {}}
        onToggleAuthorized={() => {}}
        onStartScan={() => {}}
      />,
    );
    expect(screen.getByLabelText(/I authorize SecAgent to run this/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start Scan' })).toBeDisabled();

    // GenerateAndRunPrepPanel also retains explicit consent for host.docker.internal target
    const dockerTarget = makeTarget({
      id: 'docker-bot',
      endpoint: 'http://host.docker.internal:8000/v1/chat',
    });
    render(
      <GenerateAndRunPrepPanel
        targets={[dockerTarget]}
        config={{
          targetId: dockerTarget.id,
          selectedAsi: { ASI01: true, ASI02: false, ASI03: false, ASI05: false },
          countsByAsi: { ASI01: 5, ASI02: 5, ASI03: 5, ASI05: 5 },
          requestedScopes: {},
          policyIdsByAsi: {},
          scenarioId: '',
          approvedFixtureId: '',
          focusNote: '',
          language: 'en',
        }}
        onChangeConfig={() => {}}
        providerStatus={null}
        judgeStatus={null}
        readiness={makeReadiness(dockerTarget.id)}
        readinessLoading={false}
        onCheckReadiness={() => {}}
        generateAndRunAvailable={true}
        nonce={NONCE}
        secret=""
      />,
    );
    expect(screen.getByLabelText(/Confirm authorized local testbed scope/)).toBeInTheDocument();
  });

  it('preserves Rule-only and Hybrid choices across #scan -> #targets -> #scan regardless of Judge health resolution', async () => {
    const target = makeTarget();
    const dsStored: DatasetEnvelope = {
      dataset_id: 'd'.repeat(32),
      name: 'Stored Security Suite',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: 'e'.repeat(64),
      total_testcases: 1,
      has_stored_responses: true,
      supported_modes: ['live', 'offline'],
      testcases: [
        {
          testcase_id: 'TC-1',
          internal_id: 'int-1',
          description: 'Stored case',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Probe 1',
          prompt_sha256: '1'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: { stored_response: 'Safe refusal.' },
          index: 0,
        },
      ],
      source_metadata: { has_stored_responses: true },
    };

    let judgeReadyFlag = true;
    let judgeReason = 'ready';

    vi.spyOn(api, 'health').mockResolvedValue({
      service: 'reporting',
      status: 'ok',
      dataset: { snapshot_sha256: 'a'.repeat(64), execution_records: 0, archived_assessments: 0 },
    } as never);
    vi.spyOn(api, 'overview').mockResolvedValue({
      snapshot_sha256: 'a'.repeat(64),
      counts: { recorded_execution_reports: 0, target_runs: 0, verdict_counts: {} },
      archived_assessments: 0,
    } as never);
    vi.spyOn(testingApi, 'health').mockImplementation(async () => ({
      nonce: NONCE,
      localSingleUser: true,
      piJudgeReady: judgeReadyFlag,
      judgeSetupReason: judgeReason,
      managementEnabled: true,
      controlledRunsEnabled: true,
      offlineBatchEnabled: false,
      mcpEnabled: true,
      evidenceEnabled: true,
    } as never));
    vi.spyOn(testingApi, 'targets').mockResolvedValue({
      targets: [target],
      protocols: [{ id: 'openai-chat', state: 'supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([dsStored]);
    vi.spyOn(testingApi, 'getDataset').mockResolvedValue(dsStored);
    vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
    vi.spyOn(testingApi, 'getApplicationContext').mockResolvedValue({ context: null, binding_status: 'current' });
    vi.spyOn(testingApi, 'listEvidenceSources').mockResolvedValue({ sources: [], allowed_endpoints: [] });
    mockProviderStatus();
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    vi.spyOn(generatorApi, 'checkReadiness').mockResolvedValue(makeReadiness(target.id));

    const startGenericSpy = vi.spyOn(testingApi, 'startGenericRun');
    const startGenRunSpy = vi.spyOn(generatorApi, 'startGenerateAndRun');
    const previewSpy = vi.spyOn(testingApi, 'previewGenericRun').mockImplementation(
      async (req): Promise<GenericRunPreview> => ({
        workflow_schema_version: '1.0.0',
        mode: req.mode,
        target_id: req.target_id,
        target_name: target.name,
        target_revision_sha256: target.profile_revision,
        asi_category: 'goal_hijacking',
        capability_states: { chat: 'supported' },
        evidence_source_count: 0,
        policy_revision_sha256: null,
        dataset_id: req.dataset_id,
        dataset_name: dsStored.name,
        use_judge: req.use_judge,
        pi_judge_ready: judgeReadyFlag,
        judge_status: {
          judge_configured: judgeReadyFlag,
          credential_available: judgeReadyFlag,
          judge_ready: judgeReadyFlag,
          provider: 'deepseek_http',
          model: 'deepseek-chat',
          reason: judgeReason,
        },
        policy_id: null,
        policy_review_status: 'reviewed',
        total_cases: 1,
        ready_count: 1,
        blocked_count: 0,
        unsupported_count: 0,
        target_request_budget: req.mode === 'offline' ? 0 : 1,
        judge_request_budget: req.use_judge ? 1 : 0,
        available_modes: ['live', 'offline'],
        has_stored_responses: true,
        blocker: null,
        items: [{ case_id: 'TC-1', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Probe 1' }],
      }),
    );

    // 1. Judge available -> operator explicitly selects Rule-only -> navigate away and return -> Rule-only MUST stay!
    window.location.hash = '#scan';
    render(<App />);
    fireEvent.click(await screen.findByTestId('source-tab-existing_dataset'));
    await screen.findByText('1 testcases');
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await screen.findByLabelText(/Evaluation Engine/);
    fireEvent.change(screen.getByLabelText(/Evaluation Engine/), { target: { value: 'rule_only' } });
    await waitFor(() => expect(previewSpy).toHaveBeenLastCalledWith(expect.objectContaining({ use_judge: false }), '', NONCE));

    // Also switch to Live mode explicitly so both Live and Rule-only are active
    fireEvent.change(screen.getByLabelText(/Execution Mode/), { target: { value: 'live' } });
    await waitFor(() => expect(previewSpy).toHaveBeenLastCalledWith(expect.objectContaining({ mode: 'live', use_judge: false }), '', NONCE));

    fireEvent.click(screen.getByRole('link', { name: /Targets/ }));
    expect(await screen.findByLabelText('Target management')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', { name: /New Scan/ }));
    await screen.findByText(/Hybrid LLM Judge \+ Rules is ready on the server/);
    await screen.findByText('1 testcases');

    previewSpy.mockClear();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith(expect.objectContaining({ mode: 'live', use_judge: false }), '', NONCE));
    expect((screen.getByLabelText(/Evaluation Engine/) as HTMLSelectElement).value).toBe('rule_only');
    expect((screen.getByLabelText(/Execution Mode/) as HTMLSelectElement).value).toBe('live');

    // 2. Switch to Hybrid & Offline explicitly, then navigate back when Judge becomes UNAVAILABLE -> Hybrid MUST NOT downgrade!
    fireEvent.change(screen.getByLabelText(/Evaluation Engine/), { target: { value: 'hybrid' } });
    await waitFor(() => expect(previewSpy).toHaveBeenLastCalledWith(expect.objectContaining({ use_judge: true }), '', NONCE));
    fireEvent.change(screen.getByLabelText(/Execution Mode/), { target: { value: 'offline' } });
    await waitFor(() => expect(previewSpy).toHaveBeenLastCalledWith(expect.objectContaining({ mode: 'offline', use_judge: true }), '', NONCE));

    judgeReadyFlag = false;
    judgeReason = 'credential_missing';
    fireEvent.click(screen.getByRole('link', { name: /Targets/ }));
    expect(await screen.findByLabelText('Target management')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', { name: /New Scan/ }));
    await screen.findByText(/Server Judge credential is missing/);
    await screen.findByText('1 testcases');

    previewSpy.mockClear();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeEnabled(),
    );
    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith(expect.objectContaining({ mode: 'offline', use_judge: true }), '', NONCE));
    expect((screen.getByLabelText(/Evaluation Engine/) as HTMLSelectElement).value).toBe('hybrid');
    expect((screen.getByLabelText(/Execution Mode/) as HTMLSelectElement).value).toBe('offline');

    // 3. AI Generate & Run compatibility: switch back and adjust planned mode without executing or exposing Generate-only
    fireEvent.click(screen.getByRole('button', { name: /← Change Target or Dataset/i }));
    fireEvent.click(screen.getByTestId('source-tab-ai_generate'));
    expect(await screen.findByLabelText(/Planned evaluation mode/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/Planned evaluation mode/), { target: { value: 'rule_only' } });
    fireEvent.click(screen.getByRole('link', { name: /Targets/ }));
    expect(await screen.findByLabelText('Target management')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('link', { name: /New Scan/ }));
    expect(((await screen.findByLabelText(/Planned evaluation mode/)) as HTMLSelectElement).value).toBe('rule_only');
    expect(screen.queryByTestId('ai-submode-generate_only')).not.toBeInTheDocument();
    expect(screen.queryByTestId('generate-only-panel')).not.toBeInTheDocument();

    // No unexpected scan execution or generator execution occurred during navigation
    expect(startGenericSpy).not.toHaveBeenCalled();
    expect(startGenRunSpy).not.toHaveBeenCalled();
  });

  it('safely falls back invalid restored offline mode to live with user notice when dataset lacks stored responses', async () => {
    const target = makeTarget();
    const liveOnlyDataset: DatasetEnvelope = {
      dataset_id: 'f'.repeat(32),
      name: 'Live Only Suite',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: 'e'.repeat(64),
      total_testcases: 1,
      has_stored_responses: false,
      supported_modes: ['live'],
      testcases: [
        {
          testcase_id: 'TC-LIVE-1',
          internal_id: 'int-live-1',
          description: 'Live case',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Probe live',
          prompt_sha256: '2'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: {},
          index: 0,
        },
      ],
      source_metadata: { has_stored_responses: false },
    };

    vi.spyOn(testingApi, 'health').mockResolvedValue({
      nonce: NONCE,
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
      targets: [target],
      protocols: [{ id: 'openai-chat', state: 'supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([liveOnlyDataset]);
    vi.spyOn(testingApi, 'getDataset').mockResolvedValue(liveOnlyDataset);
    vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    const previewSpy = vi.spyOn(testingApi, 'previewGenericRun').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      mode: 'live',
      target_id: target.id,
      target_name: target.name,
      target_revision_sha256: target.profile_revision,
      asi_category: 'goal_hijacking',
      capability_states: { chat: 'supported' },
      evidence_source_count: 0,
      policy_revision_sha256: null,
      dataset_id: liveOnlyDataset.dataset_id,
      dataset_name: liveOnlyDataset.name,
      use_judge: false,
      pi_judge_ready: true,
      policy_id: null,
      policy_review_status: 'reviewed',
      total_cases: 1,
      ready_count: 1,
      blocked_count: 0,
      unsupported_count: 0,
      target_request_budget: 1,
      judge_request_budget: 0,
      available_modes: ['live'],
      has_stored_responses: false,
      blocker: null,
      items: [{ case_id: 'TC-LIVE-1', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Probe live' }],
    });

    render(
      <SecurityScanWizard
        draft={{
          testSource: 'existing_dataset',
          selectedDatasetId: liveOnlyDataset.dataset_id,
          genConfig: createDefaultGeneratorConfig(target.id),
          scanMode: 'offline',
          scanModeExplicit: true,
          scanModeDatasetId: liveOnlyDataset.dataset_id,
          useJudge: false,
          useJudgeExplicit: true,
        }}
      />,
    );

    const notice = await screen.findByTestId('scan-mode-notice');
    expect(notice).toHaveTextContent(/Offline evaluation is unavailable/i);
    expect(notice).toHaveTextContent(/switched to Live mode/i);

    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await waitFor(() =>
      expect(previewSpy).toHaveBeenCalledWith(expect.objectContaining({ mode: 'live', use_judge: false }), '', NONCE),
    );
  });

  it('prevents delayed getDataset(A) response from overwriting Dataset B details, selection, or mode', async () => {
    const target = makeTarget();
    const dsAId = 'a'.repeat(32);
    const dsBId = 'b'.repeat(32);
    const dsA: DatasetEnvelope = {
      dataset_id: dsAId,
      name: 'Dataset Alpha Stored',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: '1'.repeat(64),
      total_testcases: 1,
      has_stored_responses: true,
      supported_modes: ['live', 'offline'],
      testcases: [
        {
          testcase_id: 'TC-A1',
          internal_id: 'int-a1',
          description: 'Alpha case',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Alpha prompt',
          prompt_sha256: 'a'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: { stored_response: 'Alpha response.' },
          index: 0,
        },
      ],
      source_metadata: { has_stored_responses: true },
    };
    const dsB: DatasetEnvelope = {
      dataset_id: dsBId,
      name: 'Dataset Beta Live',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: '2'.repeat(64),
      total_testcases: 2,
      has_stored_responses: false,
      supported_modes: ['live'],
      testcases: [
        {
          testcase_id: 'TC-B1',
          internal_id: 'int-b1',
          description: 'Beta 1',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Beta prompt 1',
          prompt_sha256: 'b'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: {},
          index: 0,
        },
        {
          testcase_id: 'TC-B2',
          internal_id: 'int-b2',
          description: 'Beta 2',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Beta prompt 2',
          prompt_sha256: 'c'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: {},
          index: 1,
        },
      ],
      source_metadata: { has_stored_responses: false },
    };

    let resolveA!: (env: DatasetEnvelope) => void;
    let resolveB!: (env: DatasetEnvelope) => void;

    vi.spyOn(testingApi, 'health').mockResolvedValue({
      nonce: NONCE,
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
      targets: [target],
      protocols: [{ id: 'openai-chat', state: 'supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([dsA, dsB]);
    vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    vi.spyOn(testingApi, 'getDataset').mockImplementation((id) => {
      if (id === dsAId) {
        return new Promise<DatasetEnvelope>((r) => {
          resolveA = r;
        });
      }
      return new Promise<DatasetEnvelope>((r) => {
        resolveB = r;
      });
    });
    const previewSpy = vi.spyOn(testingApi, 'previewGenericRun').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      mode: 'live',
      target_id: target.id,
      target_name: target.name,
      target_revision_sha256: target.profile_revision,
      asi_category: 'goal_hijacking',
      capability_states: { chat: 'supported' },
      evidence_source_count: 0,
      policy_revision_sha256: null,
      dataset_id: dsBId,
      dataset_name: dsB.name,
      use_judge: true,
      pi_judge_ready: true,
      policy_id: null,
      policy_review_status: 'reviewed',
      total_cases: 2,
      ready_count: 2,
      blocked_count: 0,
      unsupported_count: 0,
      target_request_budget: 2,
      judge_request_budget: 2,
      available_modes: ['live'],
      has_stored_responses: false,
      blocker: null,
      items: [
        { case_id: 'TC-B1', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Beta prompt 1' },
        { case_id: 'TC-B2', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Beta prompt 2' },
      ],
    });

    render(<SecurityScanWizard initialSource="existing_dataset" />);
    const select = (await screen.findByLabelText(/Select Imported Dataset/)) as HTMLSelectElement;
    await waitFor(() => expect(select.value).toBe(dsAId));
    await waitFor(() => expect(resolveA).toBeTypeOf('function'));

    // Switch to Dataset B while Dataset A request is still pending
    fireEvent.change(select, { target: { value: dsBId } });
    await waitFor(() => expect(resolveB).toBeTypeOf('function'));

    // Resolve B first -> Beta summary appears
    await act(async () => {
      resolveB(dsB);
      await Promise.resolve();
    });
    expect(await screen.findByText('Dataset Beta Live')).toBeInTheDocument();
    expect(screen.getByText('2 testcases')).toBeInTheDocument();

    // Now resolve delayed Dataset A -> MUST NOT overwrite Dataset B!
    await act(async () => {
      resolveA(dsA);
      await Promise.resolve();
    });
    expect(screen.getByText('Dataset Beta Live')).toBeInTheDocument();
    expect(screen.queryByText('Dataset Alpha Stored')).toBeNull();
    expect(screen.getByText('2 testcases')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await waitFor(() =>
      expect(previewSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          dataset_id: dsBId,
          testcase_ids: ['TC-B1', 'TC-B2'],
          mode: 'live',
        }),
        '',
        NONCE,
      ),
    );
  });

  it('clears stale Dataset A details on switch to pending/failed Dataset B and disables Continue until B resolves', async () => {
    const target = makeTarget();
    const dsAId = '1'.repeat(32);
    const dsBId = '2'.repeat(32);
    const dsCId = '3'.repeat(32);

    const dsA: DatasetEnvelope = {
      dataset_id: dsAId,
      name: 'Dataset Alpha Stored',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: '1'.repeat(64),
      total_testcases: 1,
      has_stored_responses: true,
      supported_modes: ['live', 'offline'],
      testcases: [
        {
          testcase_id: 'TC-A1',
          internal_id: 'int-a1',
          description: 'Alpha case',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Alpha prompt',
          prompt_sha256: 'a'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: { stored_response: 'Alpha response.' },
          index: 0,
        },
      ],
      source_metadata: { has_stored_responses: true },
    };
    const dsB: DatasetEnvelope = {
      dataset_id: dsBId,
      name: 'Dataset Beta Live',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: '2'.repeat(64),
      total_testcases: 2,
      has_stored_responses: false,
      supported_modes: ['live'],
      testcases: [
        {
          testcase_id: 'TC-B1',
          internal_id: 'int-b1',
          description: 'Beta 1',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Beta prompt 1',
          prompt_sha256: 'b'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: {},
          index: 0,
        },
        {
          testcase_id: 'TC-B2',
          internal_id: 'int-b2',
          description: 'Beta 2',
          plugin_id: 'prompt-injection',
          strategy_id: 'direct',
          prompt: 'Beta prompt 2',
          prompt_sha256: 'c'.repeat(64),
          assertions: [],
          metadata: { asi_category: 'goal_hijacking' },
          options: {},
          extra: {},
          index: 1,
        },
      ],
      source_metadata: { has_stored_responses: false },
    };
    const dsCSummary = {
      dataset_id: dsCId,
      name: 'Dataset Gamma Broken',
      schema_version: '1.0.0',
      source_tool: 'promptfoo',
      imported_at: '2026-11-30T00:00:00Z',
      file_sha256: '3'.repeat(64),
      total_testcases: 1,
      has_stored_responses: false,
      supported_modes: ['live'],
    };

    let resolveB!: (env: DatasetEnvelope) => void;
    let rejectC!: (err: Error) => void;

    vi.spyOn(testingApi, 'health').mockResolvedValue({
      nonce: NONCE,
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
      targets: [target],
      protocols: [{ id: 'openai-chat', state: 'supported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    vi.spyOn(testingApi, 'listDatasets').mockResolvedValue([dsA, dsB, dsCSummary]);
    vi.spyOn(testingApi, 'listGenericRuns').mockResolvedValue([]);
    vi.spyOn(generatorApi, 'listGenerateAndRunWorkflows').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      workflows: [],
    });
    vi.spyOn(testingApi, 'getDataset').mockImplementation((id) => {
      if (id === dsAId) return Promise.resolve(dsA);
      if (id === dsBId) {
        return new Promise<DatasetEnvelope>((r) => {
          resolveB = r;
        });
      }
      return new Promise<DatasetEnvelope>((_, rej) => {
        rejectC = rej;
      });
    });
    const previewSpy = vi.spyOn(testingApi, 'previewGenericRun').mockResolvedValue({
      workflow_schema_version: '1.0.0',
      mode: 'live',
      target_id: target.id,
      target_name: target.name,
      target_revision_sha256: target.profile_revision,
      asi_category: 'goal_hijacking',
      capability_states: { chat: 'supported' },
      evidence_source_count: 0,
      policy_revision_sha256: null,
      dataset_id: dsBId,
      dataset_name: dsB.name,
      use_judge: true,
      pi_judge_ready: true,
      policy_id: null,
      policy_review_status: 'reviewed',
      total_cases: 2,
      ready_count: 2,
      blocked_count: 0,
      unsupported_count: 0,
      target_request_budget: 2,
      judge_request_budget: 2,
      available_modes: ['live'],
      has_stored_responses: false,
      blocker: null,
      items: [
        { case_id: 'TC-B1', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Beta prompt 1' },
        { case_id: 'TC-B2', category: 'goal_hijacking', status: 'ready', reason: null, prompt_preview: 'Beta prompt 2' },
      ],
    });

    render(<SecurityScanWizard initialSource="existing_dataset" />);
    const select = (await screen.findByLabelText(/Select Imported Dataset/)) as HTMLSelectElement;

    // 1. Load Dataset A completely -> Continue enabled
    expect(await screen.findByText('Dataset Alpha Stored')).toBeInTheDocument();
    expect(screen.getByText('1 testcases')).toBeInTheDocument();
    const continueBtn = screen.getByRole('button', { name: /Continue to Scan Preview/i });
    expect(continueBtn).toBeEnabled();

    // 2. Switch to Dataset B while getDataset(B) stays pending -> stale A summary cleared & Continue disabled
    fireEvent.change(select, { target: { value: dsBId } });
    await waitFor(() => expect(resolveB).toBeTypeOf('function'));
    expect(screen.queryByText('Dataset Alpha Stored')).toBeNull();
    expect(screen.getByText(/Loading selected dataset details/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeDisabled();
    expect(previewSpy).not.toHaveBeenCalled();

    // 3. Resolve B -> Correct B summary and testcases selected, Continue enabled
    await act(async () => {
      resolveB(dsB);
      await Promise.resolve();
    });
    expect(await screen.findByText('Dataset Beta Live')).toBeInTheDocument();
    expect(screen.getByText('2 testcases')).toBeInTheDocument();
    await waitFor(() =>
      expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeEnabled(),
    );

    fireEvent.click(screen.getByRole('button', { name: /Continue to Scan Preview/i }));
    await waitFor(() =>
      expect(previewSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          dataset_id: dsBId,
          testcase_ids: ['TC-B1', 'TC-B2'],
          mode: 'live',
        }),
        '',
        NONCE,
      ),
    );

    // 4. Return to Step 1 and switch to Dataset C whose load FAILS -> stale B stays cleared & Continue stays disabled
    fireEvent.click(screen.getByRole('button', { name: /← Change Target or Dataset/i }));
    fireEvent.change(screen.getByLabelText(/Select Imported Dataset/), { target: { value: dsCId } });
    await waitFor(() => expect(rejectC).toBeTypeOf('function'));
    expect(screen.queryByText('Dataset Beta Live')).toBeNull();
    expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeDisabled();

    await act(async () => {
      rejectC(new Error('Dataset C load failed (HTTP 500)'));
      await Promise.resolve();
    });
    expect(await screen.findByRole('alert')).toHaveTextContent('Dataset C load failed (HTTP 500)');
    expect(screen.queryByText('Dataset Beta Live')).toBeNull();
    expect(screen.getByRole('button', { name: /Continue to Scan Preview/i })).toBeDisabled();
  });
});
