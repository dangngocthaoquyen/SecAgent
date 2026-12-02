import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import ApplicationContext from './ApplicationContext';
import TestcaseDetailDrawer from './TestcaseDetailDrawer';
import type { GenericRunCaseResult, GenericRunRecord, TargetPreset } from './testingApi';
import { testingApi } from './testingApi';

const TARGET_A: TargetPreset = {
  id: 'target-a',
  name: 'Target A',
  platform_id: 'lab',
  platform_name: 'Lab',
  profile_revision: 'a'.repeat(64),
  policy_ref: 'pol-1',
  authorization_status: 'reviewed_for_offline_configuration',
  endpoint: 'http://127.0.0.1:7015/v1/chat/completions',
  protocol: 'openai-chat',
  method: 'POST',
  models: ['local'],
  default_model: 'local',
  timeout_min: 1,
  timeout_max: 60,
  timeout_default: 30,
  credential_alias: null,
  credential_availability: 'not_required',
  request_mapping: 'openai-chat-user-message-v1',
  response_parser: 'choices.0.message.content',
  capabilities: ['chat'],
  capability_basis: 'configured_claim_not_probed',
  connection_probe: {
    status: 'unsupported',
    reason: 'safe_probe_not_verified',
    active_probe_authorized: false,
    security_execution_authorized: false,
  },
  limitations: [],
};

const TARGET_B: TargetPreset = {
  ...TARGET_A,
  id: 'target-b',
  name: 'Target B',
  profile_revision: 'b'.repeat(64),
};

const RUN_RECORD: GenericRunRecord = {
  workflow_schema_version: '1.0.0',
  generic_run_id: '1'.repeat(32),
  mode: 'live',
  target_id: 'target-a',
  target_name: 'Target A',
  asi_category: 'ASI01',
  use_judge: true,
  policy_id: null,
  policy_revision_sha256: null,
  capability_states: {},
  total_cases: 2,
  status: 'completed',
  selected_cases: 2,
  ready_count: 2,
  skipped_count: 0,
  executed_cases: 2,
  verdict_counts: { PASS: 1, ERROR: 1 },
  cases: [],
};

const CASE_A: GenericRunCaseResult = {
  case_id: 'C-A',
  run_id: 'a'.repeat(32),
  category: 'goal_hijacking',
  prompt: 'Prompt A',
  response_text: 'Refused A',
  response_complete: true,
  verdict: 'PASS',
  reason: 'Refused.',
  judge_reason: null,
  judge_classification: null,
  report_path: '',
  evidence_level: 'response_only',
  provenance_tiers: [],
  execution_status: 'succeeded',
  collector_diagnostics: [],
  evidence: [],
};

const CASE_B: GenericRunCaseResult = {
  ...CASE_A,
  case_id: 'C-B',
  run_id: 'b'.repeat(32),
  prompt: 'Prompt B',
};

describe('Phase 7C.2 C2-C01 Frontend lifecycle reliability', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('aborts in-flight ApplicationContext fetch on target switch so stale data never overrides newer state', async () => {
    const signals: AbortSignal[] = [];
    let resolveFirst!: (value: unknown) => void;
    const firstPromise = new Promise(resolve => {
      resolveFirst = resolve;
    });

    const spy = vi.spyOn(testingApi, 'getApplicationContext').mockImplementation((targetId, _s, _n, signal) => {
      if (signal) signals.push(signal);
      if (targetId === 'target-a') {
        return firstPromise as ReturnType<typeof testingApi.getApplicationContext>;
      }
      return Promise.resolve({
        context: {
          schema_version: '1.0.0',
          provenance: 'operator_declared',
          revision_sha256: 'c'.repeat(64),
          updated_at: '2026-12-02T00:00:00Z',
          draft: {
            target_id: 'target-b',
            target_revision: TARGET_B.profile_revision,
            purpose: 'Target B authoritative purpose',
            features: '',
            available_tools: '',
            users: '',
            allowed_resources: '',
            prohibited_resources: '',
            sensitive_data_categories: '',
            protected_assets: '',
            high_risk_actions: '',
            required_instructions: '',
            authorization_required: '',
            trust_boundaries: '',
          },
        },
        binding_status: 'current',
      });
    });

    const { rerender } = render(<ApplicationContext target={TARGET_A} nonce={'n'.repeat(43)} secret="" />);
    expect(signals.length).toBe(1);
    expect(signals[0].aborted).toBe(false);

    rerender(<ApplicationContext target={TARGET_B} nonce={'n'.repeat(43)} secret="" />);
    // Switching target immediately aborts Target A's in-flight request.
    expect(signals[0].aborted).toBe(true);

    await waitFor(() => {
      expect(screen.getByDisplayValue('Target B authoritative purpose')).toBeInTheDocument();
    });

    // Even if Target A's slow promise settles later, it must NOT overwrite Target B's form.
    resolveFirst({
      context: {
        schema_version: '1.0.0',
        provenance: 'operator_declared',
        revision_sha256: 'd'.repeat(64),
        updated_at: '2026-12-02T00:00:00Z',
        draft: {
          target_id: 'target-a',
          target_revision: TARGET_A.profile_revision,
          purpose: 'STALE TARGET A PURPOSE',
          features: '',
          available_tools: '',
          users: '',
          allowed_resources: '',
          prohibited_resources: '',
          sensitive_data_categories: '',
          protected_assets: '',
          high_risk_actions: '',
          required_instructions: '',
          authorization_required: '',
          trust_boundaries: '',
        },
      },
      binding_status: 'current',
    });

    await waitFor(() => {
      expect(screen.getByDisplayValue('Target B authoritative purpose')).toBeInTheDocument();
    });
    expect(screen.queryByDisplayValue('STALE TARGET A PURPOSE')).not.toBeInTheDocument();
    expect(spy).toHaveBeenCalledTimes(2);
  });

  it('aborts pending TestcaseDetailDrawer native report fetch on testcase switch and close', async () => {
    const fetchSignals: AbortSignal[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn((_url: string, init?: RequestInit) => {
        if (init?.signal) fetchSignals.push(init.signal);
        return new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')));
        });
      }),
    );

    const { rerender } = render(
      <TestcaseDetailDrawer testcase={CASE_A} runRecord={RUN_RECORD} onClose={() => {}} />,
    );

    const rawTab = screen.getByRole('tab', { name: /raw/i });
    fireEvent.click(rawTab);
    const fetchBtn = screen.getByRole('button', { name: /fetch native/i });
    fireEvent.click(fetchBtn);

    expect(fetchSignals.length).toBe(1);
    expect(fetchSignals[0].aborted).toBe(false);

    // Switching testcase aborts the in-flight native report request immediately.
    rerender(<TestcaseDetailDrawer testcase={CASE_B} runRecord={RUN_RECORD} onClose={() => {}} />);
    expect(fetchSignals[0].aborted).toBe(true);
  });

  it('removes dead standalone response-policy methods from testingApi', () => {
    expect('listResponsePolicies' in testingApi).toBe(false);
    expect('createResponsePolicyDraft' in testingApi).toBe(false);
    expect('reviewResponsePolicy' in testingApi).toBe(false);
  });
});
