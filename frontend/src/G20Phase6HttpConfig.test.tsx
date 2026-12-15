import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatTargetProtocolLabel } from './scanFormatters';
import SecurityScanWizard from './SecurityScanWizard';
import TargetConfiguration from './TargetConfiguration';
import TargetManager from './TargetManager';
import { testingApi, type TargetPreset } from './testingApi';
import { preset } from './test/targetFixtures';

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const chatPreset: TargetPreset = {
  ...preset,
  id: 'dvaa-researchbot',
  name: 'DVAA ResearchBot',
  protocol: 'openai-chat',
  endpoint: 'http://127.0.0.1:7015/v1/chat/completions',
  default_model: 'researchbot',
  models: ['researchbot'],
  timeout_min: 1,
  timeout_max: 120,
  timeout_default: 90,
};

const httpJsonPreset: TargetPreset = {
  ...preset,
  id: 'custom-rest-agent',
  name: 'Custom REST Agent',
  platform_id: 'custom-rest',
  platform_name: 'Custom REST',
  protocol: 'http-json',
  endpoint: 'http://127.0.0.1:8000/api/agent/runs',
  default_model: '',
  models: [],
  timeout_min: 1,
  timeout_max: 600,
  timeout_default: 240,
  request_mapping: 'http-json-template-v1',
  response_parser: 'answer',
  capabilities: ['http_json'],
  http_config: {
    method: 'POST',
    body_template: { goal: '{{input}}' },
    headers: {},
    response: { text_path: 'answer' },
  },
};

const mcpPreset: TargetPreset = {
  ...preset,
  id: 'dvaa-toolbot',
  name: 'DVAA ToolBot',
  authorization_status: 'retired_protocol',
  protocol_retired: true,
  protocol: 'mcp-jsonrpc',
  endpoint: 'http://127.0.0.1:7010/',
  default_model: 'toolbot',
  models: ['toolbot'],
  timeout_min: 1,
  timeout_max: 60,
  timeout_default: 30,
  request_mapping: 'mcp-tools-call-v1',
  response_parser: 'mcp-jsonrpc-result-v1',
  capabilities: ['tool_call'],
  connection_probe: {
    status: 'unsupported',
    reason: 'mcp_protocol_retired',
    active_probe_authorized: false,
    security_execution_authorized: false,
  },
};

describe('G20 Phase 6 HTTP target labels, timeouts, and configuration clarity', () => {
  it('formats canonical protocol labels consistently', () => {
    expect(formatTargetProtocolLabel('openai-chat')).toBe('HTTP Chat');
    expect(formatTargetProtocolLabel('http-json')).toBe('HTTP JSON');
    expect(formatTargetProtocolLabel('mcp-jsonrpc')).toBe('Historical MCP (Retired)');
  });

  it('displays accurate protocol labels in SecurityScanWizard and disables retired historical mcp-jsonrpc targets', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(async input => {
      const url = String(input);
      if (url.endsWith('/api/testing/health')) {
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            status: 'ok',
            mode: 'controlled_execution_enabled',
            target_network_access: true,
            validation_nonce: 'n'.repeat(43),
            operator_mode: 'local_single_user',
            target_management_enabled: true,
            evaluation_modes: ['rule_only', 'hybrid'],
            judge_configuration: 'configured_unverified',
            generic_runner_enabled: true,
            pi_judge_ready: false,
          }),
          { status: 200 },
        );
      }
      if (url.endsWith('/api/testing/targets')) {
        return new Response(
          JSON.stringify({
            workflow_schema_version: '1.0.0',
            targets: [chatPreset, httpJsonPreset, mcpPreset],
            protocols: [
              { id: 'openai-chat', state: 'supported' },
              { id: 'http-json', state: 'supported' },
              { id: 'a2a', state: 'unsupported' },
            ],
            credential_aliases: [],
            credential_alias_availability: {},
          }),
          { status: 200 },
        );
      }
      if (url.includes('/api/testing/generator/status')) {
        return new Response(JSON.stringify({ configured: false, ready: false }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ workflow_schema_version: '1.0.0', datasets: [], policies: [], runs: [] }),
        { status: 200 },
      );
    });

    render(<SecurityScanWizard />);

    const select = await screen.findByLabelText(/Select Saved Target/i);
    await waitFor(() => {
      const optionEls = Array.from((select as HTMLSelectElement).options);
      const options = optionEls.map(o => o.textContent);
      expect(options).toContain('DVAA ResearchBot (HTTP Chat · http://127.0.0.1:7015/v1/chat/completions)');
      expect(options).toContain('Custom REST Agent (HTTP JSON · http://127.0.0.1:8000/api/agent/runs)');
      expect(options).toContain('DVAA ToolBot (Historical MCP (Retired) · http://127.0.0.1:7010/)');
      const mcpOpt = optionEls.find(o => o.value === 'dvaa-toolbot');
      expect(mcpOpt?.disabled).toBe(true);
    });

    // Selecting http-json shows HTTP JSON label without trailing dot when default_model is empty
    fireEvent.change(select, { target: { value: 'custom-rest-agent' } });
    const summary = screen.getByLabelText('Selected Target Summary');
    expect(summary).toHaveTextContent('HTTP JSON (http-json)');
    expect(summary.textContent).not.toContain('http-json ·');
  });

  it('enforces canonical HTTP protocol timeout bounds (1-120 openai-chat, 1-600 http-json) and excludes mcp-jsonrpc from creation in TargetManager', async () => {
    const validate = vi.spyOn(testingApi, 'validateManaged').mockResolvedValue(true);

    render(
      <TargetManager
        enabled
        localSingleUser
        nonce={'n'.repeat(43)}
        existingProfiles={[chatPreset, httpJsonPreset, mcpPreset]}
        target={chatPreset}
        onChanged={vi.fn()}
      />,
    );

    // Target list rows use canonical protocol labels (including read-only historical MCP)
    expect(screen.getByRole('button', { name: /ResearchBot/ })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Custom REST Agent/ })).toBeInTheDocument();
    expect(screen.getByText('Retired')).toBeInTheDocument();

    // Open Add Target form: default openai-chat has max=120, and mcp-jsonrpc is not selectable
    fireEvent.click(screen.getByRole('button', { name: '+ New target' }));
    const protocolSelect = screen.getByLabelText('Protocol') as HTMLSelectElement;
    expect(Array.from(protocolSelect.options).map(o => o.value)).toEqual(['openai-chat', 'http-json']);
    fireEvent.click(screen.getByText('Advanced'));
    const timeoutInput = screen.getByLabelText(/Timeout \(seconds, 1–120\)/) as HTMLInputElement;
    expect(timeoutInput.max).toBe('120');

    // Fill 90s timeout on openai-chat and validate cleanly
    fireEvent.change(screen.getByLabelText('Platform identifier'), { target: { value: 'lab' } });
    fireEvent.change(screen.getByLabelText('Platform name'), { target: { value: 'Lab' } });
    fireEvent.change(screen.getByLabelText('Target identifier'), { target: { value: 'chat-90' } });
    fireEvent.change(screen.getByLabelText('Target display name'), { target: { value: 'Chat 90' } });
    fireEvent.change(screen.getByLabelText('Endpoint URL'), { target: { value: 'http://127.0.0.1:7004/v1/chat/completions' } });
    fireEvent.change(screen.getByLabelText('Model identifier'), { target: { value: 'codebot' } });
    fireEvent.change(timeoutInput, { target: { value: '90' } });
    fireEvent.click(screen.getByRole('button', { name: 'Validate Target Details' }));
    await waitFor(() =>
      expect(validate).toHaveBeenCalledWith(
        expect.objectContaining({ protocol: 'openai-chat', timeout_seconds: 90 }),
        null,
        '',
        'n'.repeat(43),
      ),
    );

    // Switching to http-json exposes 1-600 limit
    fireEvent.change(protocolSelect, { target: { value: 'http-json' } });
    fireEvent.click(screen.getByText('HTTP mapping'));
    const restTimeoutInput = screen.getByLabelText(/HTTP request timeout \(seconds, 1–600\)/) as HTMLInputElement;
    expect(restTimeoutInput.max).toBe('600');
  });

  it('clarifies saved live scan timeout vs target draft validation in TargetConfiguration', async () => {
    vi.spyOn(testingApi, 'health').mockResolvedValue({
      nonce: 'n'.repeat(43),
      managementEnabled: true,
      localSingleUser: true,
      evidenceSourcesEnabled: false,
    } as never);
    vi.spyOn(testingApi, 'targets').mockResolvedValue({
      targets: [chatPreset],
      protocols: [{ id: 'openai-chat', state: 'supported' }, { id: 'a2a', state: 'unsupported' }],
      credential_aliases: [],
      credential_alias_availability: {},
    });
    const validateDraft = vi.spyOn(testingApi, 'validate').mockResolvedValue({
      configuration_status: 'valid',
      errors: [],
      target_id: chatPreset.id,
      profile_revision: chatPreset.profile_revision,
      connection_reachable: null,
      runtime_protocol_compatible: null,
      target_execution_performed: false,
      security_verdict: null,
    });

    render(<TargetConfiguration initialTargetId={chatPreset.id} />);

    await waitFor(() => expect(validateDraft).toHaveBeenCalled());
    fireEvent.click(screen.getByText('Advanced Settings'));
    expect(screen.getByText(/Saved timeout: 90s/)).toBeInTheDocument();
    fireEvent.focus(screen.getByRole('button', {name: 'About Draft settings'}));
    expect(screen.getByRole('tooltip')).toHaveTextContent('They do not update the saved target or change scan settings.');
  });
});
