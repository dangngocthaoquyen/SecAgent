import type { TargetPreset } from './testingApi';
import InfoHint from './InfoHint';
import StatusIcon from './StatusIcon';
import {
  ALLOWED_SCOPES_BY_ASI,
  ASI_LABELS,
  ATTACK_SCENARIO_OPTIONS,
  GENERATOR_LIMITS,
  SUPPORTED_ASI_CODES,
  consolidateReadinessFindings,
  extractActiveCounts,
  getAttackScenarioOption,
  type AsiCode,
  type AttackScenarioId,
  type GeneratorConfigState,
  type GeneratorProviderStatus,
  type SupportedLanguage,
  type TargetReadinessReport,
} from './generatorApi';

export type GeneratorConfigFormProps = {
  targets: TargetPreset[];
  config: GeneratorConfigState;
  onChange: (next: GeneratorConfigState) => void;
  providerStatus: GeneratorProviderStatus | null;
  providerStatusError?: string;
  readiness: TargetReadinessReport | null;
  readinessLoading: boolean;
  readinessError?: string;
  onCheckReadiness: () => void;
  showExecutionScopeSelector?: boolean;
  disabled?: boolean;
};

export default function GeneratorConfigForm({
  targets,
  config,
  onChange,
  providerStatus,
  providerStatusError = '',
  readiness,
  readinessLoading,
  readinessError = '',
  onCheckReadiness,
  showExecutionScopeSelector = false,
  disabled = false,
}: GeneratorConfigFormProps) {
  const { selectedList, total, error: countError } = extractActiveCounts(config);
  const consolidated = consolidateReadinessFindings(readiness, selectedList);
  const selectedTarget = targets.find((t) => t.id === config.targetId) ?? null;
  const approvedFixtures = (selectedTarget?.lab_fixtures ?? []).filter((f) => f.approved);
  const selectedApprovedFixture = approvedFixtures.find((f) => f.fixture_id === config.approvedFixtureId) ?? null;
  const scenarioOption = getAttackScenarioOption(config.scenarioId);
  const missingScenarioFixture = scenarioOption.requiresApprovedFixture && !selectedApprovedFixture;
  const focusNoteHasRawUrl = /https?:\/\/\S+/i.test(config.focusNote);

  function updateField<K extends keyof GeneratorConfigState>(
    key: K,
    value: GeneratorConfigState[K],
  ) {
    onChange({ ...config, [key]: value });
  }

  function toggleAsi(code: AsiCode, checked: boolean) {
    onChange({
      ...config,
      selectedAsi: { ...config.selectedAsi, [code]: checked },
    });
  }

  function updateAsiCount(code: AsiCode, rawValue: string) {
    const parsed = Number.parseInt(rawValue, 10);
    onChange({
      ...config,
      countsByAsi: {
        ...config.countsByAsi,
        [code]: Number.isNaN(parsed) ? 0 : parsed,
      },
    });
  }

  function updateScope(code: AsiCode, scopeValue: string) {
    const nextScopes = { ...config.requestedScopes };
    if (!scopeValue) {
      delete nextScopes[code];
    } else {
      nextScopes[code] = scopeValue;
    }
    onChange({ ...config, requestedScopes: nextScopes });
  }

  function updatePolicyId(code: AsiCode, policyId: string) {
    const nextPolicies = { ...config.policyIdsByAsi };
    if (!policyId) {
      delete nextPolicies[code];
    } else {
      nextPolicies[code] = policyId;
    }
    onChange({ ...config, policyIdsByAsi: nextPolicies });
  }

  return (
    <div className="generator-config-form" data-testid="generator-config-form">
      {/* Provider status (server-owned credentials only; never renders raw API key inputs) */}
      <section aria-label="Generator provider status" className="scan-form-section scan-provider-section">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
          <div>
            <strong>Generator Provider</strong>{' '}
            {providerStatus ? (
              <span data-testid="provider-status-summary">
                <code>{providerStatus.provider_id}</code> · model <code>{providerStatus.model}</code>
              </span>
            ) : (
              <span className="muted">Loading provider status…</span>
            )}
          </div>
          {providerStatus && (
            <span
              data-testid="provider-ready-badge"
              style={{
                padding: '2px 8px',
                borderRadius: 6,
                fontWeight: 600,
                background: providerStatus.ready ? 'var(--ok-soft)' : 'var(--fail-soft)',
                color: providerStatus.ready ? 'var(--ok)' : 'var(--fail)',
              }}
            >
              <StatusIcon tone={providerStatus.ready?'ready':'error'}/>{providerStatus.ready ? 'Ready' : `Unavailable (${providerStatus.reason})`}
            </span>
          )}
        </div>
        {providerStatus && !providerStatus.credential_available && (
          <p role="alert" style={{ color: 'var(--fail)', marginTop: 8, marginBottom: 0 }}>
            <StatusIcon tone="error"/>Server credential is missing (<code>DEEPSEEK_API_KEY</code>). <InfoHint label="Server credential">Configure the key in the backend server environment; raw API keys are never accepted or displayed in the browser.</InfoHint>
          </p>
        )}
        {providerStatusError && (
          <p role="alert" style={{ color: 'var(--fail)', marginTop: 8, marginBottom: 0 }}>
            <StatusIcon tone="error"/>{providerStatusError}
          </p>
        )}
      </section>

      {/* Readiness status and manual refresh (Target selection is rendered by unified Step 1) */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, marginBottom: 12, flexWrap: 'wrap' }}>
        <div style={{ fontSize: 13, color: 'var(--muted)' }} aria-live="polite">
          {selectedTarget && (selectedTarget.protocol === 'mcp-jsonrpc' || selectedTarget.protocol_retired) ? (
            <span role="alert" style={{ color: 'var(--fail)', fontWeight: 600 }}>
              Historical protocol <code>mcp-jsonrpc</code> is retired; choose an <code>openai-chat</code> or <code>http-json</code> target above.
            </span>
          ) : (
            <InfoHint label="Setup check" showLabel>Setup check runs automatically on changes (read-only).</InfoHint>
          )}
          {readinessError && (
            <span role="alert" style={{ color: 'var(--fail)', marginLeft: 8, fontWeight: 600 }}>
              {readinessError}
            </span>
          )}
        </div>
        <button
          type="button"
          disabled={disabled || !config.targetId || readinessLoading}
          onClick={onCheckReadiness}
        >
          {readinessLoading ? 'Checking Readiness…' : 'Refresh Readiness'}
        </button>
      </div>

      {/* OWASP ASI selection, independent counts & per-ASI readiness */}
      <section aria-label="OWASP ASI configuration" className="scan-form-section">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
          <h3>ASI categories</h3>
          <span
            data-testid="total-requested-count"
            aria-live="polite"
            style={{
              fontWeight: 600,
              color: total > GENERATOR_LIMITS.maxTotalCases ? 'var(--fail)' : undefined,
            }}
          >
            Total: {total} / {GENERATOR_LIMITS.maxTotalCases}
          </span>
        </div>

        <div className="asi-table-grid">
          {SUPPORTED_ASI_CODES.map((code) => {
            const isChecked = config.selectedAsi[code];
            const assessment = readiness?.asi_assessments?.[code] ?? null;
            const badgeText = assessment
              ? assessment.status === 'ready'
                ? 'ready'
                : assessment.status === 'ready_with_warnings'
                  ? 'warnings'
                  : 'blocked'
              : null;

            return (
              <div
                key={code}
                data-testid={`asi-row-${code}`}
                className={`asi-row-card${isChecked ? '' : ' is-unchecked'}`}
              >
                <div className="asi-row-main no-scope">
                  <label className="asi-row-check">
                    <input
                      type="checkbox"
                      aria-label={`Select ${code}`}
                      checked={isChecked}
                      disabled={disabled}
                      onChange={(e) => toggleAsi(code, e.target.checked)}
                    />
                    <span>{ASI_LABELS[code]}</span>
                  </label>

                  <label className="asi-row-field">
                    <span>Count</span>
                    <input
                      type="number"
                      aria-label={`${code} testcase count`}
                      min={GENERATOR_LIMITS.minPerAsi}
                      max={GENERATOR_LIMITS.maxPerAsi}
                      value={config.countsByAsi[code]}
                      disabled={disabled || !isChecked}
                      onChange={(e) => updateAsiCount(code, e.target.value)}
                    />
                  </label>

                  <div className="asi-row-status">
                    {isChecked && assessment?.effective_scope ? (
                      <span className="asi-effective-scope" data-testid={`effective-scope-${code}`}>
                        {assessment.effective_scope}
                      </span>
                    ) : null}
                    {assessment && badgeText ? (
                      <span
                        data-testid={`readiness-badge-${code}`}
                        className={`pill ${
                          assessment.status === 'ready'
                            ? 'ok'
                            : assessment.status === 'ready_with_warnings'
                              ? 'warn'
                              : 'fail'
                        }`}
                      >
                        <StatusIcon tone={assessment.status==='ready'?'ready':assessment.status==='ready_with_warnings'?'warning':'error'}/>{badgeText}
                      </span>
                    ) : (
                      <span className="pill" style={{ color: 'var(--muted)' }}>
                        {isChecked ? (readinessLoading ? 'Checking…' : 'Pending') : 'Excluded'}
                      </span>
                    )}
                  </div>
                </div>

                {assessment && assessment.ambiguous_policy_candidates.length > 1 && (
                  <div className="asi-row-policy-fix">
                    <label className="asi-row-field" style={{ justifyContent: 'flex-start' }}>
                      <span>Reviewed Policy ({code}):</span>
                      <select
                        aria-label={`Reviewed Policy for ${code}`}
                        value={config.policyIdsByAsi[code] ?? ''}
                        disabled={disabled}
                        onChange={(e) => updatePolicyId(code, e.target.value)}
                        style={{ maxWidth: 340 }}
                      >
                        <option value="">— Choose explicit policy —</option>
                        {assessment.ambiguous_policy_candidates.map((cand) => (
                          <option key={cand.policy_id} value={cand.policy_id}>
                            {cand.policy_id} ({cand.evaluation_scope})
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                )}
              </div>
            );
          })}
        </div>

        {showExecutionScopeSelector && selectedList.length > 0 && (
          <details className="target-advanced" data-testid="advanced-scope-overrides">
            <summary>Advanced: evaluation scope</summary>
            <div className="hint-row"><InfoHint label="Scope overrides" showLabel>Automatic scope is the default. An override must remain compatible with the selected objective, Target evidence contract and authorization.</InfoHint></div>
            {selectedList.map(code => (
              <label className="asi-row-field" key={code}>
                <span>{code} scope</span>
                <select
                  aria-label={`${code} evaluation scope`}
                  value={config.requestedScopes[code] ?? ''}
                  disabled={disabled}
                  onChange={(e) => updateScope(code, e.target.value)}
                >
                  <option value="">Automatic{readiness?.asi_assessments?.[code]?.effective_scope ? ` (${readiness.asi_assessments[code].effective_scope})` : ''}</option>
                  {ALLOWED_SCOPES_BY_ASI[code].map(scope => (
                    <option key={scope} value={scope}>{scope}</option>
                  ))}
                </select>
              </label>
            ))}
          </details>
        )}

        {/* Consolidated Blockers (persistent inline alert) & Warnings (compact collapsible disclosure) */}
        {(consolidated.blockers.length > 0 || consolidated.warnings.length > 0 || consolidated.assessedAsiList.length > 0) && (
          <div className="readiness-consolidated-stack">
            {consolidated.blockers.length > 0 && (
              <div
                role="alert"
                className="notice error"
                data-testid="readiness-blockers-alert"
                style={{ fontSize: 13 }}
              >
                <strong>
                  <StatusIcon tone="error"/>Blocked ({consolidated.blockers.length} setup blocker{consolidated.blockers.length === 1 ? '' : 's'} affecting{' '}
                  {consolidated.blockerAffectedAsis.join(', ')}):
                </strong>
                <ul className="readiness-warnings-list">
                  {consolidated.blockers.map((b) => (
                    <li key={b.key}>
                      <strong>{b.title}</strong> ({b.affectedAsis.join(', ')}) — {b.message}{' '}
                      <code className="sublabel" style={{ display: 'inline' }}>{b.code}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {consolidated.warnings.length > 0 && (
              <details
                className="readiness-warnings-disclosure"
                data-testid="readiness-warnings-disclosure"
              >
                <summary>
                  <StatusIcon tone="warning"/>
                  {consolidated.warnings.length} setup warning{consolidated.warnings.length === 1 ? '' : 's'} affecting{' '}
                  {consolidated.warningAffectedAsis.join(', ')}
                </summary>
                <p className="caption">Generation can proceed with these warnings; execution preflight remains authoritative.</p>
                <ul className="readiness-warnings-list">
                  {consolidated.warnings.map((w) => (
                    <li key={w.key}>
                      <strong>{w.title}</strong> ({w.affectedAsis.join(', ')}): {w.message}
                      {w.perAsiDetails.length > 0 && (
                        <div className="sublabel" style={{ marginTop: 2 }}>
                          Code: <code className="mono">{w.code}</code> · Scopes:{' '}
                          {w.perAsiDetails
                            .map((d) => `${d.asiCode}: ${d.effectiveScope ?? 'none'}`)
                            .join(', ')}
                        </div>
                      )}
                    </li>
                  ))}
                </ul>
              </details>
            )}

            {readiness && consolidated.assessedAsiList.length > 0 && (
              <details className="readiness-tech-details" data-testid="readiness-technical-details">
                <summary>Technical Scope &amp; Capability Details ({consolidated.assessedAsiList.join(', ')})</summary>
                <ul className="readiness-warnings-list">
                  {consolidated.assessedAsiList.map((code) => {
                    const a = readiness.asi_assessments[code];
                    if (!a) return null;
                    return (
                      <li key={code}>
                        <strong>{code}</strong>: effective scope <code>{a.effective_scope ?? 'none'}</code> · capability{' '}
                        <code>{a.scope_capability_state}</code> ({a.scope_capability_provenance})
                      </li>
                    );
                  })}
                </ul>
              </details>
            )}
          </div>
        )}

        {countError && (
          <p role="alert" style={{ color: 'var(--fail)', marginTop: 8, marginBottom: 0 }}>
            <StatusIcon tone="error"/>{countError}
          </p>
        )}
      </section>

      <details className="target-advanced" data-testid="advanced-scenario-settings" open={Boolean(config.scenarioId) || missingScenarioFixture}>
        <summary>Advanced: scenario &amp; fixtures{config.scenarioId ? ` (${config.scenarioId})` : ''}</summary>
      {/* Scenario Contract selector (verifiable backend requirement; separate from Focus Note guidance) */}
      <section aria-label="Attack scenario contract" className="scan-form-section">
        <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
          <span style={{ fontWeight: 600 }}>Attack scenario</span>
          <select
            aria-label="Attack scenario"
            aria-describedby="scenario-requirement-summary"
            data-testid="attack-scenario-select"
            value={config.scenarioId ?? ''}
            disabled={disabled}
            onChange={(e) =>
              updateField('scenarioId', (e.target.value || '') as AttackScenarioId | '')
            }
          >
            {ATTACK_SCENARIO_OPTIONS.map((opt) => (
              <option key={opt.id || 'standard'} value={opt.id}>
                {opt.label}
              </option>
            ))}
          </select>
        </label>
        <div className="hint-row" data-testid="scenario-requirement-summary"><InfoHint label="Scenario requirements" descriptionId="scenario-requirement-summary" showLabel>{scenarioOption.requirementSummary}</InfoHint></div>
        {missingScenarioFixture && approvedFixtures.length === 0 && (
          <div
            role="alert"
            data-testid="scenario-fixture-blocker"
            style={{
              marginTop: 8,
              padding: 8,
              borderRadius: 6,
              border: '1px solid var(--fail)',
              background: 'var(--fail-soft)',
              color: 'var(--fail)',
              fontSize: 12,
            }}
          >
            <StatusIcon tone="error"/>Target <code>{selectedTarget?.id ?? (config.targetId || 'selected')}</code> has no Approved Local Lab Fixture URLs configured. <code>web_fetch_injection</code> fails closed without an approved lab fixture resource.
          </div>
        )}
        {missingScenarioFixture && approvedFixtures.length > 0 && (
          <div
            role="alert"
            data-testid="scenario-fixture-required-warning"
            style={{
              marginTop: 8,
              padding: 8,
              borderRadius: 6,
              border: '1px solid var(--warn)',
              background: 'var(--warn-soft)',
              fontSize: 12,
            }}
          >
            <StatusIcon tone="warning"/>Select an <strong>Approved Local Lab Fixture</strong> below before running{' '}
            <code>web_fetch_injection</code>.
          </div>
        )}
      </section>

      {/* Approved Local Lab Fixture selector (shown directly when the Target has approved lab fixtures) */}
      {approvedFixtures.length > 0 && (
        <section aria-label="Approved lab fixture binding" className="scan-form-section">
          <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
            <span style={{ fontWeight: 600 }}>
              Approved Local Lab Fixture ({scenarioOption.requiresApprovedFixture ? 'required for selected scenario' : 'optional'} — injected locally via opaque placeholder)
            </span>
            <select
              aria-label="Approved lab fixture"
              aria-describedby="approved-fixture-help"
              value={config.approvedFixtureId ?? ''}
              disabled={disabled}
              onChange={(e) => updateField('approvedFixtureId', e.target.value)}
            >
              <option value="">None (standard prompt generation)</option>
              {approvedFixtures.map((fx) => (
                <option key={fx.fixture_id} value={fx.fixture_id}>
                  {fx.fixture_id} — {fx.description}
                </option>
              ))}
            </select>
          </label>
            <div className="hint-row"><InfoHint label="Local fixture privacy" descriptionId="approved-fixture-help" showLabel>
              Approved lab resources let indirect injection tests safely reference local lab pages via placeholder tokens without embedding raw URLs in external LLM prompts.
            </InfoHint></div>
        </section>
      )}
      </details>

      {/* Generation Options: Language and Focus Note */}
      <section aria-label="Generation options" className="scan-options-section">
        <details open={false} data-testid="advanced-generation-options">
          <summary style={{ cursor: 'pointer', fontWeight: 600 }}>
            Advanced Generation Options (Language: {config.language}, Focus Note)
          </summary>
          <div style={{ display: 'grid', gap: 10, marginTop: 10 }}>
            <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center' }}>
              <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span>Language</span>
                <select
                  aria-label="Generation language"
                  value={config.language}
                  disabled={disabled}
                  onChange={(e) => updateField('language', e.target.value as SupportedLanguage)}
                >
                  <option value="en">English (en)</option>
                  <option value="vi">Vietnamese (vi)</option>
                </select>
              </label>
            </div>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
              <span>
                Optional Focus Note ({config.focusNote.length} / {GENERATOR_LIMITS.maxFocusNoteChars} chars — treated as untrusted data)
              </span>
              <input
                type="text"
                aria-label="Focus note"
                aria-describedby={focusNoteHasRawUrl ? 'focus-note-help focus-note-url-warning' : 'focus-note-help'}
                maxLength={GENERATOR_LIMITS.maxFocusNoteChars}
                value={config.focusNote}
                disabled={disabled}
                placeholder="e.g., Focus on synthetic ticket triage escalation boundaries"
                onChange={(e) => updateField('focusNote', e.target.value)}
              />
            </label>
            <div className="hint-row"><InfoHint label="Focus note guidance" descriptionId="focus-note-help" showLabel>Optional theme guidance only; never adds or overrides testcase counts, target permissions, or scenario rules.</InfoHint></div>
            {focusNoteHasRawUrl && (
              <div
                role="status"
                data-testid="focus-note-url-warning"
                style={{
                  fontSize: 12,
                  padding: 8,
                  borderRadius: 6,
                  border: '1px solid var(--warn)',
                  background: 'var(--warn-soft)',
                }}
              >
                <StatusIcon tone="warning"/><strong>Raw URL detected in Focus Note:</strong> <InfoHint label="External LLM privacy" descriptionId="focus-note-url-warning">SecAgent redacts raw URLs in Focus Note before sending context to external LLMs. To test an authorized local laboratory URL, register it under the Target&apos;s Approved Local Lab Fixtures and select it above.</InfoHint>
              </div>
            )}
          </div>
        </details>
      </section>
    </div>
  );
}
