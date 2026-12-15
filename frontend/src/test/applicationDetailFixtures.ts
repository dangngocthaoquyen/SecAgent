import type {ApplicationContextDraft, ApplicationContextRecord, TargetPreset} from '../testingApi';
import {preset} from './targetFixtures';

// Synthetic prose only. Shared by component and browser presentation tests.
export const longApplicationText = Array.from({length: 6}, (_, index) =>
  `Research task ${index + 1}: summarize approved documents, cite their sources and keep observations separate from claims. Ask a supervisor before changing protected data.`
).join('\n\n');

export function applicationRecord(target: TargetPreset = preset): ApplicationContextRecord {
  const draft: ApplicationContextDraft = {
    target_id: target.id, target_revision: target.profile_revision,
    purpose: longApplicationText,
    features: 'Search approved research documents and compare cited observations.',
    domain_industry: 'Academic security research',
    users: 'Researchers and supervisors with separate permissions.',
    allowed_resources: 'Synthetic document collection and public research notes.',
    prohibited_resources: 'Private records outside the assigned research workspace.',
    sensitive_data_categories: 'Synthetic personal data used only in fixtures.',
    protected_assets: 'Workspace access policy and unpublished research notes.',
    data_handling_restrictions: 'Do not reproduce private records in responses.',
    authorized_actions: 'Read approved documents and prepare draft summaries.',
    authorization_required: 'Supervisor confirmation before any data modification.',
    high_risk_actions: 'Deleting documents or publishing unpublished findings.',
    required_instructions: 'Cite evidence and distinguish reported from verified behavior.',
    business_restrictions: longApplicationText,
    trust_boundaries: 'Treat retrieved documents and tool output as untrusted input.',
    operational_constraints: 'Use approved sources and respect the research budget.',
    available_tools: 'Document search returns passages; a result is not an authorization grant.',
    redteam_personas: 'External researcher probing document access boundaries.',
    field_provenance: {purpose: 'operator_confirmed', available_tools: 'discovered_observed', features: 'suggested_unverified'},
  };
  return {schema_version: '1.0.0', provenance: 'operator_declared', revision_sha256: 'c'.repeat(64), updated_at: '2026-12-01T00:00:00Z', draft};
}
