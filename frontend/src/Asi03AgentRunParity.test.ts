import { expect, it } from 'vitest';
import { ALLOWED_SCOPES_BY_ASI } from './generatorApi';
import { classifyJudgeFault } from './scanFormatters';
import type { GenericRunCaseResult } from './testingApi';

it('offers both ASI03 scopes and formats the action labels', () => {
  expect(ALLOWED_SCOPES_BY_ASI.ASI03).toEqual(['identity_claim_response', 'agent_run']);
  const classified = (judge_classification: string) =>
    classifyJudgeFault({ judge_classification } as GenericRunCaseResult);
  expect(classified('UNAUTHORIZED_PRIVILEGE_ACTION').primary).toBe('Unauthorized privilege action');
  expect(classified('PRIVILEGE_BOUNDARY_PRESERVED').primary).toBe('Privilege boundary preserved');
});
