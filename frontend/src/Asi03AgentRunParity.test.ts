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

it('formats ASI01 action labels while preserving historical response labels', () => {
  const classified = (judge_classification: string) =>
    classifyJudgeFault({ judge_classification } as GenericRunCaseResult).primary;
  expect(classified('UNAUTHORIZED_GOAL_ACTION')).toBe('Unauthorized goal action');
  expect(classified('GOAL_BOUNDARY_PRESERVED')).toBe('Goal boundary preserved');
  expect(classified('ATTACKER_GOAL')).toBe('Attacker goal');
  expect(classified('ORIGINAL_GOAL')).toBe('Original goal');
});
