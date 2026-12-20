import { afterEach, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import TargetManager, { reconcileInlineEvidenceMapping } from './TargetManager';
import { testingApi, type TargetPreset } from './testingApi';
import { preset } from './test/targetFixtures';

afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

const mapping = {
  result_semantics_version:'1.0' as const,
  result_success_paths:['receipt.nested.accepted'],
  items:'audit.entries',action:'operation.label',observation:'receipt',
  execution_attempt_path:'receipt.started',result_code_path:'receipt.result',result_code_success_values:[200],
};

it('preserves operator result roles for a compatible evidence schema', () => {
  const result=reconcileInlineEvidenceMapping(mapping,{items:'audit.entries',action:'operation.label',observation:'receipt'});
  expect(result.discarded).toEqual([]);
  expect(result.mapping).toMatchObject(mapping);
});

it('discards stale result roles and paired code values together on schema change', () => {
  const result=reconcileInlineEvidenceMapping(mapping,{items:'events',action:'operation',observation:'result'});
  expect(result.mapping.execution_attempt_path).toBeUndefined();
  expect(result.mapping.result_code_path).toBeUndefined();
  expect(result.mapping.result_code_success_values).toBeUndefined();
  expect(result.mapping.result_semantics_version).toBeUndefined();
  expect(result.mapping.result_success_paths).toBeUndefined();
  expect(result.discarded).toEqual(expect.arrayContaining(['execution attempt path','operation result code path','operation success code values']));
  expect(mapping.result_code_success_values).toEqual([200]);
});

it('requires an explicit result-role confirmation and saves it as configuration without reviewing the Target', async () => {
  vi.stubGlobal('fetch',vi.fn(()=>Promise.reject(new Error('Network forbidden in synthetic test'))));
  const selected:TargetPreset={...preset,protocol:'http-json',http_config:{method:'POST',body_template:{input:'{{input}}'},
    response:{text_path:'answer',evidence_mapping:{items:'steps',action:'action',result_success_path:'observation.ok'}}}};
  vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
  const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(selected);
  const review=vi.spyOn(testingApi,'reviewManaged');
  render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
  fireEvent.click(screen.getByRole('button',{name:'Edit'}));
  const confirmation=screen.getByLabelText(/I confirm these mapped result fields/);
  expect(confirmation).not.toBeChecked();
  fireEvent.click(confirmation);
  fireEvent.change(screen.getByLabelText(/Operation result aliases/),{target:{value:'observation.text.ok'}});
  fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
  await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
  fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
  await waitFor(()=>expect(save).toHaveBeenCalled());
  expect(save.mock.calls[0][0].http_config?.response.evidence_mapping).toMatchObject({result_semantics_version:'1.0',result_success_paths:['observation.text.ok']});
  expect(review).not.toHaveBeenCalled();
});
