import {fireEvent, render, screen, waitFor, within} from '@testing-library/react';
import {beforeEach, expect, it, vi} from 'vitest';
import SecurityScanWizard from './SecurityScanWizard';
import {preset} from './test/targetFixtures';
import {testingApi, type DatasetEnvelope, type GenericRunPreview, type GenericRunRecord} from './testingApi';
import {generatorApi, type GeneratorStatusResponse} from './generatorApi';

beforeEach(()=>{sessionStorage.clear();localStorage.clear();});
const codes=['ASI01','ASI02','ASI03','ASI05'];
const dataset: DatasetEnvelope={dataset_id:'8'.repeat(32),name:'Promptfoo cases',schema_version:'1.0',source_tool:'promptfoo',imported_at:'2026-12-18T00:00:00Z',file_sha256:'9'.repeat(64),total_testcases:4,has_stored_responses:false,source_metadata:{},testcases:codes.map((code,index)=>({testcase_id:code,internal_id:code,description:null,plugin_id:null,strategy_id:null,prompt:'Authorized experiment',prompt_sha256:'a'.repeat(64),assertions:[],metadata:{asi_category:code},options:{},extra:{},index}))};

it.each(['existing_dataset','import_dataset'] as const)('passes per-ASI scope overrides from %s through preview and start',async(source)=>{
 vi.spyOn(testingApi,'health').mockResolvedValue({nonce:'n'.repeat(43),localSingleUser:true,judgeSetupReason:'ready',piJudgeReady:true,evaluationModes:['hybrid'],managementEnabled:true,controlledRunsEnabled:true,genericRunnerEnabled:true});
 vi.spyOn(testingApi,'targets').mockResolvedValue({targets:[preset],protocols:[]});
 vi.spyOn(testingApi,'listDatasets').mockResolvedValue([dataset]);
 vi.spyOn(testingApi,'getDataset').mockResolvedValue(dataset);
 vi.spyOn(testingApi,'listGenericRuns').mockResolvedValue([]);
 const status=vi.spyOn(generatorApi,'getStatus').mockResolvedValue({workflow_schema_version:'1.0.0',provider:{ready:false},allowed_scopes_by_asi:Object.fromEntries(codes.map(code=>[code,['agent_run']]))} as unknown as GeneratorStatusResponse);
 vi.spyOn(generatorApi,'listGenerateAndRunWorkflows').mockResolvedValue({workflow_schema_version:'1.0.0',workflows:[],active_reservations:[]});
 const importFile=vi.spyOn(testingApi,'importDataset').mockResolvedValue({dataset,created:true});
 vi.spyOn(testingApi,'validateDataset').mockResolvedValue(dataset);
 const preview=vi.spyOn(testingApi,'previewGenericRun').mockImplementation(async req=>({workflow_schema_version:'1.0.0',mode:req.mode,target_id:preset.id,target_name:preset.name,dataset_id:dataset.dataset_id,dataset_name:dataset.name,asi_category:'auto',use_judge:true,pi_judge_ready:true,capability_states:{},evidence_source_count:0,ready_count:4,blocked_count:0,unsupported_count:0,policy_id:null,policy_revision_sha256:null,policy_review_status:'reviewed',blocker:null,requested_scopes:req.requested_scopes,items:codes.map(code=>({case_id:code,asi_code:code,category:'test',status:'ready',reason:null,prompt_preview:'Test',evaluation_scope:'agent_run',scope_selection_reason:req.requested_scopes?.[code]?'requested_scope':'automatic_agent_run'}))} as GenericRunPreview));
 const start=vi.spyOn(testingApi,'startGenericRun').mockResolvedValue({workflow_schema_version:'1.0.0',generic_run_id:'b'.repeat(32),status:'completed',mode:'live',target_id:preset.id,target_name:preset.name,asi_category:'auto',use_judge:true,policy_id:null,policy_revision_sha256:null,capability_states:{},total_cases:0,verdict_counts:{},cases:[]} as GenericRunRecord);
 const view=render(<SecurityScanWizard initialSource={source}/>);
 if(source==='import_dataset'){
  const upload=await screen.findByLabelText('Upload testcase dataset file');
  await waitFor(()=>expect(upload).toBeEnabled());
  fireEvent.change(upload,{target:{files:[new File(['{}'],'promptfoo.json',{type:'application/json'})]}});
  fireEvent.click(await screen.findByRole('button',{name:'Import & Use in Scan'}));
  await waitFor(()=>expect(importFile).toHaveBeenCalled());
 }
 const proceed=await screen.findByRole('button',{name:/Continue to Scan Preview/});
 await waitFor(()=>expect(proceed).toBeEnabled());
 fireEvent.click(proceed);
 await screen.findByRole('heading',{name:'Scan preview'});
 expect(preview.mock.calls[0][0].requested_scopes).toEqual({});
 for(const code of codes){
  const selector=screen.getByLabelText(`${code} requested scope`);
  expect(within(selector).getAllByRole('option').map(o=>o.textContent)).toEqual(['Automatic','agent_run']);
  await waitFor(()=>expect(selector).toBeEnabled());
  fireEvent.change(selector,{target:{value:'agent_run'}});
  await waitFor(()=>expect(preview.mock.lastCall?.[0].requested_scopes?.[code]).toBe('agent_run'));
  await waitFor(()=>expect(screen.getByRole('button',{name:'Start scan'})).toBeEnabled());
 }
 expect(screen.getAllByRole('cell',{name:'requested_scope'})).toHaveLength(4);
 const callsBeforeFailure=status.mock.calls.length;
 status.mockRejectedValue(new Error('Status unavailable'));
 // Changing source refreshes status while preserving the current preview and overrides.
 view.rerender(<SecurityScanWizard initialSource={source==='existing_dataset'?'import_dataset':'ai_generate'}/>);
 await waitFor(()=>expect(status.mock.calls.length).toBeGreaterThan(callsBeforeFailure));
 await screen.findByText(/Only Automatic can be selected/);
 for(const code of codes){
  const selector=screen.getByLabelText(`${code} requested scope`);
  expect(selector).toHaveValue('agent_run');
  expect(within(selector).getByRole('option',{name:'agent_run (unavailable)'})).toBeDisabled();
 }

 fireEvent.click(screen.getByRole('button',{name:'Start scan'}));
 await waitFor(()=>expect(start).toHaveBeenCalled());
 expect(start.mock.calls[0][0].requested_scopes).toEqual(Object.fromEntries(codes.map(code=>[code,'agent_run'])));
 expect(start.mock.calls[0][0].requested_scopes).toEqual(preview.mock.lastCall?.[0].requested_scopes);
});
