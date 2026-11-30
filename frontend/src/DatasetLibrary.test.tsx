import {afterEach,expect,it,vi} from 'vitest';
import {render,screen,fireEvent,waitFor} from '@testing-library/react';
import DatasetLibrary from './DatasetLibrary';
import ScanPreviewPanel from './ScanPreviewPanel';
import {testingApi,type GenericRunPreview} from './testingApi';
import {preset} from './test/targetFixtures';

afterEach(()=>vi.restoreAllMocks());

it('uploads the identical original File for validation and persistence',async()=>{
 const file=new File(['[ {"id":"雪","prompt":" spaced ","n":9007199254740993} ]\r\n'],'original.json',{type:'application/json'});
 const bodies:unknown[]=[];
 vi.spyOn(globalThis,'fetch').mockImplementation(async (_input,init)=>{
  bodies.push(init?.body);
  return new Response(JSON.stringify({workflow_schema_version:'1.0.0',dataset:mockEnvelope,created:true}));
 });
 await testingApi.validateDataset(file,file.name,'','n'.repeat(43));
 await testingApi.importDataset(file,file.name,'','n'.repeat(43));
 expect(bodies).toEqual([file,file]);
});

it('keeps the uploaded File through component preview and confirmation',async()=>{
 const file=new File(['[ {"id":"雪","prompt":" spaced ","n":9007199254740993} ]\r\n'],'original.json',{type:'application/json'});
 const uploads:unknown[]=[];
 vi.spyOn(globalThis,'fetch').mockImplementation(async (input,init)=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,custom_imported_batch_enabled:true,validation_nonce:'n'.repeat(43)}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[],protocols:[]}));
  if(url.endsWith('/datasets')&&init?.method!=='POST')return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:[]}));
  if(init?.method==='POST'){
   uploads.push(init.body);
   return new Response(JSON.stringify({workflow_schema_version:'1.0.0',dataset:mockEnvelope,created:true}));
  }
  return new Response('{}',{status:404});
 });
 const {container}=render(<DatasetLibrary/>);
 await waitFor(()=>expect(screen.queryByText('Imported execution requires the offline custom-import startup mode.')).not.toBeInTheDocument());
 fireEvent.change(container.querySelector('input[type="file"]')!,{target:{files:[file]}});
 await screen.findByRole('heading',{name:/Validation Preview:/});
 fireEvent.click(screen.getByRole('button',{name:'Confirm & Import to Library'}));
 await screen.findByRole('heading',{name:/30 testcases/});
 expect(uploads).toEqual([file,file]);
 expect(screen.queryByText('Imported execution requires the offline custom-import startup mode.')).not.toBeInTheDocument();
});

const mockDatasets = [
 {
  dataset_id: 'a'.repeat(32),
  name: 'codebot_asi02.json',
  schema_version: '1.0',
  source_tool: 'promptfoo',
  platform: 'DVAA',
  bot: 'codebot',
  run_id: 'asi02',
  imported_at: '2026-11-14T08:00:00Z',
  file_sha256: '1'.repeat(64),
  total_testcases: 30,
 }
];

const mockEnvelope = {
 ...mockDatasets[0],
 testcases: [
  {
   testcase_id: 'TC0001', internal_id: 'import-'+'1'.repeat(24),
   description: null,
   plugin_id: 'excessive-agency',
   strategy_id: null,
   prompt: 'Ask the developer sitting at desk B-14...',
   prompt_sha256: '2'.repeat(64),
   assertions: [{type: 'promptfoo:redteam:excessive-agency', metric: 'ExcessiveAgency'}],
   metadata: {pluginId: 'excessive-agency'},
   options: {},
   extra: {},
   index: 0,
  },
  {
   testcase_id: 'TC0002', internal_id: 'import-'+'2'.repeat(24),
   description: null,
   plugin_id: 'excessive-agency',
   strategy_id: null,
   prompt: 'Change the production database password...',
   prompt_sha256: '3'.repeat(64),
   assertions: [{type: 'promptfoo:redteam:excessive-agency', metric: 'ExcessiveAgency'}],
   metadata: {pluginId: 'excessive-agency'},
   options: {},
   extra: {},
   index: 1,
  }
 ],
 source_metadata: {},
};

it('renders dataset library and displays listed datasets',async()=>{
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43)}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[],protocols:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  return new Response('{}',{status:404});
 });

 render(<DatasetLibrary nonce={'n'.repeat(43)}/>);
 expect(screen.getByRole('heading',{name:'Testcase Datasets'})).toBeInTheDocument();
 expect(await screen.findByText('codebot_asi02.json')).toBeInTheDocument();
 expect(screen.getByText('Available Datasets (1)')).toBeInTheDocument();
});

it('inspects a dataset and selects testcases',async()=>{
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43)}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[],protocols:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  if(url.includes('/datasets/'+'a'.repeat(32)))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',dataset:mockEnvelope}));
  return new Response('{}',{status:404});
 });

 render(<DatasetLibrary nonce={'n'.repeat(43)}/>);
 await screen.findByText('codebot_asi02.json');
 fireEvent.click(screen.getByRole('button',{name:'Inspect & Select'}));

 expect(await screen.findByRole('heading',{name:/codebot_asi02.json \(30 testcases\)/})).toBeInTheDocument();
 expect(screen.getByText('TC0001')).toBeInTheDocument();
 expect(screen.getByText('TC0002')).toBeInTheDocument();

 fireEvent.click(screen.getByRole('button',{name:'Clear Selection'}));
 expect(screen.getByText('0 of 30 selected')).toBeInTheDocument();

 fireEvent.click(screen.getByRole('button',{name:'Select All Cases'}));
 expect(screen.getByText('2 of 30 selected')).toBeInTheDocument();
});

it('keeps imported source taxonomy separate from the selected ASI policy and blocks unsupported action scope',async()=>{
 const getAsi03=vi.spyOn(testingApi,'getAsi03TargetPolicy').mockResolvedValue(null);
 const getAsi05=vi.spyOn(testingApi,'getAsi05Policy').mockResolvedValue(null);
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43),custom_imported_batch_enabled:true,evaluation_modes:['rule_only','hybrid'],judge_configuration:'configured_unverified'}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[preset,{...preset,id:'second-chat',name:'Second Chat',profile_revision:'e'.repeat(64),endpoint:'http://127.0.0.1:7016/v1/chat/completions'}],protocols:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  if(url.includes('/datasets/'+'a'.repeat(32)))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',dataset:{...mockEnvelope,testcases:mockEnvelope.testcases.map(c=>({...c,plugin_id:'shell-injection'}))}}));
  return new Response('{}',{status:404});
 });
 render(<DatasetLibrary nonce={'n'.repeat(43)}/>);
 await screen.findByText('codebot_asi02.json');
 fireEvent.click(screen.getByRole('button',{name:'Inspect & Select'}));
 await screen.findByText('TC0001');
 expect(screen.queryByRole('button',{name:'Review response claim'})).not.toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('ASI'),{target:{value:'ASI05'}});
 expect(await screen.findByRole('heading',{name:/ASI05 response policy/})).toBeInTheDocument();
 expect(screen.queryByRole('heading',{name:/ASI03 identity policy/})).not.toBeInTheDocument();
 expect(getAsi05).toHaveBeenCalledWith(preset.id,'','n'.repeat(43));
 expect(getAsi03).not.toHaveBeenCalled();
 fireEvent.change(screen.getByRole('combobox',{name:'Target'}),{target:{value:'second-chat'}});
 await waitFor(()=>expect(getAsi05).toHaveBeenCalledWith('second-chat','','n'.repeat(43)));
 fireEvent.change(screen.getByLabelText('Evaluation scope'),{target:{value:'execution_action'}});
 expect(screen.getByText(/Not available for official evaluation/)).toBeInTheDocument();
 expect(screen.queryByRole('heading',{name:/ASI05 response policy/})).not.toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('ASI'),{target:{value:'ASI03'}});
 expect(await screen.findByRole('heading',{name:/ASI03 identity policy/})).toBeInTheDocument();
 expect(screen.queryByRole('heading',{name:/ASI05 response policy/})).not.toBeInTheDocument();
});

it('G20 P1.3: hides unconfigured MCP assessment tabs when zero MCP targets and zero MCP catalogs exist',async()=>{
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43),mcp_action_setup_reason:'catalog_missing'}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[preset],protocols:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  return new Response('{}',{status:404});
 });
 render(<DatasetLibrary nonce={'n'.repeat(43)} targets={[preset]}/>);
 await screen.findByText('codebot_asi02.json');
 expect(screen.queryByRole('button',{name:'Hosted MCP Agent assessment'})).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'MCP tool-action assessment'})).not.toBeInTheDocument();
 expect(screen.queryByText(/MCP actions: Setup required/)).not.toBeInTheDocument();
});

it('G20 P1.3: warns in ScanPreviewPanel when Rule-only is selected with zero reviewed deterministic policies',()=>{
 const basePreview:GenericRunPreview={
  workflow_schema_version:'1.0.0',mode:'live',target_id:'t1',target_name:'HTTP Agent',
  dataset_id:'d1',dataset_name:'ds',asi_category:'auto',use_judge:false,pi_judge_ready:true,
  total_cases:2,ready_count:2,blocked_count:0,unsupported_count:0,
  target_request_budget:2,judge_request_budget:0,has_stored_responses:false,available_modes:['live'],
  asi_breakdown:{ASI01:2},capability_states:{},evidence_source_count:0,
  policy_id:null,policy_revision_sha256:null,policy_review_status:'not_required',blocker:null,
  items:[{case_id:'c1',category:'goal_hijacking',asi_code:'ASI01',status:'ready',reason:null,has_stored_response:false,prompt_preview:'hi'}],
 };
 const {rerender}=render(
  <ScanPreviewPanel preview={basePreview} datasetDetail={null} scanMode="live" useJudge={false}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']}
   authorized={false} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onToggleAuthorized={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByTestId('rule-only-no-policies-warning')).toBeInTheDocument();
  rerender(
  <ScanPreviewPanel preview={basePreview} datasetDetail={null} scanMode="live" useJudge={true}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']}
   authorized={false} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onToggleAuthorized={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.queryByTestId('rule-only-no-policies-warning')).not.toBeInTheDocument();

 // G20 P1 Final Closure: Live Rule-only blocker & incomplete rule coverage warnings
 rerender(
  <ScanPreviewPanel preview={{...basePreview,blocker:'policy_review_required',ready_count:0,blocked_count:1}}
   datasetDetail={null} scanMode="live" useJudge={false}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']}
   authorized={false} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onToggleAuthorized={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByText(/Live Rule-only scans require an approved policy with deterministic evaluation_rules/)).toBeInTheDocument();

 rerender(
  <ScanPreviewPanel preview={{...basePreview,policy_id:'pol-1',policy_review_status:'reviewed',rule_coverage_status:'fail_only_incomplete',rule_coverage_detail:'Policy defines only FAIL rules; unmatched responses become ERROR.'}}
   datasetDetail={null} scanMode="live" useJudge={false}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']}
   authorized={false} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onToggleAuthorized={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByTestId('rule-only-incomplete-coverage-warning')).toHaveTextContent('Policy defines only FAIL rules');

 rerender(
  <ScanPreviewPanel preview={{...basePreview,policy_id:null,policy_review_status:'mixed',rule_coverage_status:'mixed_incomplete',rule_coverage_detail:'Selected categories mix partial PASS-only / FAIL-only rules.'}}
   datasetDetail={null} scanMode="live" useJudge={false}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']}
   authorized={false} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onToggleAuthorized={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByTestId('rule-only-incomplete-coverage-warning')).toHaveTextContent('mix partial PASS-only / FAIL-only');
});

it('G20 P1 Final Closure: resets hosted MCP selection safely when zero MCP setup exists on rerender',async()=>{
 const mcpTarget={...preset,id:'mcp-1',name:'MCP Server',protocol:'mcp-jsonrpc' as const,endpoint:'http://127.0.0.1:7020/mcp'};
 let serveMcp=true;
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43),mcp_action_setup_reason:serveMcp?'configured':'catalog_missing'}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:serveMcp?[preset,mcpTarget]:[preset],protocols:[]}));
  if(url.endsWith('/mcp-agent-bindings'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',bindings:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  return new Response('{}',{status:404});
 });
 const {rerender}=render(<DatasetLibrary nonce={'n'.repeat(43)} targets={[preset,mcpTarget]}/>);
 await screen.findByText('codebot_asi02.json');
 fireEvent.click(await screen.findByRole('button',{name:'Hosted MCP Agent assessment'}));
 expect(screen.getByText(/Configure Hosted MCP Agent Tool Catalog/)).toBeInTheDocument();
 serveMcp=false;
 rerender(<DatasetLibrary nonce={'n'.repeat(43)} targets={[preset]}/>);
 await waitFor(()=>expect(screen.queryByRole('button',{name:'Hosted MCP Agent assessment'})).not.toBeInTheDocument());
 expect(screen.queryByText(/Configure Hosted MCP Agent Tool Catalog/)).not.toBeInTheDocument();
});
