import {afterEach,expect,it,vi} from 'vitest';
import {act,render,screen,fireEvent,waitFor,within} from '@testing-library/react';
import DatasetLibrary from './DatasetLibrary';
import ScanPreviewPanel from './ScanPreviewPanel';
import {testingApi,consumeScanHandoff,type GenericRunPreview} from './testingApi';
import {preset} from './test/targetFixtures';
import {datasetRows,readingDataset,longDatasetName} from './test/datasetFixtures';

function libraryMocks(){
 vi.spyOn(testingApi,'health').mockResolvedValue({nonce:'n'.repeat(43),evaluationModes:['hybrid'],managementEnabled:true,controlledRunsEnabled:false,localSingleUser:true,piJudgeReady:false,judgeSetupReason:'credential_missing'});
 vi.spyOn(testingApi,'targets').mockResolvedValue({targets:[preset],protocols:[]});
 const list=vi.spyOn(testingApi,'listDatasets').mockResolvedValue(datasetRows.slice(0,3));
 const detail=vi.spyOn(testingApi,'getDataset').mockResolvedValue(readingDataset);
 return {list,detail};
}

function deferred<T>(){let resolve!:(value:T)=>void;let reject!:(error:Error)=>void;const promise=new Promise<T>((ok,fail)=>{resolve=ok;reject=fail;});return {promise,resolve,reject};}

it('distinguishes loading, library failure and a confirmed empty library',async()=>{
 const {list}=libraryMocks();const pending=deferred<typeof datasetRows>();
 list.mockReturnValueOnce(pending.promise);
 render(<DatasetLibrary/>);
 await waitFor(()=>expect(list).toHaveBeenCalledOnce());
 expect(screen.getByText('Loading dataset library…')).toBeVisible();
 expect(screen.queryByText(/No datasets imported yet/)).not.toBeInTheDocument();
 await act(async()=>pending.reject(new Error('Dataset service unavailable (503)')));
 expect(screen.getByRole('alert')).toHaveTextContent('Library unavailable');
 expect(screen.getByRole('alert')).toHaveTextContent('(503)');
 expect(screen.queryByText(/No datasets imported yet/)).not.toBeInTheDocument();
 list.mockResolvedValueOnce([]);
 fireEvent.click(screen.getByRole('button',{name:'Refresh Library'}));
 expect(await screen.findByText(/No datasets imported yet/)).toBeVisible();
 expect(screen.queryByRole('alert')).not.toBeInTheDocument();
});

it('keeps full names, unknown provenance and original timestamps while using concise display labels',async()=>{
 libraryMocks();render(<DatasetLibrary/>);
 expect(await screen.findByText(longDatasetName)).toHaveAttribute('title',longDatasetName);
 expect(screen.getByText('SecAgent')).toHaveAttribute('title','secagent_g11_generator');
 expect(screen.getByText('Promptfoo')).toHaveAttribute('title','promptfoo');
 expect(screen.getAllByText('synthetic_archive_source_with_a_long_unrecognized_identifier').length).toBeGreaterThan(0);
 const missing=screen.getByRole('row',{name:/Reading collection 03/});
 expect(within(missing).getAllByText('Not provided')).toHaveLength(3);
 expect(screen.queryByText('Invalid Date')).not.toBeInTheDocument();
 expect(document.querySelector('time')).toHaveAttribute('datetime',datasetRows[0].imported_at);
 fireEvent.click(screen.getAllByRole('button',{name:'Inspect & Select'})[0]);
 await screen.findByRole('heading',{name:/18 testcases/});
 fireEvent.click(screen.getByText('Metadata & provenance'));
 expect(screen.getByText(readingDataset.dataset_id)).toBeVisible();
 expect(screen.getByText(readingDataset.file_sha256)).toBeVisible();
 expect(screen.getByText(readingDataset.imported_at)).toBeVisible();
 expect(screen.getByText(readingDataset.source_tool)).toBeVisible();
});

it('shows detail loading and errors while retaining the previous selection',async()=>{
 const {detail}=libraryMocks();const pending=deferred<typeof readingDataset>();
 detail.mockReturnValueOnce(pending.promise);
 render(<DatasetLibrary/>);
 fireEvent.click((await screen.findAllByRole('button',{name:'Inspect & Select'}))[0]);
 expect(screen.getByText('Loading dataset detail…')).toBeVisible();
 expect(screen.queryByRole('checkbox')).not.toBeInTheDocument();
 await act(async()=>pending.resolve(readingDataset));
 fireEvent.click(screen.getByRole('checkbox',{name:'Select READING-1'}));
 detail.mockRejectedValueOnce(new Error('Dataset not found (404)'));
 fireEvent.click(screen.getAllByRole('button',{name:'Inspect & Select'})[0]);
 expect(await screen.findByText('Dataset detail unavailable')).toBeVisible();
 expect(screen.getByRole('alert')).toHaveTextContent('(404)');
 expect(screen.getByRole('checkbox',{name:'Select READING-1'})).not.toBeChecked();
 expect(screen.getByText('17 of 18 selected')).toBeVisible();
 const handoff=screen.getByRole('link',{name:/Open Selected in New Scan/});
 handoff.addEventListener('click',event=>event.preventDefault(),{once:true});
 fireEvent.click(handoff);
 expect(consumeScanHandoff()).toEqual({dataset_id:readingDataset.dataset_id,target_id:preset.id,
  testcase_ids:readingDataset.testcases.slice(1).map(row=>row.testcase_id),source:'existing_dataset'});
});

it('keeps import validation, confirmation, busy states, original File and failure recovery',async()=>{
 libraryMocks();const validation=deferred<typeof readingDataset>();const imported=deferred<{dataset:typeof readingDataset;created:boolean}>();
 const validate=vi.spyOn(testingApi,'validateDataset').mockReturnValueOnce(validation.promise);
 const save=vi.spyOn(testingApi,'importDataset').mockRejectedValueOnce(new Error('Import unavailable (503)')).mockReturnValueOnce(imported.promise);
 render(<DatasetLibrary/>);
 await waitFor(()=>expect(screen.getByRole('button',{name:'Import JSON'})).toBeEnabled());
 const file=new File(['{"synthetic":"reading notes"}'],'reading.json',{type:'application/json'});
 fireEvent.change(screen.getByLabelText('Import dataset file'),{target:{files:[file]}});
 expect(screen.getByText('Validating dataset…')).toBeVisible();
 expect(screen.getByRole('button',{name:'Import JSON'})).toBeDisabled();
 expect(save).not.toHaveBeenCalled();
 await act(async()=>validation.resolve(readingDataset));
 expect(validate).toHaveBeenCalledWith(file,file.name,'','n'.repeat(43));
 fireEvent.click(screen.getByRole('button',{name:'Confirm & Import to Library'}));
 expect(await screen.findByText('Import failed')).toBeVisible();
 expect(screen.getByRole('button',{name:'Confirm & Import to Library'})).toBeEnabled();
 fireEvent.click(screen.getByRole('button',{name:'Confirm & Import to Library'}));
 expect(screen.getByText('Importing dataset…')).toBeVisible();
 expect(screen.getByRole('button',{name:'Discard'})).toBeDisabled();
 await act(async()=>imported.resolve({dataset:readingDataset,created:true}));
 expect(screen.getByText('Dataset imported.')).toBeVisible();
 expect(screen.queryByRole('button',{name:'Confirm & Import to Library'})).not.toBeInTheDocument();
 expect(save.mock.calls.every(call=>call[0]===file)).toBe(true);
 expect(screen.getAllByRole('checkbox').every(input=>(input as HTMLInputElement).checked)).toBe(true);
});

it('retains visible Judge requirements and exact unsupported-format and size errors',async()=>{
 libraryMocks();const validate=vi.spyOn(testingApi,'validateDataset').mockRejectedValue(new Error('Unsupported format: expected JSON.'));
 const save=vi.spyOn(testingApi,'importDataset');render(<DatasetLibrary/>);
 expect(await screen.findByText('Judge setup required')).toBeVisible();
 fireEvent.focus(screen.getByRole('button',{name:'About Shared Judge'}));
 expect(screen.getByRole('tooltip')).toHaveTextContent('Judge credential missing. Enter DEEPSEEK_API_KEY in the DeepSeek API key (RAM session) panel in New Scan, or set it in the backend environment.');
 fireEvent.keyDown(document,{key:'Escape'});
 fireEvent.focus(screen.getByRole('button',{name:'About Import formats'}));
 expect(screen.getByRole('tooltip')).toHaveTextContent('max 5 MB, up to 100 cases');
 fireEvent.keyDown(document,{key:'Escape'});
 fireEvent.change(screen.getByLabelText('Import dataset file'),{target:{files:[new File(['not json'],'notes.yaml')]}});
 expect(await screen.findByText('Invalid dataset')).toBeVisible();
 expect(screen.getByRole('alert')).toHaveTextContent('Unsupported format: expected JSON.');
 const oversized=new File(['x'],'large.json');Object.defineProperty(oversized,'size',{value:5*1024*1024+1});
 fireEvent.change(screen.getByLabelText('Import dataset file'),{target:{files:[oversized]}});
 expect(await screen.findByText('Dataset file exceeds the 5 MB limit.')).toBeVisible();
 expect(validate).toHaveBeenCalledOnce();expect(save).not.toHaveBeenCalled();
});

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
 expect(screen.getByRole('heading',{name:'Datasets',level:1})).toBeInTheDocument();
 expect(await screen.findByText('codebot_asi02.json')).toBeInTheDocument();
 expect(screen.getByText('1 dataset')).toBeInTheDocument();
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

it('G20 P1.3: renders Unified Hybrid Evaluation in ScanPreviewPanel without standalone Rule-only selector or dead-end rule warnings',()=>{
 const basePreview:GenericRunPreview={
  workflow_schema_version:'1.0.0',mode:'live',target_id:'t1',target_name:'HTTP Agent',
  dataset_id:'d1',dataset_name:'ds',asi_category:'auto',use_judge:true,pi_judge_ready:true,
  total_cases:2,ready_count:2,blocked_count:0,unsupported_count:0,
  target_request_budget:2,judge_request_budget:2,has_stored_responses:false,available_modes:['live'],
  asi_breakdown:{ASI01:2},capability_states:{},evidence_source_count:0,
  policy_id:null,policy_revision_sha256:null,policy_review_status:'application_context_only',blocker:null,
  items:[{case_id:'c1',category:'goal_hijacking',asi_code:'ASI01',status:'ready',reason:null,has_stored_response:false,prompt_preview:'hi'}],
 };
 const {rerender}=render(
  <ScanPreviewPanel preview={basePreview} datasetDetail={null} scanMode="live" useJudge={true}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByLabelText('Evaluation Engine')).toHaveValue('hybrid');
 expect(screen.queryByRole('option',{name:/Deterministic Rules/i})).not.toBeInTheDocument();
 expect(screen.queryByTestId('rule-only-no-policies-warning')).not.toBeInTheDocument();
  rerender(
   <ScanPreviewPanel preview={{...basePreview,context_revision_mismatch:true,
      generation_context_revision_sha256:'a'.repeat(64),evaluation_context_revisions:['b'.repeat(64)]}}
    datasetDetail={null} scanMode="live" useJudge={true}
    datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
    onChangeEngine={()=>{}} onSelectCases={()=>{}} onStartScan={()=>{}}/>
  );
  expect(screen.getByTestId('context-reassessment-warning')).toHaveTextContent('Context changed');

 rerender(
  <ScanPreviewPanel preview={{...basePreview,blocker:'policy_review_required',ready_count:0,blocked_count:1}}
   datasetDetail={null} scanMode="live" useJudge={true}
   datasetHasStoredResponses={false} judgeSetupReason="ready" selectedCaseIds={['c1']} busy={false} onBackToStep1={()=>{}} onChangeMode={()=>{}}
   onChangeEngine={()=>{}} onSelectCases={()=>{}} onStartScan={()=>{}}/>
 );
 expect(screen.getByText('Add application details in Targets.')).toBeInTheDocument();
});

it('Phase 7B: never renders retired Hosted MCP or Direct MCP tabs even when historical mcp-jsonrpc targets exist',async()=>{
 const mcpTarget={...preset,id:'mcp-1',name:'Historical MCP Server',protocol:'mcp-jsonrpc' as const,authorization_status:'retired_protocol' as const,protocol_retired:true,endpoint:'http://127.0.0.1:7020/mcp'};
 vi.spyOn(globalThis,'fetch').mockImplementation(async input=>{
  const url=String(input);
  if(url.endsWith('/health'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',status:'ok',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'n'.repeat(43)}));
  if(url.endsWith('/targets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',targets:[preset,mcpTarget],protocols:[]}));
  if(url.endsWith('/datasets'))return new Response(JSON.stringify({workflow_schema_version:'1.0.0',datasets:mockDatasets}));
  return new Response('{}',{status:404});
 });
 render(<DatasetLibrary nonce={'n'.repeat(43)} targets={[preset,mcpTarget]}/>);
 await screen.findByText('codebot_asi02.json');
 expect(screen.queryByRole('button',{name:'Hosted MCP Agent assessment'})).not.toBeInTheDocument();
 expect(screen.queryByRole('button',{name:'MCP tool-action assessment'})).not.toBeInTheDocument();
 expect(screen.queryByText(/Configure Hosted MCP Agent Tool Catalog/)).not.toBeInTheDocument();
});
