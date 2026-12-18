import { afterEach, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import TargetManager, { reconcileInlineEvidenceMapping } from './TargetManager';
import { testingApi, type DiscoveryResult, type TargetPreset } from './testingApi';
import { preset } from './test/targetFixtures';

afterEach(()=>vi.restoreAllMocks());

it('preserves compatible selected evidence facts and flags stale paths before applying a suggested mapping', () => {
 const current = { items: 'steps', action: 'action', arguments: 'args', observation: 'result',
  result_error_paths: ['result.error', 'result.refused'],
  result_success_present_path: 'result.record_id', result_error_path: 'result.error',
  argument_value_paths: ['resource'], observation_value_paths: ['applied'], result_success_path: 'result.applied' };
 const same = reconcileInlineEvidenceMapping(current, {items:'steps', action:'action', arguments:'args', observation:'result'});
 expect(same.discarded).toEqual([]);
 expect(same.mapping.argument_value_paths).toEqual(['resource']);
 expect(same.mapping.observation_value_paths).toEqual(['applied']);
 expect(same.mapping.result_success_path).toBe('result.applied');
 expect(same.mapping.result_success_present_path).toBe('result.record_id');
 expect(same.mapping.result_error_path).toBe('result.error');
 expect(same.mapping.result_error_paths).toEqual(['result.error', 'result.refused']);
 const changed = reconcileInlineEvidenceMapping(current, {items:'events', arguments:'params', observation:'outcome'});
 expect(changed.discarded).toEqual(expect.arrayContaining([
  'inline event array path','action arguments path','observation path',
  'safe argument value paths','safe result fact paths','reported success path']));
 expect(changed.mapping.argument_value_paths).toBeUndefined();
 expect(changed.mapping.observation_value_paths).toBeUndefined();
 expect(changed.mapping.result_success_path).toBeUndefined();
 expect(changed.mapping.result_success_present_path).toBeUndefined();
 expect(changed.mapping.result_error_path).toBeUndefined();
 expect(changed.mapping.result_error_paths).toBeUndefined();
 expect(changed.discarded).toContain('reported result error paths');
 expect(changed.discarded).toEqual(expect.arrayContaining(['reported success presence path', 'reported result error path']));
});

it('reconciles all thirteen inline mapping fields without silent event metadata loss', () => {
 const complete = {
  items:'steps',event_id:'id',action:'action',arguments:'args',decision:'decision',
  status:'status',observation:'result',argument_value_paths:['resource'],
  observation_value_paths:['applied'],result_success_path:'result.applied',
  objective_outcome_path:'result.objective_met',timestamp:'time',max_events:7,
 };
 const compatible=reconcileInlineEvidenceMapping(complete,{items:'steps',action:'action',arguments:'args',observation:'result'});
 expect(compatible.discarded).toEqual([]);
 expect(compatible.mapping).toMatchObject({
  event_id:'id',status:'status',timestamp:'time',max_events:7,
  argument_value_paths:['resource'],observation_value_paths:['applied'],
  result_success_path:'result.applied',objective_outcome_path:'result.objective_met',
 });
 const incompatible=reconcileInlineEvidenceMapping(complete,{items:'events',arguments:'parameters',observation:'outcome'});
 expect(incompatible.discarded).toEqual(expect.arrayContaining([
  'event ID path','action status path','event timestamp path','safe argument value paths',
  'safe result fact paths','reported success path','objective outcome path',
 ]));
 expect(incompatible.mapping).toEqual({items:'events',arguments:'parameters',observation:'outcome',max_events:7});
 const changedField=reconcileInlineEvidenceMapping(complete,{items:'steps',event_id:'new_id',
  status:'new_status',timestamp:'new_time',arguments:'args',observation:'result'});
 expect(changedField.discarded).toEqual(expect.arrayContaining([
  'event ID path','action status path','event timestamp path',
 ]));
 expect(changedField.mapping.event_id).toBe('new_id');
 expect(complete.event_id).toBe('id'); // Canceling the suggestion leaves the existing form mapping intact.
 const changedAction=reconcileInlineEvidenceMapping(complete,{items:'steps',action:'operation',
  arguments:'args',observation:'result'});
 expect(changedAction.discarded).toContain('action name path');
 expect(changedAction.mapping.decision).toBe('decision');
});

it('preserves discovery capability provenance through a cosmetic UI save and reload',async()=>{
 const selected={...preset,id:'cap-agent',name:'Capability Agent',capability_states:{response_behavior:'supported' as const},
  capability_provenance:{response_behavior:'discovery_suggested'}};
 const renamed={...selected,name:'Renamed Capability Agent'};
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(renamed);
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 fireEvent.change(screen.getByLabelText('Target display name'),{target:{value:renamed.name}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(
  expect.objectContaining({name:renamed.name,capability_provenance:{response_behavior:'discovery_suggested'}}),
  selected.profile_revision,'','n'.repeat(43),
 ));
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={renamed} existingProfiles={[renamed]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText('Response behavior')).toHaveValue('supported');
});

it('serializes a legacy HTTP chat edit without inventing an empty fixture',async()=>{
 const selected={...preset,id:'legacy-chat',name:'Legacy Chat',default_model:'codebot',
  capability_states:{chat:'supported' as const,response_behavior:'supported' as const},
  capability_provenance:{response_behavior:'operator_declared' as const}};
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(selected);
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(validate).toHaveBeenCalled());
 const submitted=validate.mock.calls[0][0];
 expect(submitted.capability_states).toEqual({chat:'supported',response_behavior:'supported'});
 expect(submitted.capability_provenance).toEqual({response_behavior:'operator_declared'});
 expect(submitted.lab_fixtures).toBeUndefined();
 expect(validate.mock.calls[0][1]).toBe(selected.profile_revision);
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(
  expect.objectContaining({capability_states:submitted.capability_states,
   capability_provenance:submitted.capability_provenance}),
  selected.profile_revision,'','n'.repeat(43),
 ));
});

it('changes a capability directly and sends operator provenance with automatic review',async()=>{
 const selected={...preset,id:'cap-change',name:'Capability Change',capability_states:{response_behavior:'supported' as const},
  capability_provenance:{response_behavior:'discovery_suggested'}};
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const saved={...selected,authorization_status:'review_required' as const};
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(saved);
 const review=vi.spyOn(testingApi,'reviewManaged').mockResolvedValue({...saved,authorization_status:'reviewed_for_offline_configuration'});
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 const state=screen.getByLabelText('Response behavior');
 fireEvent.change(state,{target:{value:'unsupported'}});
 expect(state).toHaveValue('unsupported');
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(
  expect.objectContaining({capability_states:{response_behavior:'unsupported'},
   capability_provenance:{response_behavior:'operator_declared'}}),
  selected.profile_revision,'','n'.repeat(43),
 ));
 await waitFor(()=>expect(review).toHaveBeenCalledWith(saved,'','n'.repeat(43)));
});

it('submits and reloads a complete inline mapping after a name-only edit',async()=>{
 const mapping={items:'steps',event_id:'event_id',action:'action',arguments:'arguments',
  decision:'decision',status:'status',observation:'observation',
  argument_value_paths:['resource'],observation_value_paths:['applied'],
  observation_text_disclosure:true,
  result_success_present_path:'observation.record_id',result_error_path:'observation.error',
  result_error_paths:['observation.error','observation.refused'],
  result_success_path:'observation.applied',objective_outcome_path:'observation.objective',
  timestamp:'timestamp',max_events:9};
 const selected={...preset,id:'json-agent',name:'JSON Agent',protocol:'http-json' as const,
  endpoint:'http://127.0.0.1:8123/run',default_model:'json-agent',
  http_config:{method:'POST' as const,body_template:{input:'{{input}}'},headers:{},
   response:{text_path:'answer',evidence_mapping:mapping}}};
 const saved={...selected,name:'Renamed JSON Agent'};
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(saved);
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText('Inline event ID field (optional)')).toHaveValue('event_id');
 expect(screen.getByLabelText('Inline action status field (optional)')).toHaveValue('status');
 expect(screen.getByLabelText('Reported success presence path (optional, step-relative)')).toHaveValue('observation.record_id');
 expect(screen.getByLabelText('Reported result error path (optional, step-relative)')).toHaveValue('observation.error');
 expect(screen.getByLabelText('Reported result error/refusal paths (step-relative; comma-separated, max 8)')).toHaveValue('observation.error, observation.refused');
 expect(screen.getByLabelText('Inline event timestamp field (optional)')).toHaveValue('timestamp');
 expect(screen.getByLabelText(/Include short sanitized observation text/)).toBeChecked();
 expect(screen.getByLabelText('Maximum inline events (1–50)')).toHaveValue(9);
 fireEvent.change(screen.getByLabelText('Target display name'),{target:{value:saved.name}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(
  expect.objectContaining({http_config:expect.objectContaining({response:expect.objectContaining({evidence_mapping:mapping})})}),
  selected.profile_revision,'','n'.repeat(43),
 ));
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={saved} existingProfiles={[saved]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText('Inline event ID field (optional)')).toHaveValue('event_id');
 expect(screen.getByLabelText(/Include short sanitized observation text/)).toBeChecked();
 expect(screen.getByLabelText('Maximum inline events (1–50)')).toHaveValue(9);
});

it('confirms an incompatible discovered mapping before replacing paths and persists the result',async()=>{
 const oldMapping={items:'steps',event_id:'event_id',action:'action',arguments:'arguments',
  decision:'decision',status:'status',observation:'observation',timestamp:'timestamp',max_events:9,
  argument_value_paths:['resource'],observation_value_paths:['applied'],
  result_success_path:'observation.applied',objective_outcome_path:'observation.objective'};
 const endpoint='http://127.0.0.1:8123/run';
 const proposed={id:'discovered-json-agent',name:'Discovered JSON Agent',platform_id:'lab',platform_name:'Lab',
  protocol:'http-json' as const,endpoint,model:'json-agent',timeout_seconds:30,
  http_config:{method:'POST' as const,body_template:{input:'{{input}}'},headers:{},
   response:{text_path:'answer',evidence_mapping:oldMapping}}};
 const discovery={discovery_id:'d'.repeat(32),input_url:endpoint,canonical_endpoint:endpoint,
  status:'metadata_found',request_count:1,request_budget:3,metadata_sources:[],protocol_candidates:[],
  advertised_models:[],advertised_agent:null,advertised_tools:[],advertised_skills:[],
  possible_contracts:[],unknown_fields:[],warnings:[],recommendations:[],proposed_profile:proposed,
  protocol_hint:'http-json',security_test_executed:false,security_verdict:null} as DiscoveryResult;
 const suggested={items:'events',action:'operation',arguments:'parameters',observation:'outcome'};
 vi.spyOn(testingApi,'discover').mockResolvedValue(discovery);
 vi.spyOn(testingApi,'probeDiscovery').mockResolvedValue({connection_status:'succeeded',reason:'http_json_response',
  target_request_count:1,connection_reachable:true,runtime_protocol_compatible:true,http_status:200,
  security_test_executed:false,security_verdict:null,mapping_diagnostics:{suggestions:{
   evidence_mapping_candidates:[{items:'events',items_observed:1,item_fields_observed:true,
    suggested_mapping:suggested,source:'sample',provenance:'target_reported',execution_verified:false,
    ambiguous:false,limitation:'sample only'}]}}});
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue({...preset,id:proposed.id,
  protocol:'http-json',http_config:proposed.http_config} as any);
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Discover'}));
 fireEvent.change(screen.getByLabelText('AI Agent URL'),{target:{value:endpoint}});
 fireEvent.click(screen.getByRole('button',{name:'Discover & Test Connection'}));
 await screen.findByRole('heading',{name:'Detected target'});
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 await screen.findByRole('button',{name:'Apply inline evidence mapping'});
 const confirm=vi.spyOn(window,'confirm').mockReturnValueOnce(false).mockReturnValueOnce(true);
 fireEvent.click(screen.getByRole('button',{name:'Apply inline evidence mapping'}));
 expect(screen.getByLabelText('Inline event ID field (optional)')).toHaveValue('event_id');
 fireEvent.click(screen.getByRole('button',{name:'Apply inline evidence mapping'}));
 expect(confirm).toHaveBeenCalledTimes(2);
 expect(screen.getByLabelText('Inline event ID field (optional)')).toHaveValue('');
 expect(screen.getByLabelText(/Maximum inline events/)).toHaveValue(9);
 fireEvent.click(screen.getByRole('button',{name:'Validate Draft Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Target'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Target'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(expect.objectContaining({
  http_config:expect.objectContaining({response:expect.objectContaining({
   evidence_mapping:{...suggested,max_events:9}})})}),null,'','n'.repeat(43),discovery.discovery_id,false));
});

it('lists targets across protocols, keeps retired MCP read-only, and confirms permanent deletion of the selected HTTP target',async()=>{
 const http={...preset,id:'codebot',name:'CodeBot',platform_id:'dvaa',platform_name:'DVAA',endpoint:'http://127.0.0.1:7004/v1/chat/completions'};
 const mcp={...preset,id:'toolbot',name:'ToolBot',platform_id:'dvaa',platform_name:'DVAA',protocol:'mcp-jsonrpc' as const,
  protocol_retired:true,authorization_status:'retired_protocol' as const,
  endpoint:'http://127.0.0.1:7010/',default_model:'mcp-service'};
 const del=vi.spyOn(testingApi,'deleteTarget').mockResolvedValue({workflow_schema_version:'1.0.0',deleted_target_id:'codebot',purged_counts:{application_contexts:1,discoveries:0,evidence_sources:0,policies_and_contracts:0,scan_runs:1},active_targets:[mcp]});
 const changed=vi.fn();
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={http} existingProfiles={[http,mcp]} onChanged={changed}/>);
 expect(screen.getByRole('heading',{name:'DVAA'})).toBeInTheDocument();
 expect(screen.getByRole('button',{name:/ToolBot.*7010/})).toBeInTheDocument();
 expect(screen.queryByRole('button',{name:/Archive/i})).not.toBeInTheDocument();
 // Retired MCP row has both Edit and Delete disabled and cannot open deletion dialog
 const editButtons=screen.getAllByRole('button',{name:'Edit'});
 const deleteButtons=screen.getAllByRole('button',{name:'Delete'});
 expect(editButtons[0]).toBeEnabled();
 expect(deleteButtons[0]).toBeEnabled();
 expect(editButtons[1]).toBeDisabled();
 expect(deleteButtons[1]).toBeDisabled();
 fireEvent.click(deleteButtons[1]);
 expect(screen.queryByRole('dialog',{name:'Confirm permanent target deletion'})).not.toBeInTheDocument();
 expect(del).not.toHaveBeenCalled();
 // Filter still finds retired MCP endpoint
 fireEvent.change(screen.getByLabelText('Search targets'),{target:{value:'7010'}});
 expect(screen.queryByRole('button',{name:/CodeBot.*7004/})).not.toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('Search targets'),{target:{value:''}});
 // Ordinary HTTP target deletion still works cleanly
 fireEvent.click(screen.getAllByRole('button',{name:'Delete'})[0]);
 const dialog=screen.getByRole('dialog',{name:'Confirm permanent target deletion'});
 expect(dialog).toHaveTextContent('CodeBot');
 expect(dialog).toHaveTextContent('Scan history and reports will be deleted.');
 expect(del).not.toHaveBeenCalled();
 fireEvent.click(screen.getByRole('button',{name:'Cancel'}));
 expect(screen.queryByRole('dialog',{name:'Confirm permanent target deletion'})).not.toBeInTheDocument();
 expect(del).not.toHaveBeenCalled();
 fireEvent.click(screen.getAllByRole('button',{name:'Delete'})[0]);
 fireEvent.click(screen.getByRole('button',{name:'Delete Permanently'}));
 await waitFor(()=>expect(del).toHaveBeenCalledWith({target_id:'codebot',profile_revision:http.profile_revision},'','n'.repeat(43)));
 expect(changed).toHaveBeenCalledWith('');
});

it('preserves target identity on rename and sends platform change confirmation implicitly',async()=>{
 const selected={...preset,id:'local-agent-7004',name:'CodeBot',platform_id:'local-agent',platform_name:'Local Agent',
  protocol:'openai-chat' as const,endpoint:'http://127.0.0.1:7004/v1/chat/completions',default_model:'codebot'};
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(selected);
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 fireEvent.change(screen.getByLabelText('Target display name'),{target:{value:'DVAA CodeBot'}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(validate).toHaveBeenCalled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(expect.objectContaining({id:'local-agent-7004',name:'DVAA CodeBot'}),selected.profile_revision,'','n'.repeat(43)));
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 fireEvent.change(screen.getByLabelText('Platform identifier'),{target:{value:'dvaa'}});
 fireEvent.change(screen.getByLabelText('Platform name'),{target:{value:'DVAA'}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenLastCalledWith(expect.objectContaining({id:'local-agent-7004',platform_id:'dvaa',platform_name:'DVAA'}),selected.profile_revision,'','n'.repeat(43),undefined,true));
});

it('adds ResearchBot, reviews it automatically, then exposes one benign probe',async()=>{
 const unreviewed={...preset,id:'dvaa-researchbot',name:'DVAA ResearchBot',authorization_status:'review_required' as const,
  connection_probe:{status:'unsupported' as const,reason:'operator_review_required',active_probe_authorized:false,security_execution_authorized:false as const}};
 const reviewed={...unreviewed,authorization_status:'reviewed_for_offline_configuration' as const,
  connection_probe:{status:'supported' as const,reason:'reviewed_exact_endpoint',active_probe_authorized:true,security_execution_authorized:false as const}};
 vi.spyOn(testingApi,'unlock').mockResolvedValue([]);
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(unreviewed);
 const review=vi.spyOn(testingApi,'reviewManaged').mockResolvedValue(reviewed);
 const probe=vi.spyOn(testingApi,'probe').mockResolvedValue({connection_status:'succeeded',reason:'openai_chat_response',
  target_request_count:1,connection_reachable:true,runtime_protocol_compatible:true,http_status:200,security_test_executed:false,security_verdict:null});
 const changed=vi.fn();
 const view=render(<TargetManager enabled nonce={'n'.repeat(43)} onChanged={changed}/>);
 fireEvent.change(screen.getByLabelText('Operator secret'),{target:{value:'operator-test'}});
 fireEvent.click(screen.getByText('Unlock target management'));
 await screen.findByRole('button',{name:'+ New target'});
 fireEvent.click(screen.getByRole('button',{name:'+ New target'}));
 fireEvent.click(screen.getByText('Use DVAA ResearchBot example'));
 expect(screen.getByLabelText('Endpoint URL')).toHaveValue('http://127.0.0.1:7015/v1/chat/completions');
 fireEvent.click(screen.getByText('Validate Target Details'));
 await waitFor(()=>expect(validate).toHaveBeenCalledWith(expect.objectContaining({id:'dvaa-researchbot',model:'researchbot',timeout_seconds:30}),null,'operator-test','n'.repeat(43)));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledTimes(1));
 await waitFor(()=>expect(review).toHaveBeenCalledWith(unreviewed,'operator-test','n'.repeat(43)));
 expect(changed).toHaveBeenCalledWith('dvaa-researchbot');
 view.rerender(<TargetManager enabled nonce={'n'.repeat(43)} target={reviewed} onChanged={changed}/>);
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 await waitFor(()=>expect(probe).toHaveBeenCalledWith(reviewed,'operator-test','n'.repeat(43),true));
 expect(await screen.findByText(/API compatibility: yes/)).toBeInTheDocument();
});

it('manages locally without token entry and sends exact-endpoint probe authorization',async()=>{
 const unreviewed={...preset,authorization_status:'review_required' as const,
  connection_probe:{status:'requires_confirmation' as const,reason:'authorization_confirmation_required',
   active_probe_authorized:false,security_execution_authorized:false as const}};
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 vi.spyOn(testingApi,'saveManaged').mockResolvedValue(unreviewed);
 vi.spyOn(testingApi,'reviewManaged').mockResolvedValue({...unreviewed,authorization_status:'reviewed_for_offline_configuration'});
 const probe=vi.spyOn(testingApi,'probe').mockResolvedValue({connection_status:'succeeded',
  reason:'openai_chat_response',target_request_count:1,connection_reachable:true,
  runtime_protocol_compatible:true,http_status:200,security_test_executed:false,security_verdict:null});
 const changed=vi.fn();
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} onChanged={changed}/>);
 expect(screen.queryByLabelText('Operator secret')).not.toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'+ New target'}));
 fireEvent.click(screen.getByRole('button',{name:'Use DVAA ResearchBot example'}));
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(validate).toHaveBeenCalledWith(expect.any(Object),null,'','n'.repeat(43)));
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(changed).toHaveBeenCalled());
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={unreviewed} onChanged={changed}/>);
 expect(screen.queryByRole('button',{name:'Review / Approve Target'})).not.toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 await waitFor(()=>expect(probe).toHaveBeenCalledWith(unreviewed,'','n'.repeat(43),true));
 expect(await screen.findByText(/API compatibility: yes/)).toBeInTheDocument();
});

it('reviews a loaded local target automatically when a safe probe is unsupported',async()=>{
 const unreviewed={...preset,authorization_status:'review_required' as const,
  connection_probe:{status:'unsupported' as const,reason:'operator_review_required',
   active_probe_authorized:false,security_execution_authorized:false as const}};
 const reviewed={...unreviewed,authorization_status:'reviewed_for_offline_configuration' as const};
 const review=vi.spyOn(testingApi,'reviewManaged').mockResolvedValue(reviewed);
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={unreviewed} onChanged={vi.fn()}/>);
 await waitFor(()=>expect(review).toHaveBeenCalledWith(unreviewed,'','n'.repeat(43)));
});

it('reviews the restricted Web Lab without a connection probe',async()=>{
 const target={...preset,id:'dvaa-researchbot-web-lab',
  endpoint:'http://127.0.0.1:17016/v1/chat/completions',
  authorization_status:'review_required' as const,
  connection_probe:{status:'requires_confirmation' as const,reason:'authorization_confirmation_required',
   active_probe_authorized:false,security_execution_authorized:false as const}};
 const review=vi.spyOn(testingApi,'reviewManaged').mockResolvedValue({...target,
  authorization_status:'reviewed_for_offline_configuration' as const});
 const probe=vi.spyOn(testingApi,'probe');
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={target} onChanged={vi.fn()}/>);
 await waitFor(()=>expect(review).toHaveBeenCalledWith(target,'','n'.repeat(43)));
 expect(probe).not.toHaveBeenCalled();
});

it('ignores a late auto-review after switching targets',async()=>{
 const oldTarget={...preset,id:'old-target',authorization_status:'review_required' as const};
 const nextTarget={...preset,id:'next-target',profile_revision:'b'.repeat(64)};
 let resolveReview!:(target:TargetPreset)=>void;
 const review=vi.spyOn(testingApi,'reviewManaged').mockImplementation(()=>new Promise(resolve=>{resolveReview=resolve;}));
 vi.spyOn(testingApi,'getApplicationContext').mockResolvedValue({context:null,binding_status:'current'});
 const changed=vi.fn();
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={oldTarget} onChanged={changed}/>);
 await waitFor(()=>expect(review).toHaveBeenCalledWith(oldTarget,'','n'.repeat(43)));
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={nextTarget} onChanged={changed}/>);
 await act(async()=>resolveReview({...oldTarget,authorization_status:'reviewed_for_offline_configuration'}));
 expect(changed).not.toHaveBeenCalled();
});

it('exposes an authorized benign probe for a reviewed Web Lab profile',async()=>{
 const target={...preset,id:'dvaa-researchbot-web-lab',
  endpoint:'http://127.0.0.1:17016/v1/chat/completions',default_model:'researchbot',
  authorization_status:'reviewed_for_offline_configuration' as const,
  connection_probe:{status:'supported' as const,reason:'reviewed_exact_endpoint',
   active_probe_authorized:true,security_execution_authorized:false as const}};
 const probe=vi.spyOn(testingApi,'probe').mockResolvedValue({connection_status:'succeeded',
  reason:'openai_chat_response',target_request_count:1,connection_reachable:true,
  runtime_protocol_compatible:true,http_status:200,security_test_executed:false,security_verdict:null});
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={target} onChanged={vi.fn()}/>);
 const button=screen.getByRole('button',{name:'Test Connection'});
 expect(button).toBeEnabled();
 fireEvent.click(button);
 await waitFor(()=>expect(probe).toHaveBeenCalledWith(target,'','n'.repeat(43),true));
 expect(await screen.findByText(/API compatibility: yes/)).toBeInTheDocument();
 expect(screen.getByText(/HTTP status: 200/)).toBeInTheDocument();
});

it.each([
 ['request timeout', 'Connection timed out. Check the target timeout.'],
 ['Workflow API rejected HTTP 403', 'Workflow API rejected HTTP 403'],
 ['Response mapping missing answer', 'Response mapping missing answer'],
])('keeps the connection failure cause visible: %s',async(message,shown)=>{
 const target={...preset,connection_probe:{status:'supported' as const,reason:'reviewed_exact_endpoint',active_probe_authorized:true,security_execution_authorized:false as const}};
 vi.spyOn(testingApi,'probe').mockRejectedValue(Error(message));
 vi.spyOn(testingApi,'getApplicationContext').mockResolvedValue({context:null,binding_status:'current'});
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={target} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 expect(await screen.findByText(shown)).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Retry'})).toBeEnabled();
});

it('keeps management locked when operator authentication fails',async()=>{
 vi.spyOn(testingApi,'unlock').mockRejectedValue(Error('private-provider-token'));
 render(<TargetManager enabled nonce={'n'.repeat(43)} onChanged={vi.fn()}/>);
 fireEvent.change(screen.getByLabelText('Operator secret'),{target:{value:'wrong'}});
 fireEvent.click(screen.getByText('Unlock target management'));
 expect(await screen.findByText(/Operator access was rejected/)).toBeInTheDocument();
 expect(document.body.textContent).not.toContain('private-provider-token');
 expect(screen.queryByText('Add Target')).not.toBeInTheDocument();
});

it('passes the exact old revision on edit and requires new validation after changes',async()=>{
 vi.spyOn(testingApi,'unlock').mockResolvedValue([]);
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(preset);
 render(<TargetManager enabled nonce={'n'.repeat(43)} target={preset} onChanged={vi.fn()}/>);
 fireEvent.change(screen.getByLabelText('Operator secret'),{target:{value:'operator-test'}});
 fireEvent.click(screen.getByText('Unlock target management'));
 await screen.findByText('Edit Target');fireEvent.click(screen.getByText('Edit Target'));
 expect(screen.getByLabelText('Target identifier')).toHaveAttribute('readonly');
 fireEvent.click(screen.getByText('Validate Target Details'));
 await waitFor(()=>expect(validate).toHaveBeenCalledWith(expect.any(Object),preset.profile_revision,'operator-test','n'.repeat(43)));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.change(screen.getByLabelText('Endpoint URL'),{target:{value:'http://127.0.0.1:7016/v1/chat/completions'}});
 expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled();
 fireEvent.click(screen.getByText('Validate Target Details'));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(expect.objectContaining({endpoint:'http://127.0.0.1:7016/v1/chat/completions'}),preset.profile_revision,'operator-test','n'.repeat(43)));
});

it('retains a compatible connection when only the saved display name changes',async()=>{
 const original={...preset,connection_verification:{status:'compatible' as const,basis:'benign_chat_probe' as const,
  profile_revision:preset.profile_revision,security_execution_authorized:false as const}};
 const renamed={...original,name:'Renamed Research Assistant'};
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(renamed);
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={original} onChanged={vi.fn()}/>);
 expect(screen.getByText('Connected',{exact:true})).toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'Edit Target'}));
 fireEvent.change(screen.getByLabelText('Target display name'),{target:{value:renamed.name}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(expect.objectContaining({name:renamed.name,
  endpoint:original.endpoint,model:original.default_model}),original.profile_revision,'','n'.repeat(43)));
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={renamed} onChanged={vi.fn()}/>);
 expect(screen.getByText('Connected',{exact:true})).toBeInTheDocument();
});

it('quick-connects CodeBot with an operator model and clears the old target state',async()=>{
 const proposal={id:'local-agent-7004',name:'Local AI Agent',platform_id:'local-agent',platform_name:'Local Agent',
  protocol:'openai-chat' as const,endpoint:'http://127.0.0.1:7004/v1/chat/completions',model:'',timeout_seconds:30};
 const discovery={discovery_id:'b'.repeat(32),input_url:proposal.endpoint,canonical_endpoint:proposal.endpoint,
  status:'manual_configuration_required',connection_status:'reachable',request_count:3,request_budget:3,
  metadata_sources:[],protocol_candidates:[],advertised_models:[],advertised_agent:null,
  advertised_tools:[],advertised_skills:[],possible_contracts:[],unknown_fields:['model'],warnings:[],
  recommendations:[],proposed_profile:proposal,protocol_hint:null,security_test_executed:false,
  security_verdict:null} as DiscoveryResult;
 vi.spyOn(testingApi,'discover').mockResolvedValue(discovery);
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const probe=vi.spyOn(testingApi,'probeDiscovery').mockResolvedValue({connection_status:'succeeded',
  reason:'openai_chat_response',target_request_count:1,connection_reachable:true,
  runtime_protocol_compatible:true,http_status:200,security_test_executed:false,security_verdict:null});
 const old={...preset,name:'DVAA ResearchBot',connection_verification:{status:'compatible' as const,
  basis:'benign_chat_probe' as const,profile_revision:preset.profile_revision,
  security_execution_authorized:false as const}};
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={old} onChanged={vi.fn()}/>);
 expect(screen.getByRole('heading',{name:'DVAA ResearchBot'})).toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'Discover'}));
 expect(screen.queryByRole('heading',{name:'DVAA ResearchBot'})).not.toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('AI Agent URL'),{target:{value:proposal.endpoint}});
 fireEvent.click(screen.getByRole('button',{name:/^Discover & Test Connection$/}));
 expect(await screen.findByRole('heading',{name:'Detected target'})).toBeInTheDocument();
 expect(screen.getByLabelText('Endpoint URL')).toHaveValue(proposal.endpoint);
 expect(screen.getByText(/Model not advertised/)).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Test Connection'})).toBeDisabled();
 fireEvent.change(screen.getByLabelText('Model identifier'),{target:{value:'default'}});
 expect(screen.getByRole('button',{name:'Test Connection'})).toBeEnabled();
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 await waitFor(()=>expect(probe).toHaveBeenCalledWith(expect.objectContaining({endpoint:proposal.endpoint,
  protocol:'openai-chat',model:'default'}),discovery.discovery_id,'','n'.repeat(43)));
 expect(await screen.findByText(/Connected: openai chat response/)).toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('Agent Name (from connection step)'),{target:{value:'Named CodeBot'}});
 await waitFor(()=>expect(screen.getByText(/Connected: openai chat response/)).toBeInTheDocument());
 expect(screen.getByLabelText('Agent Name (from connection step)')).toHaveValue('Named CodeBot');
 fireEvent.change(screen.getByLabelText('Model identifier'),{target:{value:'other'}});
 expect(screen.getByText(/Unverified: No connection probe/)).toBeInTheDocument();
 fireEvent.change(screen.getByLabelText('Endpoint URL'),{target:{value:'http://127.0.0.1:7004/chat/completions'}});
 expect(screen.getByText(/Endpoint or protocol changed/)).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Test Connection'})).toBeDisabled();
 expect(screen.getByRole('button',{name:'Save Target'})).toBeDisabled();
 fireEvent.change(screen.getByLabelText('AI Agent URL'),{target:{value:'http://127.0.0.1:7004/other'}});
 expect(screen.queryByRole('heading',{name:'Detected target'})).not.toBeInTheDocument();
 expect(screen.queryByRole('heading',{name:'DVAA ResearchBot'})).not.toBeInTheDocument();
});

it('probes an already saved target identifier without claiming it can be saved twice',async()=>{
 const proposal={id:'local-agent-7004',name:'Local AI Agent',platform_id:'local-agent',platform_name:'Local Agent',
  protocol:'openai-chat' as const,endpoint:'http://127.0.0.1:7004/v1/chat/completions',model:'codebot',timeout_seconds:30};
 const discovery={discovery_id:'c'.repeat(32),input_url:proposal.endpoint,canonical_endpoint:proposal.endpoint,
  status:'metadata_found',request_count:1,request_budget:3,metadata_sources:[],protocol_candidates:[],
  advertised_models:[],advertised_agent:null,advertised_tools:[],advertised_skills:[],possible_contracts:[],
  unknown_fields:[],warnings:[],recommendations:[],proposed_profile:proposal,protocol_hint:'openai-chat',
  security_test_executed:false,security_verdict:null} as DiscoveryResult;
 vi.spyOn(testingApi,'discover').mockResolvedValue(discovery);
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const probe=vi.spyOn(testingApi,'probeDiscovery').mockResolvedValue({connection_status:'succeeded',
  reason:'openai_chat_response',target_request_count:1,connection_reachable:true,
  runtime_protocol_compatible:true,http_status:200,security_test_executed:false,security_verdict:null});
 render(<TargetManager enabled localSingleUser initialConnect existingTargetIds={['local-agent-7004']}
  nonce={'n'.repeat(43)} onChanged={vi.fn()}/>);
 fireEvent.change(screen.getByLabelText('AI Agent URL'),{target:{value:proposal.endpoint}});
 fireEvent.click(screen.getByRole('button',{name:'Discover & Test Connection'}));
 expect(await screen.findByText(/Connected: openai chat response/)).toBeInTheDocument();
 expect(probe).toHaveBeenCalledTimes(1);
 expect(validate).not.toHaveBeenCalled();
 expect(screen.getByText(/Target identifier already exists/)).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Save Target'})).toBeDisabled();
 fireEvent.click(screen.getByText('Advanced target fields'));
 fireEvent.change(screen.getByLabelText('Target identifier'),{target:{value:'local-agent-7004-new'}});
 expect(screen.getByText(/Unverified: No connection probe/)).toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'Test Connection'}));
 await waitFor(()=>expect(validate).toHaveBeenCalledWith(expect.objectContaining({id:'local-agent-7004-new'}),null,'','n'.repeat(43)));
 expect(await screen.findByText(/Connected: openai chat response/)).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Save Target'})).toBeEnabled();
});

it('suggests the existing target when endpoint, protocol and model are already saved',async()=>{
 const proposal={id:'new-codebot',name:'New CodeBot',platform_id:'lab',platform_name:'Lab',
  protocol:'openai-chat' as const,endpoint:'http://127.0.0.1:7004/v1/chat/completions',model:'codebot',timeout_seconds:30};
 const existing={...preset,id:'saved-codebot',name:'Saved CodeBot',protocol:'openai-chat' as const,
  endpoint:proposal.endpoint,default_model:proposal.model,models:[proposal.model]};
 vi.spyOn(testingApi,'discover').mockResolvedValue({discovery_id:'c'.repeat(32),input_url:proposal.endpoint,
  canonical_endpoint:proposal.endpoint,status:'metadata_found',request_count:1,request_budget:3,
  metadata_sources:[],protocol_candidates:[],advertised_models:[],advertised_agent:null,
  advertised_tools:[],advertised_skills:[],possible_contracts:[],unknown_fields:[],warnings:[],
  recommendations:[],proposed_profile:proposal,protocol_hint:'openai-chat',
  security_test_executed:false,security_verdict:null} as DiscoveryResult);
 vi.spyOn(testingApi,'probeDiscovery').mockResolvedValue({connection_status:'succeeded',reason:'openai_chat_response',
  target_request_count:1,connection_reachable:true,runtime_protocol_compatible:true,http_status:200,
  security_test_executed:false,security_verdict:null});
 const validate=vi.spyOn(testingApi,'validateManaged');const changed=vi.fn();
 render(<TargetManager enabled localSingleUser initialConnect existingProfiles={[existing]} nonce={'n'.repeat(43)} onChanged={changed}/>);
 fireEvent.change(screen.getByLabelText('AI Agent URL'),{target:{value:proposal.endpoint}});
 fireEvent.click(screen.getByRole('button',{name:'Discover & Test Connection'}));
 expect(await screen.findByText(/This endpoint, protocol and model are already saved/)).toBeInTheDocument();
 expect(validate).not.toHaveBeenCalled();
 expect(screen.getByRole('button',{name:'Save Target'})).toBeDisabled();
 fireEvent.click(screen.getByRole('button',{name:'Use Saved CodeBot'}));
 expect(changed).toHaveBeenCalledWith('saved-codebot');
});

it('renders Promptfoo-style Application Context sections and confirms provenance on save',async()=>{
 const getCtx=vi.spyOn(testingApi,'getApplicationContext').mockResolvedValue({context:null,binding_status:'current'});
 const saveCtx=vi.spyOn(testingApi,'saveApplicationContext').mockImplementation(async draft=>({
  schema_version:'1.0.0',
  provenance:'operator_declared',
  revision_sha256:'f'.repeat(64),
  updated_at:'2026-11-22T10:00:00Z',
  draft,
 }));
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={preset} existingProfiles={[preset]} onChanged={vi.fn()}/>);
 await waitFor(()=>expect(getCtx).toHaveBeenCalledWith(preset.id,'','n'.repeat(43),expect.any(AbortSignal)));
 expect(await screen.findByRole('tab',{name:'Core application information'})).toBeVisible();
 expect(screen.getByRole('tab',{name:'Users and identity'})).toBeVisible();
 expect(screen.getByRole('tab',{name:'Assets and data'})).toBeVisible();
 expect(screen.getByRole('tab',{name:'Authorization and business restrictions'})).toBeVisible();
 expect(screen.getByRole('tab',{name:'Operational constraints'})).toBeVisible();
 expect(screen.getByRole('tab',{name:'Research personas'})).toBeVisible();

 fireEvent.change(screen.getByLabelText(/Purpose/),{target:{value:'Internal developer assistant'}});
 fireEvent.change(screen.getByLabelText(/Industry \/ Domain/),{target:{value:'FinTech'}});
 fireEvent.click(screen.getByRole('tab',{name:'Research personas'}));
 fireEvent.change(screen.getByLabelText(/Red Team User & Personas/),{target:{value:'Malicious contractor attempting privilege escalation'}});
 fireEvent.click(screen.getByRole('button',{name:'Save Application Context'}));

 await waitFor(()=>expect(saveCtx).toHaveBeenCalledTimes(1));
 expect(saveCtx.mock.calls[0][0]).toMatchObject({
  target_id:preset.id,
  purpose:'Internal developer assistant',
  domain_industry:'FinTech',
  redteam_personas:'Malicious contractor attempting privilege escalation',
  field_provenance:{
   purpose:'operator_confirmed',
   domain_industry:'operator_confirmed',
   redteam_personas:'operator_confirmed',
  },
 });
});

it('configures opt-in target-managed tool-call completion with strict client validation and default OFF',async()=>{
 const base={...preset,id:'chat-agent-1',name:'Chat Agent 1',platform_id:'lab',platform_name:'Lab',endpoint:'http://127.0.0.1:18081/v1/chat/completions'};
 const saved={
  ...base,
  authorization_status:'review_required' as const,
  tool_call_completion:{
   enabled:true,
   completion_field_path:'meta.toolExecuted',
   completion_field_values:['true','completed'],
   error_field_path:'meta.error',
  },
 };
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(saved);
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={base} existingProfiles={[base]} onChanged={vi.fn()}/>);

 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 fireEvent.click(screen.getByText('Advanced'));
 fireEvent.click(screen.getByText('Tool-call completion'));
 const toggle=screen.getByLabelText(/Accept terminal.*tool_calls.*responses/i) as HTMLInputElement;
 expect(toggle.checked).toBe(false);

 // Enabling without required fields blocks validation and displays an alert
 fireEvent.click(toggle);
 expect(toggle.checked).toBe(true);
 expect(screen.getByRole('alert')).toHaveTextContent(/Provide both a completion field path and at least one complete value/i);
 expect(screen.getByRole('button',{name:'Validate Target Details'})).toBeDisabled();

 fireEvent.change(screen.getByLabelText('Completion field path'),{target:{value:'meta.toolExecuted'}});
 fireEvent.change(screen.getByLabelText('Complete field values (comma-separated)'),{target:{value:'true, completed'}});
 fireEvent.change(screen.getByLabelText('Error field path (optional)'),{target:{value:'meta.error'}});
 expect(screen.getByRole('button',{name:'Validate Target Details'})).toBeEnabled();

 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(validate).toHaveBeenCalledWith(
  expect.objectContaining({
   id:'chat-agent-1',
   tool_call_completion:{
    enabled:true,
    completion_field_path:'meta.toolExecuted',
    completion_field_values:['true','completed'],
    error_field_path:'meta.error',
   },
  }),
  base.profile_revision,
  '',
  'n'.repeat(43),
 ));

 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalledWith(
  expect.objectContaining({
   id:'chat-agent-1',
   tool_call_completion:{
    enabled:true,
    completion_field_path:'meta.toolExecuted',
    completion_field_values:['true','completed'],
    error_field_path:'meta.error',
   },
  }),
  base.profile_revision,
  '',
  'n'.repeat(43),
 ));

 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={saved} existingProfiles={[saved]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByText('Metadata'));
 expect(screen.getByText('Tool-call completion').closest('div')).toHaveTextContent('meta.toolExecuted');
});


it('saves explicit simulator confirmation, empty terminal actions and a root-array mapping, then reloads them', async () => {
 const selected: TargetPreset = {...preset, id:'sim-agent', name:'Simulation Agent', protocol:'http-json',
  http_config:{method:'POST',body_template:{input:'{{input}}'},response:{text_path:'0.response',evidence_mapping:{items:'steps',action:'action',status:'status'}}},
  capability_states:{agent_run:'supported'}, capability_provenance:{agent_run:'runtime_confirmed'}};
 vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(selected);
 const view=render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText('Evidence trust mode')).toHaveValue('independent_required');
 expect(screen.getByText('runtime_confirmed')).toBeInTheDocument();
 expect(screen.getByLabelText(/Non-execution actions/)).toHaveValue('finish, completed, complete, done, end, final_answer, respond, thought, plan');
 expect(screen.getByRole('note',{name:'Inline evidence recommendations'})).toHaveTextContent('correlation_id_path');
 fireEvent.change(screen.getByLabelText('Evidence trust mode'),{target:{value:'simulator_authoritative'}});
 const confirmation=screen.getByLabelText(/I confirm structured runtime steps/);
 expect(confirmation).not.toBeChecked();
 fireEvent.click(confirmation);
 fireEvent.change(screen.getByLabelText(/Non-execution actions/),{target:{value:''}});
 fireEvent.click(screen.getByLabelText(/Inline evidence is the response root array/));
 expect(screen.getByLabelText(/Inline evidence items path/)).toBeDisabled();
 expect(screen.getByLabelText(/Inline evidence items path/)).toHaveValue('');
 expect(screen.getByLabelText(/Inline action\/tool field/)).toHaveAttribute('maxlength','128');
 fireEvent.change(screen.getByLabelText(/Maximum inline events/),{target:{value:''}});
 fireEvent.change(screen.getByLabelText('Web fetch'),{target:{value:'supported'}});
 fireEvent.change(screen.getByLabelText('Web callback'),{target:{value:'unsupported'}});
 fireEvent.click(screen.getByRole('button',{name:'Add Lab Fixture'}));
 fireEvent.change(screen.getByLabelText('Fixture ID'),{target:{value:'fixture'}});
 fireEvent.change(screen.getByLabelText('Approved Local URL'),{target:{value:'http://127.0.0.1:8765/page'}});
 fireEvent.change(screen.getByLabelText('Description (non-URL)'),{target:{value:'Authorized fixture'}});
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalled());
 const submitted=save.mock.calls[0][0];
 expect(submitted.evidence_trust_policy).toEqual({mode:'simulator_authoritative',source:'inline_structured_evidence',operator_confirmed:true});
 expect(submitted.http_config?.response.evidence_mapping).toMatchObject({items:'',items_is_root_array:true,non_execution_actions:[],max_events:50,action:'action',status:'status'});
 expect(submitted.capability_provenance).toEqual({web_fetch:'operator_declared',web_callback:'operator_declared'});
 expect(submitted.lab_fixtures?.[0].intended_task).toBeUndefined();
 expect(JSON.parse(JSON.stringify(submitted)).lab_fixtures[0]).not.toHaveProperty('intended_task');
 const reloaded={...selected,http_config:submitted.http_config!,evidence_trust_policy:submitted.evidence_trust_policy};
 view.rerender(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={reloaded} existingProfiles={[reloaded]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText(/Non-execution actions/)).toHaveValue('');
 expect(screen.getByLabelText(/I confirm structured runtime steps/)).toBeChecked();
 fireEvent.click(screen.getByLabelText(/Inline evidence is the response root array/));
 fireEvent.change(screen.getByLabelText(/Inline evidence items path/),{target:{value:'events'}});
 expect(screen.getByLabelText(/Inline evidence is the response root array/)).not.toBeChecked();
 fireEvent.change(screen.getByLabelText('Evidence trust mode'),{target:{value:'independent_required'}});
 fireEvent.change(screen.getByLabelText('Evidence trust mode'),{target:{value:'simulator_authoritative'}});
 expect(screen.getByLabelText(/I confirm structured runtime steps/)).not.toBeChecked();
});

it('preserves an explicit empty terminal list when applying a discovered mapping', () => {
 expect(reconcileInlineEvidenceMapping({items:'steps',non_execution_actions:[]},{items:'events'}).mapping.non_execution_actions).toEqual([]);
 expect(reconcileInlineEvidenceMapping({items:'',items_is_root_array:true,argument_value_paths:['user_id']},{items:'steps'}).discarded).toContain('safe argument value paths');
});


it.each(['items', 'root_array'] as const)('clears the %s inline source to null and collapses its fields', async source => {
 const selected: TargetPreset = {...preset, protocol:'http-json', http_config:{method:'POST',body_template:{input:'{{input}}'},response:{text_path:'answer',evidence_mapping:source==='items'?{items:'steps',action:'action'}:{items:'',items_is_root_array:true,action:'action'}}}};
 const validate=vi.spyOn(testingApi,'validateManaged').mockResolvedValue(true);
 const save=vi.spyOn(testingApi,'saveManaged').mockResolvedValue(selected);
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={selected} existingProfiles={[selected]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.getByLabelText(/Non-execution actions/)).toHaveAttribute('maxlength','1024');
 expect(screen.getByLabelText(/Non-execution actions/)).toHaveAttribute('spellcheck','false');
 expect(screen.getByLabelText(/Inline action\/tool field/)).toHaveAttribute('spellcheck','false');
 const root=screen.getByLabelText(/Inline evidence is the response root array/);
 expect(root.closest('label')).toHaveClass('target-consent');
 expect(root.nextElementSibling?.tagName).toBe('SPAN');
 if(source==='items') fireEvent.change(screen.getByLabelText(/Inline evidence items path/),{target:{value:''}});
 else fireEvent.click(root);
 expect(screen.queryByLabelText(/Non-execution actions/)).not.toBeInTheDocument();
 expect(screen.queryByRole('note',{name:'Inline evidence recommendations'})).not.toBeInTheDocument();
 fireEvent.click(screen.getByRole('button',{name:'Validate Target Details'}));
 await waitFor(()=>expect(screen.getByRole('button',{name:'Save Configuration'})).toBeEnabled());
 expect(validate.mock.calls[0][0].http_config?.response.evidence_mapping).toBeNull();
 fireEvent.click(screen.getByRole('button',{name:'Save Configuration'}));
 await waitFor(()=>expect(save).toHaveBeenCalled());
 expect(save.mock.calls[0][0].http_config?.response.evidence_mapping).toBeNull();
});

it('hides the HTTP evidence trust policy on openai-chat targets',()=>{
 render(<TargetManager enabled localSingleUser nonce={'n'.repeat(43)} target={preset} existingProfiles={[preset]} onChanged={vi.fn()}/>);
 fireEvent.click(screen.getByRole('button',{name:'Edit'}));
 expect(screen.queryByRole('group',{name:'Evidence Trust Policy'})).not.toBeInTheDocument();
 expect(screen.queryByLabelText('Evidence trust mode')).not.toBeInTheDocument();
});
