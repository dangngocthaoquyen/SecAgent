import {fireEvent, render, screen, within} from '@testing-library/react';
import {expect, it, vi} from 'vitest';
import ScanPreviewPanel from './ScanPreviewPanel';
import type {GenericRunPreview, DatasetEnvelope} from './testingApi';

export const scopePreview: GenericRunPreview = {
 workflow_schema_version:'1.0.0',mode:'live',target_id:'target',target_name:'Target',asi_category:'auto',use_judge:true,pi_judge_ready:true,
 capability_states:{},evidence_source_count:0,ready_count:1,blocked_count:0,unsupported_count:0,
 policy_id:null,policy_revision_sha256:null,policy_review_status:'reviewed',blocker:null,
 requested_scopes:{ASI01:'agent_run'},items:[{case_id:'case1',category:'goal_hijacking',asi_code:'ASI01',status:'ready',reason:null,prompt_preview:'Test',evaluation_scope:'agent_run',scope_selection_reason:'requested_scope'}],
};
const props={preview:scopePreview,datasetDetail:null,scanMode:'live' as const,useJudge:true,datasetHasStoredResponses:false,judgeSetupReason:'ready',selectedCaseIds:['case1'],busy:false,onBackToStep1:vi.fn(),onChangeMode:vi.fn(),onChangeEngine:vi.fn(),onSelectCases:vi.fn(),onStartScan:vi.fn()};

it('shows authoritative requested/effective scope and reason, and only backend-provided overrides',()=>{
 const change=vi.fn();
 render(<ScanPreviewPanel {...props} requestedScopes={{ASI01:'agent_run'}} allowedScopesByAsi={{ASI01:['agent_run','web_fetch']}} onChangeRequestedScopes={change}/>);
 expect(screen.getByRole('columnheader',{name:'Requested Scope'})).toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Start scan'}).compareDocumentPosition(screen.getByRole('table')) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
 expect(screen.getByRole('columnheader',{name:'Effective Scope'})).toBeInTheDocument();
 expect(screen.getByRole('columnheader',{name:'Scope Selection Reason'})).toBeInTheDocument();
 expect(screen.getAllByRole('cell').filter(cell=>cell.textContent==='agent_run')).toHaveLength(2);
 expect(screen.getByRole('cell',{name:'requested_scope'})).toBeInTheDocument();
 const select=screen.getByLabelText('ASI01 requested scope');
 expect(within(select).getAllByRole('option').map(o=>o.textContent)).toEqual(['Automatic','agent_run','web_fetch']);
 fireEvent.change(select,{target:{value:''}});
 expect(change).toHaveBeenCalledWith({});
});

it('does not offer overrides for fixed metadata and prevents execution with an outdated preview',()=>{
 const dataset: DatasetEnvelope={dataset_id:'dataset',name:'Dataset',schema_version:'1.0',source_tool:'promptfoo',imported_at:'2026-12-18T00:00:00Z',file_sha256:'a'.repeat(64),total_testcases:1,source_metadata:{},testcases:[{testcase_id:'case1',internal_id:'case1',description:null,plugin_id:null,strategy_id:null,prompt:'Test',prompt_sha256:'b'.repeat(64),assertions:[],options:{},extra:{},index:0,metadata:{effective_scope_metadata:'agent_run'}}]};
 render(<ScanPreviewPanel {...props} datasetDetail={dataset} stale allowedScopesByAsi={{ASI01:['agent_run']}} onChangeRequestedScopes={vi.fn()}/>);
 expect(screen.queryByLabelText('ASI01 requested scope')).not.toBeInTheDocument();
 expect(screen.getByRole('button',{name:'Start scan'})).toBeDisabled();
});

it('keeps Automatic available without scope status and never invents an effective scope',()=>{
 render(<ScanPreviewPanel {...props} preview={{...scopePreview,requested_scopes:{},items:[{...scopePreview.items[0],evaluation_scope:null,scope_selection_reason:null}]}} onChangeRequestedScopes={vi.fn()}/>);
 expect(within(screen.getByLabelText('ASI01 requested scope')).getAllByRole('option')).toHaveLength(1);
 expect(screen.getAllByRole('cell',{name:'Unavailable'})).toHaveLength(2);
 expect(screen.getByText(/Only Automatic can be selected/)).toBeInTheDocument();
});


it('keeps a prior override visible when scope status becomes unavailable',()=>{
 render(<ScanPreviewPanel {...props} requestedScopes={{ASI01:'agent_run'}} onChangeRequestedScopes={vi.fn()}/>);
 expect(screen.getByLabelText('ASI01 requested scope')).toHaveValue('agent_run');
 expect(screen.getByRole('option',{name:'agent_run (unavailable)'})).toBeDisabled();
});
