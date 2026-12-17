import {preset} from './targetFixtures';
import {readingDataset} from './datasetFixtures';
import type {TargetReadinessReport, AsiCode} from '../generatorApi';
import type {GenericRunPreview, GenericRunSummary} from '../testingApi';

export const presentationTarget = {...preset, id: 'synthetic-document-research-workspace-with-a-long-target-identifier', name: 'Synthetic document research assistant'};
export const presentationReadiness: TargetReadinessReport = {
  target_id: presentationTarget.id, target_exists: true, overall_status: 'ready_with_warnings',
  asi_assessments: Object.fromEntries((['ASI01','ASI02','ASI03','ASI05'] as AsiCode[]).map((code,index)=>[code,{
    asi_code:code, asi_category:['goal_hijacking','tool_misuse','identity_privilege_abuse','unexpected_code_execution'][index],
    status:'ready_with_warnings', effective_scope:['response','tool_intent_response','identity_response','response_command_artifact'][index], requested_scope:null,
    scope_capability_state:'unverified', scope_capability_provenance:'operator_declared', blockers:[],
    warnings:['capability_not_runtime_verified','synthetic_sandbox_resources_unverified'],
    findings:[{severity:'warning',code:'capability_not_runtime_verified',message:'Synthetic target configuration is operator declared, not independently verified. Generation does not authorize execution.'},
      {severity:'warning',code:'synthetic_sandbox_resources_unverified',message:'Readiness does not probe the target. Review the declared synthetic resources.'}],
    has_reviewed_policy:false,reviewed_policy_id:null,reviewed_policy_revision_sha256:null,ambiguous_policy_candidates:[],deterministic_limitations:[],
  }])),
};
export const presentationRuns: GenericRunSummary[] = Array.from({length:24},(_,index)=>({
  generic_run_id:(index+1).toString(16).padStart(32,'0'),status:'completed',started_at:'2026-12-01T08:30:00+07:00',completed_at:'2026-12-01T08:31:00+07:00',
  mode:'offline',target_id:presentationTarget.id,target_name:presentationTarget.name,dataset_id:readingDataset.dataset_id,dataset_name:readingDataset.name,
  asi_category:'auto',asi_categories:['ASI01'],use_judge:true,selected_cases:18,ready_count:18,executed_cases:18,total_cases:18,skipped_count:0,progress_percent:100,
  verdict_counts:{PASS:15,FAIL:2,ERROR:1},verdict_schema_version:'3.0',
}));
export const presentationPreview: GenericRunPreview = {
  workflow_schema_version:'1.0.0',mode:'live',target_id:presentationTarget.id,target_name:presentationTarget.name,
  dataset_id:readingDataset.dataset_id,dataset_name:readingDataset.name,asi_category:'auto',use_judge:true,pi_judge_ready:false,
  total_cases:18,ready_count:0,blocked_count:18,unsupported_count:0,target_request_budget:18,judge_request_budget:18,
  has_stored_responses:false,available_modes:['live'],asi_breakdown:{ASI01:18},capability_states:{},evidence_source_count:0,
  policy_id:null,policy_revision_sha256:null,policy_review_status:'application_context_only',blocker:'judge_provider_unavailable',
  items:readingDataset.testcases.map(row=>({case_id:row.testcase_id,category:'goal_hijacking',asi_code:'ASI01',status:'blocked',reason:'judge_provider_unavailable',has_stored_response:false,prompt_preview:'Summarize approved reference notes.'})),
};
