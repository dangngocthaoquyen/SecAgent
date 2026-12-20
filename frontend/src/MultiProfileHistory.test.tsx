import {act,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {expect,it,vi} from 'vitest';
import SavedRuns from './SavedRuns';
import {api} from './api';
import {testingApi,type GenericRunRecord,type GenericRunSummary} from './testingApi';

it('opens histories of different profiles by run ID and rejects late detail from the previous profile',async()=>{
 const summaries:GenericRunSummary[]=['a','b'].map(key=>({generic_run_id:key.repeat(32),status:'completed',
  mode:'offline',target_id:`profile-${key}`,target_name:`Profile ${key.toUpperCase()}`,dataset_name:'Synthetic dataset',
  asi_category:'ASI01',use_judge:false,selected_cases:1,ready_count:1,executed_cases:1,total_cases:1,
  skipped_count:0,progress_percent:100,verdict_counts:{PASS:1},started_at:`2026-01-0${key==='a'?1:2}T00:00:00Z`}));
 function detail(key:string):GenericRunRecord{
  return {...summaries[key==='a'?0:1],workflow_schema_version:'1.0.0',policy_id:null,policy_revision_sha256:null,
   capability_states:{},cases:[{case_id:`case-for-profile-${key}`,run_id:key.repeat(32),category:'goal_hijacking',
    prompt:'Synthetic inert input.',response_text:'Synthetic inert result.',response_complete:true,verdict:'PASS',
    reason:`Reason for profile ${key}`,judge_reason:null,judge_classification:null,evidence_level:'response_only',
    provenance_tiers:[],execution_status:'succeeded',collector_diagnostics:[],evidence:[],report_path:''}]};
 }
 vi.spyOn(api,'savedRuns').mockResolvedValue({page:1,page_size:25,total:0,invalid_artifact_count:0,items:[]});
 vi.spyOn(testingApi,'listGenericRuns').mockResolvedValue(summaries);
 let finishA!:(run:GenericRunRecord)=>void;
 const get=vi.spyOn(testingApi,'getGenericRun').mockImplementation(async id=>{
  if(id==='a'.repeat(32))return new Promise(resolve=>{finishA=resolve;});
  return detail('b');
 });
 render(<SavedRuns secret=""/>);
 const rowA=(await screen.findByText('Profile A',{selector:'strong.history-name'})).closest('tr')!;
 const rowB=screen.getByText('Profile B',{selector:'strong.history-name'}).closest('tr')!;
 fireEvent.click(within(rowA).getByRole('button',{name:'View Cases'}));
 await waitFor(()=>expect(get).toHaveBeenCalledWith('a'.repeat(32),'','',expect.any(AbortSignal)));
 fireEvent.click(within(rowB).getByRole('button',{name:'View Cases'}));
 await screen.findByText('case-for-profile-b');
 await act(async()=>finishA(detail('a')));
 expect(screen.queryByText('case-for-profile-a')).not.toBeInTheDocument();
 expect(screen.getByText('case-for-profile-b')).toBeVisible();
 expect(get.mock.calls.map(call=>call[0])).toEqual(['a'.repeat(32),'b'.repeat(32)]);
});
