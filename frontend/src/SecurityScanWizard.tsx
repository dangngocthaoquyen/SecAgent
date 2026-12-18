import {useCallback,useEffect,useMemo,useRef,useState,type ChangeEvent} from 'react';
import GenerateAndRunPrepPanel from './GenerateAndRunPrepPanel';
import ScanPreviewPanel from './ScanPreviewPanel';
import ScanResumePanel from './ScanResumePanel';
import ProviderCredentialPanel from './ProviderCredentialPanel';
import InfoHint from './InfoHint';
import StatusIcon from './StatusIcon';
import {
 BudgetUsage,
 CurrentTestcase,
 ExecutionCounters,
 ProgressMetadata,
 ScanProgressBar,
 TechnicalDiagnosticsNotice,
 TestcaseStatusList,
} from './ScanProgressComponents';
import ScanResultsView from './ScanResultsView';
import {
 allowedScopesFromStatus,
 type AllowedScopesByAsi,
 buildReadinessFingerprint,
 clearActiveWorkflowId,
 createDefaultGeneratorConfig,
 extractActiveCounts,
 generatorApi,
 GeneratorApiError,
 LIVE_GENERATE_AND_RUN_STAGES,
 loadActiveWorkflowId,
 readFreshCachedReadiness,
 saveActiveWorkflowId,
 writeCachedReadiness,
 type ActiveTargetReservation,
 type CachedReadinessEntry,
 type GenerateAndRunSnapshot,
 type GeneratorConfigState,
 type GeneratorJudgeStatus,
 type GeneratorProviderStatus,
 type NewScanDraftState,
 type StageStatus,
 type TargetReadinessReport,
} from './generatorApi';
import { resolveUnifiedDisplay } from './scanLineage';
import { formatTargetProtocolLabel } from './scanFormatters';
import {
 clearPendingScanSubmission,
 consumeScanHandoff,
 getEphemeralOperatorSecret,
 getTargetBindingRevisions,
 loadPendingScanSubmission,
 savePendingScanSubmission,
 setEphemeralOperatorSecret,
 subscribeTargetBindingRevisions,
 testingApi,
 type DatasetEnvelope,
 type DatasetSummary,
 type GenericCaseStatus,
 type GenericResumePreview,
 type GenericRunPreview,
 type GenericRunRecord,
 type GenericRunSummary,
 type PendingScanSubmission,
 type TargetPreset,
} from './testingApi';

type ScanStep = 1 | 2 | 3;
type TestSource = 'ai_generate' | 'existing_dataset' | 'import_dataset';

const TERMINAL_RUN_STATUSES=new Set(['completed','failed','interrupted','cancelled']);
const TERMINAL_WORKFLOW_STATUSES=new Set(['completed','failed','blocked','partial_stopped','interrupted','cancelled']);
const WORKFLOW_ID_RE=/^gnr-[a-f0-9]{32}$/;

function stageChipColor(status:StageStatus):string{
 if(status==='completed')return 'var(--ok, #0f766e)';
 if(status==='running')return 'var(--teal, #0d9488)';
 if(status==='failed'||status==='blocked')return 'var(--fail, #b91c1c)';
 return 'var(--muted, #64748b)';
}

function randomHex32():string{
 const bytes=new Uint8Array(16);
 if(typeof crypto!=='undefined'&&crypto.getRandomValues){
  crypto.getRandomValues(bytes);
 }else{
  for(let i=0;i<16;i++)bytes[i]=Math.floor(Math.random()*256);
 }
 return Array.from(bytes,b=>b.toString(16).padStart(2,'0')).join('');
}

export default function SecurityScanWizard({
 initialRunId,
 initialWorkflowId,
 initialTargetId,
 initialDatasetId,
 initialSource,
 draft,
 onDraftChange,
 onSelectTarget,
 onScanActivity,
 onReportPresentationChange,
 maxPollRetries=5,
}:{
 initialRunId?:string;
 initialWorkflowId?:string;
 initialTargetId?:string;
 initialDatasetId?:string;
 initialSource?:TestSource;
 draft?:NewScanDraftState|null;
 onDraftChange?:(next:NewScanDraftState)=>void;
 onSelectTarget?:(targetId:string)=>void;
 onScanActivity?:()=>void;
 onReportPresentationChange?:(context:{runId:string;historical:boolean}|null)=>void;
 maxPollRetries?:number;
}={}){
 const [step,setStep]=useState<ScanStep>(initialRunId||initialWorkflowId?3:1);
 const [testSource,setTestSource]=useState<TestSource>(
  initialSource??(initialDatasetId?'existing_dataset':(draft?.testSource??'ai_generate')),
 );
 const [nonce,setNonce]=useState('');
 const [credEpoch,setCredEpoch]=useState(0);
 const [healthLoaded,setHealthLoaded]=useState(false);
 const [credPanelOpen,setCredPanelOpen]=useState(false);
 const credPanelTouchedRef=useRef(false);
 const [secret,setSecret]=useState(()=>getEphemeralOperatorSecret());
 const [unlocked,setUnlocked]=useState(()=>Boolean(getEphemeralOperatorSecret()));
 const [localSingleUser,setLocalSingleUser]=useState(true);
 const [piJudgeReady,setPiJudgeReady]=useState(false);
 const [judgeSetupReason,setJudgeSetupReason]=useState('judge_configuration_missing');

 const [targets,setTargets]=useState<TargetPreset[]>([]);
 const [datasets,setDatasets]=useState<DatasetSummary[]>([]);
 const [savedRuns,setSavedRuns]=useState<GenericRunSummary[]>([]);
 const [activeWorkflows,setActiveWorkflows]=useState<GenerateAndRunSnapshot[]>([]);
 const [activeReservations,setActiveReservations]=useState<ActiveTargetReservation[]>([]);
 const [selectedTargetId,setSelectedTargetId]=useState(initialTargetId||draft?.genConfig.targetId||'');
 const [selectedDatasetId,setSelectedDatasetId]=useState(initialDatasetId||draft?.selectedDatasetId||'');
 const [datasetDetail,setDatasetDetail]=useState<DatasetEnvelope|null>(null);
 const [datasetLoading,setDatasetLoading]=useState(false);
 const [datasetRequestedScopes,setDatasetRequestedScopes]=useState<Record<string,string>>({});
 const [allowedScopesByAsi,setAllowedScopesByAsi]=useState<AllowedScopesByAsi>({});
 useEffect(()=>{setDatasetRequestedScopes({});},[selectedDatasetId,selectedTargetId]);
 const [pendingTestcaseIds,setPendingTestcaseIds]=useState<string[]|null>(null);

 // Source #1 (AI Generate) state
 const [genConfig,setGenConfig]=useState<GeneratorConfigState>(()=>
  draft?.genConfig
   ?{...draft.genConfig,targetId:initialTargetId||draft.genConfig.targetId}
   :createDefaultGeneratorConfig(initialTargetId||''),
 );
 const [genProviderStatus,setGenProviderStatus]=useState<GeneratorProviderStatus|null>(null);
 const [genJudgeStatus,setGenJudgeStatus]=useState<GeneratorJudgeStatus|null>(null);
 const [genAndRunAvailable,setGenAndRunAvailable]=useState(false);
 const [genProviderError,setGenProviderError]=useState('');
 const [genReadiness,setGenReadiness]=useState<TargetReadinessReport|null>(null);
 const [genReadinessLoading,setGenReadinessLoading]=useState(false);
 const [genReadinessError,setGenReadinessError]=useState('');
 const genReadinessSeqRef=useRef(0);
 const [genBindingVersion,setGenBindingVersion]=useState(0);
 const genReadinessAbortRef=useRef<AbortController|null>(null);
 const genReadinessDebounceRef=useRef<ReturnType<typeof setTimeout>|null>(null);
 const genReadinessCacheRef=useRef<Map<string,CachedReadinessEntry>>(new Map());
 const selectedGenTarget=targets.find(t=>t.id===genConfig.targetId)??null;
 const genBindingRevisions=getTargetBindingRevisions(genConfig.targetId);
 const genReadinessKey=useMemo(
  ()=>buildReadinessFingerprint(genConfig,selectedGenTarget,genBindingRevisions),
  // genBindingVersion invalidates cached readiness on client-tracked context/policy changes
  // eslint-disable-next-line react-hooks/exhaustive-deps
  [genConfig,selectedGenTarget,genBindingRevisions,genBindingVersion],
 );
 const genReadinessKeyRef=useRef(genReadinessKey);
 genReadinessKeyRef.current=genReadinessKey;

 const cancelPendingGenReadiness=useCallback(()=>{
  if(genReadinessDebounceRef.current){
   clearTimeout(genReadinessDebounceRef.current);
   genReadinessDebounceRef.current=null;
  }
  genReadinessAbortRef.current?.abort();
  genReadinessAbortRef.current=null;
  genReadinessSeqRef.current+=1;
 },[]);

 useEffect(()=>{
  return subscribeTargetBindingRevisions(changedTargetId=>{
   if(!genConfig.targetId||changedTargetId!==genConfig.targetId)return;
   for(const [k,entry] of genReadinessCacheRef.current.entries()){
    if(entry.report.target_id===changedTargetId){
     genReadinessCacheRef.current.delete(k);
    }
   }
   setGenBindingVersion(v=>v+1);
  });
 },[genConfig.targetId]);

 // Source #3 (Inline Import Testcases) state
 const [importFile,setImportFile]=useState<File|null>(null);
 const [importPreview,setImportPreview]=useState<DatasetEnvelope|null>(null);
 const [importBusy,setImportBusy]=useState(false);
 const [importError,setImportError]=useState('');
 const [importNotice,setImportNotice]=useState('');
 const importInputRef=useRef<HTMLInputElement|null>(null);

 // Unified Workflow Progress state (Generate & Run -> Shared ScanProgressComponents -> ScanResultsView)
 const [activeWorkflowId,setActiveWorkflowId]=useState<string>(initialWorkflowId||'');
 const [workflowSnapshot,setWorkflowSnapshot]=useState<GenerateAndRunSnapshot|null>(null);
 const [rerunBusy,setRerunBusy]=useState(false);
 const prevInitialWorkflowId=useRef<string|undefined>(initialWorkflowId);

 const [scanMode,setScanMode]=useState<'live'|'offline'>(draft?.scanMode??'live');
 const [scanModeExplicit,setScanModeExplicit]=useState<boolean>(()=>Boolean(draft&&(draft.scanModeExplicit??true)));
 const [scanModeDatasetId,setScanModeDatasetId]=useState<string>(()=>draft?.scanModeDatasetId??draft?.selectedDatasetId??'');
 const [scanModeNotice,setScanModeNotice]=useState('');
 const [useJudge,setUseJudge]=useState<boolean>(true);
 const [useJudgeExplicit,setUseJudgeExplicit]=useState<boolean>(true);
 const [genEvalMode,setGenEvalMode]=useState<'rule_only'|'hybrid'|undefined>('hybrid');
 const [genEvalModeExplicit,setGenEvalModeExplicit]=useState<boolean>(true);
 const scanModeRef=useRef(scanMode);
 scanModeRef.current=scanMode;
 const scanModeExplicitRef=useRef(scanModeExplicit);
 scanModeExplicitRef.current=scanModeExplicit;
 const scanModeDatasetIdRef=useRef(scanModeDatasetId);
 scanModeDatasetIdRef.current=scanModeDatasetId;
 const useJudgeExplicitRef=useRef(useJudgeExplicit);
 useJudgeExplicitRef.current=useJudgeExplicit;
 const selectedDatasetIdRef=useRef(selectedDatasetId);
 selectedDatasetIdRef.current=selectedDatasetId;
 const pendingTestcaseIdsRef=useRef(pendingTestcaseIds);
 pendingTestcaseIdsRef.current=pendingTestcaseIds;
 const datasetDetailRef=useRef(datasetDetail);
 datasetDetailRef.current=datasetDetail;
 const datasetLoadSeqRef=useRef(0);
 const [selectedCaseIds,setSelectedCaseIds]=useState<string[]>([]);
 const [preview,setPreview]=useState<GenericRunPreview|null>(null);
  const [previewStale,setPreviewStale]=useState(false);
 const [submissionId,setSubmissionId]=useState<string>('');
 const [pendingSubmission,setPendingSubmission]=useState<PendingScanSubmission|null>(null);
 const [verifyingSubmission,setVerifyingSubmission]=useState(false);
 const [submissionVerifyNote,setSubmissionVerifyNote]=useState('');
 const [activeRunId,setActiveRunId]=useState<string>(initialRunId||'');
 const [runRecord,setRunRecord]=useState<GenericRunRecord|null>(null);
 const [recoverIdInput,setRecoverIdInput]=useState<string>('');

 const [resumeOpen,setResumeOpen]=useState(false);
 const [resumePreview,setResumePreview]=useState<GenericResumePreview|null>(null);
 const [resumePreviewStale,setResumePreviewStale]=useState(false);
 const [resumeLoading,setResumeLoading]=useState(false);
 const [resumeStarting,setResumeStarting]=useState(false);
 const [resumeError,setResumeError]=useState('');
 const [selectedUncertainIds,setSelectedUncertainIds]=useState<string[]>([]);
 const [resumeSubmissionId,setResumeSubmissionId]=useState('');
 const resumePreviewSeqRef=useRef(0);

 const [busy,setBusy]=useState(false);
 const [stoppingRun,setStoppingRun]=useState(false);
 const stopInFlightRef=useRef(false);
 const [error,setError]=useState('');
 const [pollConnectionLost,setPollConnectionLost]=useState(false);
 const [pollStopped,setPollStopped]=useState(false);
 const [pollEpoch,setPollEpoch]=useState(0);
  const [lastRunPollAt,setLastRunPollAt]=useState<string|null>(null);
 const pollingBusy=useRef(false);
 const pollFailureCount=useRef(0);
 const prevInitialRunId=useRef<string|undefined>(initialRunId);
 const busyRef=useRef(false);
 const pendingSubmissionRef=useRef<PendingScanSubmission|null>(null);

 function updateBusy(next:boolean){
  busyRef.current=next;
  setBusy(next);
 }

 function updatePendingSubmission(next:PendingScanSubmission|null){
  pendingSubmissionRef.current=next;
  setPendingSubmission(next);
 }

 function isActionLocked():boolean{
  return busy||busyRef.current||Boolean(pendingSubmission)||Boolean(pendingSubmissionRef.current);
 }

 useEffect(()=>{
  const handoff=consumeScanHandoff();
  if(handoff){
   if(handoff.dataset_id){
    setSelectedDatasetId(handoff.dataset_id);
    selectedDatasetIdRef.current=handoff.dataset_id;
    setScanModeExplicit(false);
    setScanModeDatasetId('');
    setScanModeNotice('');
    scanModeExplicitRef.current=false;
    scanModeDatasetIdRef.current='';
   }
   if(handoff.target_id)setSelectedTargetId(handoff.target_id);
   if(handoff.source){
    setTestSource(handoff.source);
   }else if(handoff.dataset_id){
    setTestSource('existing_dataset');
   }
   if(Array.isArray(handoff.testcase_ids)&&handoff.testcase_ids.length>0){
    setPendingTestcaseIds(handoff.testcase_ids);
    pendingTestcaseIdsRef.current=handoff.testcase_ids;
   }
  }
  const pendingSub=loadPendingScanSubmission();
  if(pendingSub){
   updatePendingSubmission(pendingSub);
   setSubmissionId(pendingSub.submission_id);
   if(pendingSub.target_id)setSelectedTargetId(pendingSub.target_id);
   if(pendingSub.dataset_id){
    setSelectedDatasetId(pendingSub.dataset_id);
    selectedDatasetIdRef.current=pendingSub.dataset_id;
    if(!handoff?.source&&!initialSource&&!draft?.testSource){
     setTestSource('existing_dataset');
    }
   }
   setScanMode(pendingSub.mode);
   setScanModeExplicit(true);
   setScanModeDatasetId(pendingSub.dataset_id||'');
   scanModeRef.current=pendingSub.mode;
   scanModeExplicitRef.current=true;
   scanModeDatasetIdRef.current=pendingSub.dataset_id||'';
   setUseJudge(pendingSub.use_judge);
   setUseJudgeExplicit(true);
   useJudgeExplicitRef.current=true;
  }
  if(!initialRunId&&!initialWorkflowId){
   try{
    const persistedRun=sessionStorage.getItem('secagent_active_generic_run_id');
    if(persistedRun&&/^[a-f0-9]{32}$/.test(persistedRun)){
     setActiveRunId(persistedRun);
     setStep(3);
     return;
    }
    const persistedWf=loadActiveWorkflowId();
    if(persistedWf&&WORKFLOW_ID_RE.test(persistedWf)){
     setActiveWorkflowId(persistedWf);
     setStep(3);
     return;
    }
   }catch{}
  }
 },[initialRunId,initialWorkflowId]);

 useEffect(()=>{
  if(initialSource){
   setTestSource(initialSource);
  }
 },[initialSource]);

 useEffect(()=>{
  if(initialWorkflowId&&WORKFLOW_ID_RE.test(initialWorkflowId)){
   setActiveWorkflowId(initialWorkflowId);
   setStep(3);
  }else if(prevInitialWorkflowId.current&&!initialWorkflowId&&!initialRunId){
   resetToNewScan();
  }
  prevInitialWorkflowId.current=initialWorkflowId;
 },[initialWorkflowId,initialRunId]);

 useEffect(()=>{
  if(initialRunId&&/^[a-f0-9]{32}$/.test(initialRunId)){
   setActiveRunId(initialRunId);
   setStep(3);
  }else if(prevInitialRunId.current&&!initialRunId&&!initialWorkflowId){
   resetToNewScan();
  }
  prevInitialRunId.current=initialRunId;
 },[initialRunId,initialWorkflowId]);

 useEffect(()=>{
  const ctrl=new AbortController();
  Promise.all([testingApi.health(ctrl.signal),testingApi.targets(ctrl.signal)])
   .then(([h,t])=>{
    if(ctrl.signal.aborted)return;
    setNonce(h.nonce);
    setLocalSingleUser(h.localSingleUser);
    setJudgeSetupReason(h.judgeSetupReason);
    // Authoritative Generic Scan Judge readiness: strictly from piJudgeReady and judgeSetupReason.
    // Only apply default evaluation engine if operator has not already selected a restored/explicit preference.
    const judgeReady=h.piJudgeReady===true&&h.judgeSetupReason!=='credential_missing';
    setPiJudgeReady(judgeReady);
    setHealthLoaded(true);
    // Judge-centric Evaluation: always keep useJudge=true (retired standalone rule_only).
    setUseJudge(true);
    setTargets(t.targets);
    setSelectedTargetId(curr=>curr&&t.targets.some(x=>x.id===curr)?curr:(t.targets[0]?.id??''));
   })
   .catch(e=>{if(!ctrl.signal.aborted)setError(e instanceof Error?e.message:'Failed to load targets.');});
  return ()=>ctrl.abort();
 },[credEpoch]);

 useEffect(()=>{
  if(!healthLoaded||credPanelTouchedRef.current)return;
  setCredPanelOpen(!piJudgeReady||genProviderStatus?.ready===false);
 },[healthLoaded,piJudgeReady,genProviderStatus?.ready]);

 const rerunBusyRef=useRef(false);
 const resumeStartingRef=useRef(false);
 const importBusyRef=useRef(false);

 useEffect(()=>{
  if(!nonce||!(localSingleUser||unlocked))return;
  const ctrl=new AbortController();
  testingApi.listDatasets(secret,nonce,ctrl.signal)
   .then(rows=>{
    if(ctrl.signal.aborted)return;
    setDatasets(rows);
    setSelectedDatasetId(curr=>curr&&rows.some(r=>r.dataset_id===curr)?curr:(rows[0]?.dataset_id??''));
   })
   .catch(()=>{});
  testingApi.listGenericRuns(secret,nonce,ctrl.signal)
   .then(runs=>{if(!ctrl.signal.aborted)setSavedRuns(runs);})
   .catch(()=>{});
  if(typeof generatorApi.listGenerateAndRunWorkflows==='function'){
   generatorApi.listGenerateAndRunWorkflows(nonce,secret,ctrl.signal)
    .then(res=>{
     if(ctrl.signal.aborted)return;
     setActiveWorkflows(res.workflows??[]);
     setActiveReservations(res.active_reservations??[]);
    })
    .catch(()=>{});
  }
  return ()=>ctrl.abort();
 },[nonce,localSingleUser,unlocked,secret]);

 // Sync top Target Agent selection into AI Generator config
 useEffect(()=>{
  if(!selectedTargetId||selectedTargetId==='generic-stored-target')return;
  setGenConfig(prev=>prev.targetId===selectedTargetId?prev:{...prev,targetId:selectedTargetId,approvedFixtureId:'',requestedScopes:{},policyIdsByAsi:{}});
 },[selectedTargetId]);

 // Invalidate stale AI readiness when config, target capabilities/fixtures, context, or policy bindings change
 useEffect(()=>{
  cancelPendingGenReadiness();
  setGenReadiness(null);
  setGenReadinessError('');
  setGenReadinessLoading(false);
  return ()=>{cancelPendingGenReadiness();};
 },[genReadinessKey,cancelPendingGenReadiness]);

 // Status supplies backend scope options for every source; this does not generate testcases.
 useEffect(()=>{
  if(!nonce||!(localSingleUser||unlocked))return;
  const ctrl=new AbortController();
  setGenProviderError('');
  generatorApi.getStatus(nonce,secret,ctrl.signal)
   .then(res=>{
    if(ctrl.signal.aborted)return;
    setAllowedScopesByAsi(allowedScopesFromStatus(res));
    setGenProviderStatus(res.provider);
    setGenJudgeStatus(res.judge??null);
    setGenAndRunAvailable(res.generate_and_run_available===true);
   })
   .catch(err=>{
    if(ctrl.signal.aborted)return;
    setAllowedScopesByAsi({});
    setGenAndRunAvailable(false);
    setGenJudgeStatus(null);
    setGenProviderError(
     err instanceof GeneratorApiError
      ?`${err.code}: ${err.message}`
      :err instanceof Error
       ?err.message
       :'Generator status unavailable.',
    );
   });
  return ()=>ctrl.abort();
 },[testSource,nonce,secret,localSingleUser,unlocked,credEpoch]);

 // Poll active Generate & Run workflow (#scan/wf/<workflowId>) and seamlessly bind run_id into shared ScanProgressComponents!
 useEffect(()=>{
  if(!activeWorkflowId||!WORKFLOW_ID_RE.test(activeWorkflowId)||!nonce||!(localSingleUser||unlocked))return;
  if(workflowSnapshot&&workflowSnapshot.workflow_id===activeWorkflowId&&TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status))return;
  let timer:ReturnType<typeof setTimeout>|undefined;
  let cancelled=false;
  let wfPollFailures=0;
  let activeCtrl:AbortController|null=null;

  async function refreshWorkflow(){
   if(cancelled)return;
   activeCtrl?.abort();
   const ctrl=new AbortController();
   activeCtrl=ctrl;
   try{
    const wf=await generatorApi.getGenerateAndRunStatus(activeWorkflowId,nonce,secret,ctrl.signal);
    if(cancelled||ctrl.signal.aborted)return;
    wfPollFailures=0;
    setPollConnectionLost(false);
    setPollStopped(false);
    setWorkflowSnapshot(wf);
    setStep(3);
    setError('');
    if(wf.run_id&&/^[a-f0-9]{32}$/.test(wf.run_id)){
     setActiveRunId(curr=>curr===wf.run_id?curr:wf.run_id!);
    }
    if(TERMINAL_WORKFLOW_STATUSES.has(wf.status)){
     onScanActivity?.();
     clearActiveWorkflowId();
     setStoppingRun(false);
     stopInFlightRef.current=false;
     testingApi.listDatasets(secret,nonce).then(setDatasets).catch(()=>{});
     testingApi.listGenericRuns(secret,nonce).then(setSavedRuns).catch(()=>{});
     if(typeof generatorApi.listGenerateAndRunWorkflows==='function'){
      generatorApi.listGenerateAndRunWorkflows(nonce,secret)
       .then(res=>{setActiveWorkflows(res.workflows??[]);setActiveReservations(res.active_reservations??[]);})
       .catch(()=>{});
     }
    }else{
     timer=setTimeout(refreshWorkflow,450);
    }
   }catch(e){
    if(!cancelled&&!ctrl.signal.aborted){
     wfPollFailures+=1;
     if(wfPollFailures<=maxPollRetries){
      setPollConnectionLost(true);
      setPollStopped(false);
      const backoffMs=Math.min(2000,200*wfPollFailures);
      timer=setTimeout(refreshWorkflow,backoffMs);
     }else{
      setPollConnectionLost(false);
      setPollStopped(true);
      setStoppingRun(false);
      stopInFlightRef.current=false;
      setError(e instanceof Error?e.message:`Failed to load Generate & Run workflow ${activeWorkflowId}.`);
     }
    }
   }
  }

  void refreshWorkflow();
  return ()=>{
   cancelled=true;
   activeCtrl?.abort();
   if(timer)clearTimeout(timer);
  };
 },[activeWorkflowId,nonce,secret,localSingleUser,unlocked,pollEpoch,maxPollRetries]);

 const runGenReadinessCheck=useCallback((bypassCache:boolean)=>{
  if(!genConfig.targetId||!nonce)return;
  const requestedTargetId=genConfig.targetId;
  const keyAtRequest=genReadinessKey;
  if(!bypassCache){
   const cached=readFreshCachedReadiness(genReadinessCacheRef.current,keyAtRequest,requestedTargetId);
   if(cached){
    cancelPendingGenReadiness();
    setGenReadiness(cached);
    setGenReadinessError('');
    setGenReadinessLoading(false);
    return;
   }
  }
  cancelPendingGenReadiness();
  const ctrl=new AbortController();
  genReadinessAbortRef.current=ctrl;
  const seq=genReadinessSeqRef.current;
  const {selectedList}=extractActiveCounts(genConfig);
  setGenReadinessLoading(true);
  setGenReadinessError('');
  generatorApi.checkReadiness({
   target_id:requestedTargetId,
   selected_asi:selectedList.length>0?selectedList:undefined,
   requested_scopes:Object.keys(genConfig.requestedScopes).length>0?genConfig.requestedScopes:undefined,
   policy_ids_by_asi:Object.keys(genConfig.policyIdsByAsi).length>0?genConfig.policyIdsByAsi:undefined,
   ...(genConfig.scenarioId?{scenario_id:genConfig.scenarioId}:{}),
   ...(genConfig.approvedFixtureId?{approved_fixture_id:genConfig.approvedFixtureId}:{}),
  },nonce,secret,ctrl.signal)
   .then(report=>{
    if(ctrl.signal.aborted||genReadinessSeqRef.current!==seq||genReadinessKeyRef.current!==keyAtRequest||report.target_id!==requestedTargetId)return;
    writeCachedReadiness(genReadinessCacheRef.current,keyAtRequest,report);
    setGenReadiness(report);
   })
   .catch(err=>{
    if(ctrl.signal.aborted||genReadinessSeqRef.current!==seq||genReadinessKeyRef.current!==keyAtRequest)return;
    setGenReadiness(null);
    setGenReadinessError(
     err instanceof GeneratorApiError
      ?`${err.code}: ${err.message}`
      :err instanceof Error
       ?err.message
       :'Failed to check context readiness.',
    );
   })
   .finally(()=>{
    if(genReadinessSeqRef.current===seq)setGenReadinessLoading(false);
   });
 },[genConfig,nonce,secret,genReadinessKey,cancelPendingGenReadiness]);

 const handleCheckGenReadiness=useCallback(()=>{
  runGenReadinessCheck(true);
 },[runGenReadinessCheck]);

 // Phase 3: Passive debounced automatic readiness check on AI Generate changes (zero target/LLM calls).
 useEffect(()=>{
  if(testSource!=='ai_generate'||!nonce||!(localSingleUser||unlocked)||!genConfig.targetId)return;
  const {selectedList}=extractActiveCounts(genConfig);
  if(selectedList.length===0){
   cancelPendingGenReadiness();
   setGenReadiness(null);
   setGenReadinessError('');
   setGenReadinessLoading(false);
   return;
  }
  const cached=readFreshCachedReadiness(genReadinessCacheRef.current,genReadinessKey,genConfig.targetId);
  if(cached){
   cancelPendingGenReadiness();
   setGenReadiness(cached);
   setGenReadinessError('');
   setGenReadinessLoading(false);
   return;
  }
  cancelPendingGenReadiness();
  const timer=setTimeout(()=>{
   genReadinessDebounceRef.current=null;
   runGenReadinessCheck(false);
  },250);
  genReadinessDebounceRef.current=timer;
  return ()=>{
   clearTimeout(timer);
   if(genReadinessDebounceRef.current===timer){
    genReadinessDebounceRef.current=null;
   }
  };
 },[testSource,nonce,localSingleUser,unlocked,genConfig,genReadinessKey,runGenReadinessCheck,cancelPendingGenReadiness]);

 // Phase 3: Persist non-sensitive New Scan draft configuration in parent memory across navigation (no secrets/approvals).
 useEffect(()=>{
  if(!onDraftChange)return;
  onDraftChange({
   testSource,
   selectedDatasetId,
   genConfig,
   scanMode,
   useJudge,
   scanModeExplicit,
   scanModeDatasetId,
   useJudgeExplicit,
   genEvaluationMode:genEvalMode,
   genEvaluationModeExplicit:genEvalModeExplicit,
  });
 },[
  onDraftChange,
  testSource,
  selectedDatasetId,
  genConfig,
  scanMode,
  useJudge,
  scanModeExplicit,
  scanModeDatasetId,
  useJudgeExplicit,
  genEvalMode,
  genEvalModeExplicit,
 ]);

 useEffect(()=>{
  if(!nonce||!(localSingleUser||unlocked)||!selectedDatasetId){
   datasetLoadSeqRef.current+=1;
   datasetDetailRef.current=null;
   setDatasetDetail(null);
   setDatasetLoading(false);
   setSelectedCaseIds([]);
   return;
  }
  let cancelled=false;
  const seq=++datasetLoadSeqRef.current;
  const requestedDatasetId=selectedDatasetId;
  if(datasetDetailRef.current?.dataset_id!==requestedDatasetId){
   datasetDetailRef.current=null;
   setDatasetDetail(null);
   setSelectedCaseIds([]);
   setPreview(null);
   setPreviewStale(false);
  }
  setDatasetLoading(true);
  testingApi.getDataset(requestedDatasetId,secret,nonce)
   .then(env=>{
    if(
     cancelled||
     datasetLoadSeqRef.current!==seq||
     selectedDatasetIdRef.current!==requestedDatasetId||
     env.dataset_id!==requestedDatasetId
    ){
     return;
    }
    datasetDetailRef.current=env;
    setDatasetDetail(env);
    setDatasetLoading(false);
    const allIds=env.testcases.map(tc=>tc.testcase_id);
    const pendingIds=pendingTestcaseIdsRef.current;
    if(pendingIds&&pendingIds.length>0){
     const validSubset=allIds.filter(id=>pendingIds.includes(id));
     setSelectedCaseIds(validSubset.length>0?validSubset:allIds);
     setPendingTestcaseIds(null);
     pendingTestcaseIdsRef.current=null;
    }else{
     setSelectedCaseIds(allIds);
    }
    const hasStored=env.has_stored_responses===true||
     env.source_metadata?.has_stored_responses===true||
     env.testcases.some(tc=>typeof (tc.extra?.stored_response??tc.extra?.response_text)==='string');
    const hasExplicitModeForDataset=
     scanModeExplicitRef.current&&
     (!scanModeDatasetIdRef.current||scanModeDatasetIdRef.current===requestedDatasetId);
    if(hasExplicitModeForDataset){
     if(scanModeRef.current==='offline'&&!hasStored){
      setScanMode('live');
      setScanModeExplicit(false);
      setScanModeDatasetId(requestedDatasetId);
      scanModeRef.current='live';
      scanModeExplicitRef.current=false;
      scanModeDatasetIdRef.current=requestedDatasetId;
      setScanModeNotice(
       `Offline evaluation is unavailable because dataset "${env.name}" contains no stored target responses; switched to Live mode.`,
      );
     }else{
      setScanModeDatasetId(requestedDatasetId);
      scanModeDatasetIdRef.current=requestedDatasetId;
      setScanModeNotice('');
     }
    }else{
     const nextDefault=hasStored?'offline':'live';
     setScanMode(nextDefault);
     setScanModeExplicit(false);
     setScanModeDatasetId(requestedDatasetId);
     scanModeRef.current=nextDefault;
     scanModeExplicitRef.current=false;
     scanModeDatasetIdRef.current=requestedDatasetId;
     setScanModeNotice('');
    }
   })
   .catch(e=>{
    if(!cancelled&&datasetLoadSeqRef.current===seq&&selectedDatasetIdRef.current===requestedDatasetId){
     datasetDetailRef.current=null;
     setDatasetDetail(null);
     setSelectedCaseIds([]);
     setDatasetLoading(false);
     setError(e instanceof Error?e.message:'Failed to load dataset details.');
    }
   });
  return ()=>{
   cancelled=true;
   datasetLoadSeqRef.current+=1;
  };
 },[selectedDatasetId,nonce,localSingleUser,unlocked,secret]);

 // Automatically query exact pending submission_id on reload without sending a new POST Start
 useEffect(()=>{
  if(!pendingSubmission||activeRunId||busy||!nonce||!(localSingleUser||unlocked))return;
  let cancelled=false;
  async function checkPending(){
   setVerifyingSubmission(true);
   setSubmissionVerifyNote('');
   try{
    const recovered=await testingApi.getGenericRunBySubmission(pendingSubmission!.submission_id,secret,nonce);
    if(cancelled)return;
    clearPendingScanSubmission();
    updatePendingSubmission(null);
    setRunRecord(recovered);
    setActiveRunId(recovered.generic_run_id);
    const rst=recovered.status??'completed';
    if(!TERMINAL_RUN_STATUSES.has(rst)){
     try{sessionStorage.setItem('secagent_active_generic_run_id',recovered.generic_run_id);}catch{}
    }
    try{
     location.hash=`#scan/${recovered.generic_run_id}`;
     window.history.replaceState(null,'',`#scan/${recovered.generic_run_id}`);
    }catch{}
    setStep(3);
    setError('');
   }catch(e){
    if(cancelled)return;
    const msg=e instanceof Error?e.message:'';
    setSubmissionVerifyNote(
     msg.includes('generic_submission_in_progress')
      ?'Backend is still initializing this submission. Click Verify Submission Status to check again without resending payloads.'
      :'No completed Run record was returned yet for this submission ID. Do not assume the scan was not executed if the browser disconnected during startup; verify again or inspect Backend logs before starting a new scan.',
    );
   }finally{
    if(!cancelled)setVerifyingSubmission(false);
   }
  }
  void checkPending();
  return ()=>{cancelled=true;};
 },[pendingSubmission,activeRunId,nonce,localSingleUser,unlocked,secret]);

 // Poll or load activeRunId from backend
 useEffect(()=>{
  if(!activeRunId||!/^[a-f0-9]{32}$/.test(activeRunId)||!(localSingleUser||unlocked))return;
  if(runRecord&&runRecord.generic_run_id===activeRunId&&TERMINAL_RUN_STATUSES.has(runRecord.status??'completed')&&!runRecord.lineage_summary?.active_lineage_run_id)return;
  let timer:ReturnType<typeof setTimeout>|undefined;
  let cancelled=false;
  let activeCtrl:AbortController|null=null;

  async function refreshRun(){
   if(pollingBusy.current||cancelled)return;
   pollingBusy.current=true;
   activeCtrl?.abort();
   const ctrl=new AbortController();
   activeCtrl=ctrl;
   try{
    const loaded=await testingApi.getGenericRun(activeRunId,secret,nonce,ctrl.signal);
    if(cancelled||ctrl.signal.aborted)return;
    pollFailureCount.current=0;
    setPollConnectionLost(false);
    setPollStopped(false);
    const currentPending=pendingSubmissionRef.current;
    if(currentPending&&loaded.submission_id&&loaded.submission_id===currentPending.submission_id){
     clearPendingScanSubmission();
     updatePendingSubmission(null);
    }
    setRunRecord(loaded);
    setLastRunPollAt(new Date().toISOString());
    setStep(3);
    setError('');
    const st=loaded.status??'completed';
    if(TERMINAL_RUN_STATUSES.has(st)&&!loaded.lineage_summary?.active_lineage_run_id){
     setStoppingRun(false);
     stopInFlightRef.current=false;
    }else if(loaded.cancellation_requested){
     setStoppingRun(true);
    }
    if(!TERMINAL_RUN_STATUSES.has(st)||Boolean(loaded.lineage_summary?.active_lineage_run_id)){
     timer=setTimeout(refreshRun,350);
    }else{
     try{sessionStorage.removeItem('secagent_active_generic_run_id');}catch{}
     testingApi.listGenericRuns(secret,nonce).then(setSavedRuns).catch(()=>{});
    }
   }catch(e){
    if(!cancelled){
     pollFailureCount.current+=1;
     if(pollFailureCount.current<=maxPollRetries){
      setPollConnectionLost(true);
      setPollStopped(false);
      const backoffMs=Math.min(2000,150*pollFailureCount.current);
      timer=setTimeout(refreshRun,backoffMs);
     }else{
      setPollConnectionLost(false);
      setPollStopped(true);
      setError(e instanceof Error?e.message:`Polling stopped after repeated failures for Scan Run ${activeRunId}.`);
     }
    }
   }finally{
    pollingBusy.current=false;
   }
  }

  void refreshRun();
  return ()=>{
   cancelled=true;
   activeCtrl?.abort();
   if(timer)clearTimeout(timer);
   pollingBusy.current=false;
  };
 },[activeRunId,localSingleUser,unlocked,secret,nonce,runRecord?.generic_run_id,runRecord?.status,pollEpoch,maxPollRetries]);

 const selectedTarget=targets.find(t=>t.id===selectedTargetId)??null;
 const selectedDatasetSummary=datasets.find(d=>d.dataset_id===selectedDatasetId)??null;
 const activeDatasetDetail=datasetDetail&&datasetDetail.dataset_id===selectedDatasetId?datasetDetail:null;
 const datasetHasStoredResponses=
  selectedDatasetSummary?.has_stored_responses===true||
  activeDatasetDetail?.has_stored_responses===true||
  activeDatasetDetail?.source_metadata?.has_stored_responses===true||
  (activeDatasetDetail?.testcases.some(tc=>typeof (tc.extra?.stored_response??tc.extra?.response_text)==='string')??false);

 async function unlockOperator(){
  if(!secret.trim()||!nonce)return;
  setBusy(true);setError('');
  try{
   const trimmed=secret.trim();
   await testingApi.unlock(trimmed,nonce);
   setEphemeralOperatorSecret(trimmed);
   setSecret(trimmed);
   setUnlocked(true);
  }catch{
   setError('Operator authentication rejected.');
  }finally{
   setBusy(false);
  }
 }

 function reconnectToRun(){
  if(!activeRunId&&!activeWorkflowId)return;
  pollFailureCount.current=0;
  setPollStopped(false);
  setPollConnectionLost(false);
  setError('');
  setPollEpoch(n=>n+1);
 }

 async function verifyPendingSubmissionNow(){
  const currentPending=pendingSubmissionRef.current??pendingSubmission;
  if(!currentPending||verifyingSubmission)return;
  setVerifyingSubmission(true);
  setSubmissionVerifyNote('');
  try{
   const recovered=await testingApi.getGenericRunBySubmission(currentPending.submission_id,secret,nonce);
   clearPendingScanSubmission();
   updatePendingSubmission(null);
   setRunRecord(recovered);
   setActiveRunId(recovered.generic_run_id);
   const rst=recovered.status??'completed';
   if(!TERMINAL_RUN_STATUSES.has(rst)){
    try{sessionStorage.setItem('secagent_active_generic_run_id',recovered.generic_run_id);}catch{}
   }
   try{
    location.hash=`#scan/${recovered.generic_run_id}`;
    window.history.replaceState(null,'',`#scan/${recovered.generic_run_id}`);
   }catch{}
   setStep(3);
   setError('');
  }catch(e){
   const msg=e instanceof Error?e.message:'';
   setSubmissionVerifyNote(
    msg.includes('generic_submission_in_progress')
     ?'Backend is still initializing this submission. Wait a moment and click Verify Submission Status again.'
     :'Backend Run record was not found yet for this submission ID. Do not assume the scan was not executed if the connection dropped; verify again or dismiss only if you confirmed no run started.',
   );
  }finally{
   setVerifyingSubmission(false);
  }
 }

 function resetResumeState(){
  resumePreviewSeqRef.current+=1;
  setResumeOpen(false);
  setResumePreview(null);
  setResumePreviewStale(false);
  setResumeLoading(false);
  setResumeStarting(false);
  setResumeError('');
  setSelectedUncertainIds([]);
  setResumeSubmissionId('');
 }

 function resetToNewScan(){
  resetResumeState();
  const unresolved=pendingSubmissionRef.current??loadPendingScanSubmission();
  if(unresolved){
   updatePendingSubmission(unresolved);
   setSubmissionId(unresolved.submission_id);
  }else{
   clearPendingScanSubmission();
   updatePendingSubmission(null);
   setSubmissionVerifyNote('');
  }
  try{sessionStorage.removeItem('secagent_active_generic_run_id');}catch{}
  clearActiveWorkflowId();
  try{
   location.hash='#scan';
   window.history.replaceState(null,'','#scan');
  }catch{}
  pollFailureCount.current=0;
  setPollConnectionLost(false);
  setPollStopped(false);
  setError('');
  setStoppingRun(false);
  stopInFlightRef.current=false;
  setRunRecord(null);
  setActiveRunId('');
  setActiveWorkflowId('');
  setWorkflowSnapshot(null);
  setPreview(null);
  setStep(1);
 }

 function openActiveExecution(wfId?:string|null,runId?:string|null){
  resetResumeState();
  setStoppingRun(false);
  stopInFlightRef.current=false;
  setError('');
  if(wfId&&WORKFLOW_ID_RE.test(wfId)){
   setWorkflowSnapshot(null);
   setActiveWorkflowId(wfId);
   setLastRunPollAt(null);
   if(runId&&/^[a-f0-9]{32}$/.test(runId)){
    setRunRecord(null);
    setActiveRunId(runId);
   }else{
    setRunRecord(null);
    setActiveRunId('');
   }
   setStep(3);
   try{
    location.hash=`#scan/wf/${wfId}`;
    window.history.replaceState(null,'',`#scan/wf/${wfId}`);
   }catch{}
   return;
  }
  if(runId&&/^[a-f0-9]{32}$/.test(runId)){
   void openExistingRun(runId);
  }
 }

 function handleWorkflowStarted(wf:GenerateAndRunSnapshot){
  onScanActivity?.();
  resetResumeState();
  setStoppingRun(false);
  stopInFlightRef.current=false;
  setError('');
  setWorkflowSnapshot(wf);
  setActiveWorkflowId(wf.workflow_id);
  setRunRecord(null);
  setLastRunPollAt(null);
  if(!TERMINAL_WORKFLOW_STATUSES.has(wf.status)){
   saveActiveWorkflowId(wf.workflow_id);
  }
  if(wf.run_id&&/^[a-f0-9]{32}$/.test(wf.run_id)){
   setActiveRunId(wf.run_id);
  }else{
   setActiveRunId('');
  }
  setStep(3);
  try{
   location.hash=`#scan/wf/${wf.workflow_id}`;
   window.history.replaceState(null,'',`#scan/wf/${wf.workflow_id}`);
  }catch{}
 }

 async function handleStopScan(){
  if(!nonce||stopInFlightRef.current)return;
  const activeWf=workflowSnapshot&&!TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status)?workflowSnapshot:null;
  const targetRunId=runRecord
   ?(runRecord.unified_lineage?.active_session_run_id||runRecord.lineage_summary?.active_lineage_run_id||runRecord.generic_run_id)
   :'';
  if(!activeWf&&!targetRunId)return;
  stopInFlightRef.current=true;
  setStoppingRun(true);
  setError('');
  try{
   if(activeWf){
    const res=await generatorApi.cancelGenerateAndRun(activeWf.workflow_id,nonce,secret);
    setWorkflowSnapshot(res.workflow);
    if(res.workflow.run_id&&/^[a-f0-9]{32}$/.test(res.workflow.run_id)){
     try{
      const refreshedRun=await testingApi.getGenericRun(res.workflow.run_id,secret,nonce);
      setRunRecord(refreshedRun);
     }catch{}
    }
    if(TERMINAL_WORKFLOW_STATUSES.has(res.workflow.status)){
     setStoppingRun(false);
     stopInFlightRef.current=false;
    }
   }else if(targetRunId){
    const updated=await testingApi.cancelGenericRun(targetRunId,secret,nonce);
    setRunRecord(updated);
    const st=updated.status??'running';
    if(TERMINAL_RUN_STATUSES.has(st)&&!updated.lineage_summary?.active_lineage_run_id){
     setStoppingRun(false);
     stopInFlightRef.current=false;
    }
   }
  }catch(e){
   setStoppingRun(false);
   stopInFlightRef.current=false;
   setError(e instanceof Error?e.message:'Failed to request scan cancellation.');
  }
 }

 async function handleRerunWorkflowSavedDataset(){
  const wfId=workflowSnapshot?.workflow_id||runRecord?.workflow_id;
  if(!wfId||!nonce||rerunBusy||rerunBusyRef.current)return;
  rerunBusyRef.current=true;
  setRerunBusy(true);
  setStoppingRun(false);
  stopInFlightRef.current=false;
  setError('');
  try{
   const res=await generatorApi.rerunGenerateAndRun(
    wfId,
    {
     authorization_confirmed:true,
     evaluation_mode:'hybrid',
     submission_id:randomHex32(),
     async_execution:true,
    },
    nonce,
    secret,
   );
   setWorkflowSnapshot(res.workflow);
   setActiveWorkflowId(res.workflow.workflow_id);
   saveActiveWorkflowId(res.workflow.workflow_id);
   setRunRecord(null);
   setActiveRunId(res.new_run_id);
   setStep(3);
   try{
    location.hash=`#scan/wf/${res.workflow.workflow_id}`;
    window.history.replaceState(null,'',`#scan/wf/${res.workflow.workflow_id}`);
   }catch{}
  }catch(e){
   setError(e instanceof Error?e.message:'Failed to rerun saved dataset.');
  }finally{
   rerunBusyRef.current=false;
   setRerunBusy(false);
  }
 }

 async function handleInlineImportFile(e:ChangeEvent<HTMLInputElement>){
  const file=e.target.files?.[0];
  if(!file||!nonce)return;
  setImportError('');
  setImportNotice('');
  setImportFile(null);
  setImportPreview(null);
  setImportBusy(true);
  try{
   if(file.size>5*1024*1024)throw new Error('Dataset file exceeds the 5 MB limit.');
   const validated=await testingApi.validateDataset(file,file.name,secret,nonce);
   setImportFile(file);
   setImportPreview(validated);
  }catch(err){
   setImportError(err instanceof Error?err.message:'Invalid dataset file.');
  }finally{
   setImportBusy(false);
  }
 }

 async function handleConfirmInlineImport(){
  if(!importFile||!importPreview||!nonce||importBusy||importBusyRef.current)return;
  importBusyRef.current=true;
  setImportBusy(true);
  setImportError('');
  try{
   const imported=await testingApi.importDataset(importFile,importFile.name,secret,nonce);
   const refreshed=await testingApi.listDatasets(secret,nonce).catch(()=>datasets);
   setDatasets(refreshed);
   setSelectedDatasetId(imported.dataset.dataset_id);
   selectedDatasetIdRef.current=imported.dataset.dataset_id;
   setScanModeExplicit(false);
   setScanModeDatasetId('');
   setScanModeNotice('');
   scanModeExplicitRef.current=false;
   scanModeDatasetIdRef.current='';
   datasetDetailRef.current=imported.dataset;
   setDatasetDetail(imported.dataset);
   setDatasetLoading(false);
   setSelectedCaseIds(imported.dataset.testcases.map(tc=>tc.testcase_id));
   setImportFile(null);
   setImportPreview(null);
   setImportNotice(`Imported "${imported.dataset.name}" (${imported.dataset.total_testcases} testcases). Ready for Scan Preview.`);
   setTestSource('existing_dataset');
  }catch(err){
   setImportError(err instanceof Error?err.message:'Failed to import dataset.');
  }finally{
   importBusyRef.current=false;
   setImportBusy(false);
  }
 }

 async function loadPreview(modeOverride?:'live'|'offline',judgeOverride?:boolean,caseIdsOverride?:string[],scopesOverride?:Record<string,string>){
  if(isActionLocked()||!selectedTargetId||!selectedDatasetId||!activeDatasetDetail||!nonce)return;
  const effectiveMode=modeOverride??scanMode;
  const effectiveJudge=judgeOverride??useJudge;
  const effectiveCases=caseIdsOverride??selectedCaseIds;
  if(effectiveCases.length===0)return;
   updateBusy(true);setError('');setPreviewStale(true);
  try{
   const res=await testingApi.previewGenericRun({
    mode:effectiveMode,
    target_id:selectedTargetId,
    dataset_id:selectedDatasetId,
    testcase_ids:effectiveCases,
    requested_scopes:scopesOverride??datasetRequestedScopes,
    use_judge:effectiveJudge,
   },secret,nonce);
   setPreview(res);
    setPreviewStale(false);
   setSubmissionId(randomHex32());
   setStep(2);
  }catch(e){
   setError(e instanceof Error?e.message:'Failed to generate scan preview.');
  }finally{
   updateBusy(false);
  }
 }

 async function startScan(){
   if(!preview||previewStale||preview.mode!==scanMode||preview.blocker||preview.ready_count===0||(scanMode==='live'&&preview.active_target_reservation)||isActionLocked())return;
  const contextReassessment=preview.context_revision_mismatch?{
   generation_context_revision_sha256:preview.generation_context_revision_sha256||'',
   evaluation_context_revisions:preview.evaluation_context_revisions||[],
  }:null;
  const activeSubmissionId=submissionId||randomHex32();
  if(!submissionId)setSubmissionId(activeSubmissionId);
  const pendingMeta:PendingScanSubmission={
   submission_id:activeSubmissionId,
   target_id:selectedTargetId,
   target_name:preview.target_name||selectedTarget?.name||selectedTargetId,
   dataset_id:selectedDatasetId,
   dataset_name:preview.dataset_name||activeDatasetDetail?.name||selectedDatasetId,
   mode:scanMode,
   use_judge:useJudge,
   ready_count:preview.ready_count,
   saved_at:new Date().toISOString(),
  };
  savePendingScanSubmission(pendingMeta);
  setSubmissionVerifyNote('');
  updateBusy(true);setError('');setRunRecord(null);
  try{
   const rec=await testingApi.startGenericRun({
    mode:scanMode,
    target_id:selectedTargetId,
    dataset_id:selectedDatasetId,
    testcase_ids:selectedCaseIds,
    requested_scopes:datasetRequestedScopes,
    use_judge:useJudge,
    submission_id:activeSubmissionId,
    async_execution:true,
    ...(preview.target_revision_sha256?{expected_target_revision:preview.target_revision_sha256}:{}),
    ...(preview.session_credential_generation?{expected_session_credential_generation:preview.session_credential_generation}:{}),
     ...(contextReassessment?{context_reassessment:contextReassessment}:{}),
   },secret,nonce);
   clearPendingScanSubmission();
   updatePendingSubmission(null);
   onScanActivity?.();
   setRunRecord(rec);
   setActiveRunId(rec.generic_run_id);
   const st=rec.status??'completed';
   if(!TERMINAL_RUN_STATUSES.has(st)){
    try{sessionStorage.setItem('secagent_active_generic_run_id',rec.generic_run_id);}catch{}
   }
   try{
    location.hash=`#scan/${rec.generic_run_id}`;
    window.history.replaceState(null,'',`#scan/${rec.generic_run_id}`);
   }catch{}
   setStep(3);
  }catch(e){
   // If Backend explicitly rejected before run creation (e.g. preflight blocker / conflict), clear pending submission
   const errMsg=e instanceof Error?e.message:'';
   const staleAuthError=(
    errMsg.includes('[credential_unavailable]')||
    errMsg.includes('[generic_session_credential_stale]')||
    errMsg.includes('[generic_session_credential_authorization_required]')||
    errMsg.includes('[generic_target_revision_stale]')
   );
   if(
    staleAuthError||
    errMsg.includes('[policy_')||
    errMsg.includes('[judge_provider_unavailable]')||
    errMsg.includes('[unmapped_asi_category]')||
    errMsg.includes('[application_context_stale]')||
    errMsg.includes('[unverified_discovery_metadata_rejected]')||
    errMsg.includes('[generic_no_executable_cases]')||
    errMsg.includes('[generic_submission_conflict]')||
    errMsg.includes('[generic_target_execution_in_progress]')
   ){
    clearPendingScanSubmission();
    updatePendingSubmission(null);
    if(staleAuthError){
      setPreviewStale(true);
     setPreview(null);
     setSubmissionId('');
     setStep(1);
    }
    setError(errMsg);
    return;
   }
   // If HTTP connection timed out or dropped after Backend accepted the submission, recover by exact submission_id
   for(let attempt=1;attempt<=3;attempt++){
    try{
     const recovered=await testingApi.getGenericRunBySubmission(activeSubmissionId,secret,nonce);
     clearPendingScanSubmission();
     updatePendingSubmission(null);
     setRunRecord(recovered);
     setActiveRunId(recovered.generic_run_id);
     const rst=recovered.status??'completed';
     if(!TERMINAL_RUN_STATUSES.has(rst)){
      try{sessionStorage.setItem('secagent_active_generic_run_id',recovered.generic_run_id);}catch{}
     }
     try{
      location.hash=`#scan/${recovered.generic_run_id}`;
      window.history.replaceState(null,'',`#scan/${recovered.generic_run_id}`);
     }catch{}
     setStep(3);
     setError('');
     return;
    }catch{
     if(attempt<3){
      await new Promise(r=>setTimeout(r,120*attempt));
     }
    }
   }
   updatePendingSubmission(pendingMeta);
   setSubmissionVerifyNote(
    'The start request lost connection before a Run ID was returned. Submission status requires verification — do not assume the scan was not executed.',
   );
   setError(e instanceof Error?e.message:'Scan execution failed.');
  }finally{
   updateBusy(false);
  }
 }

 async function openExistingRun(runId:string){
  const clean=runId.trim().toLowerCase();
  if(!/^[a-f0-9]{32}$/.test(clean)){
   setError('Enter a valid 32-character hexadecimal Generic Run ID.');
   return;
  }
  resetResumeState();
  setError('');
  setStoppingRun(false);
  stopInFlightRef.current=false;
  setRunRecord(null);
  setActiveRunId(clean);
  setStep(3);
  if(typeof window!=='undefined'){
   window.location.hash=`#scan/${clean}`;
  }
 }

 async function loadResumePreview(parentRunId:string,includeUncertain:string[],autoIncludeAllUncertain=false){
  if(!nonce)return;
  const seq=++resumePreviewSeqRef.current;
  setResumeLoading(true);
  setResumePreviewStale(true);
  setResumeError('');
  try{
   let res=await testingApi.previewGenericResume(
    parentRunId,
    {include_uncertain_case_ids:includeUncertain},
    secret,
    nonce,
   );
   if(seq!==resumePreviewSeqRef.current)return;
   if(autoIncludeAllUncertain&&res.uncertain_case_ids.length>0){
    const allUncertain=res.uncertain_case_ids;
    res=await testingApi.previewGenericResume(
     parentRunId,
     {include_uncertain_case_ids:allUncertain},
     secret,
     nonce,
    );
    if(seq!==resumePreviewSeqRef.current)return;
    setSelectedUncertainIds(allUncertain);
   }else{
    setSelectedUncertainIds(res.included_uncertain_case_ids);
   }
   setResumePreview(res);
   setResumePreviewStale(false);
   setResumeSubmissionId(randomHex32());
  }catch(e){
   if(seq!==resumePreviewSeqRef.current)return;
   // R06: Invalidate stale preview immediately on refresh failure; require fresh preview before confirming.
   setResumePreview(null);
   setResumePreviewStale(true);
   setResumeSubmissionId('');
   setResumeError(e instanceof Error?e.message:'Failed to load resume preview.');
  }finally{
   if(seq===resumePreviewSeqRef.current){
    setResumeLoading(false);
   }
  }
 }

 async function openResumePreview(){
  if(!runRecord||resumeLoading||resumeStarting||isActionLocked())return;
  const resumeSourceId=runRecord.unified_lineage?.resumable_run_id||runRecord.lineage_summary?.resumable_run_id||runRecord.generic_run_id;
  setResumeOpen(true);
  setResumePreview(null);
  setResumePreviewStale(true);
  setSelectedUncertainIds([]);
  await loadResumePreview(resumeSourceId,[],true);
 }

 async function handleToggleUncertain(caseId:string,checked:boolean){
  if(!runRecord||resumeLoading||resumeStarting)return;
  const resumeSourceId=resumePreview?.parent_run_id||runRecord.unified_lineage?.resumable_run_id||runRecord.lineage_summary?.resumable_run_id||runRecord.generic_run_id;
  const nextIds=checked
   ?(selectedUncertainIds.includes(caseId)?selectedUncertainIds:[...selectedUncertainIds,caseId])
   :selectedUncertainIds.filter(id=>id!==caseId);
  setSelectedUncertainIds(nextIds);
  setResumePreviewStale(true);
  await loadResumePreview(resumeSourceId,nextIds,false);
 }

 async function handleConfirmAndResume(){
  if(
   !runRecord||
   !resumePreview||
   resumePreviewStale||
   !resumePreview.eligible||
   resumePreview.selected_resume_case_ids.length===0||
   resumePreview.included_uncertain_case_ids.length!==selectedUncertainIds.length||
   !selectedUncertainIds.every(id=>resumePreview.included_uncertain_case_ids.includes(id))||
   resumeLoading||
   resumeStarting||
   resumeStartingRef.current||
   isActionLocked()
  )return;
  resumeStartingRef.current=true;
  const resumeSourceId=resumePreview.parent_run_id;
  const activeSubId=resumeSubmissionId||randomHex32();
  if(!resumeSubmissionId)setResumeSubmissionId(activeSubId);
  const includedUncertain=resumePreview.included_uncertain_case_ids;
  setResumeStarting(true);
  setResumeError('');
  try{
   const rec=await testingApi.startGenericResume(
    resumeSourceId,
    {
     authorization_confirmed:true,
     expected_resume_digest:resumePreview.resume_digest,
     include_uncertain_case_ids:includedUncertain,
     uncertain_reexecution_confirmed:includedUncertain.length>0,
     stateful_target_acknowledged:resumePreview.mode==='live',
     expected_target_revision:resumePreview.target_revision_sha256,
     expected_session_credential_generation:resumePreview.session_credential_generation,
     submission_id:activeSubId,
     async_execution:true,
    },
    secret,
    nonce,
   );
   resetResumeState();
   onScanActivity?.();
   pollFailureCount.current=0;
   setPollConnectionLost(false);
   setPollStopped(false);
   setError('');
   setRunRecord(rec);
   setActiveRunId(rec.generic_run_id);
   setStep(3);
   if(typeof window!=='undefined'){
    window.location.hash=`#scan/${rec.generic_run_id}`;
   }
  }catch(e){
   setResumeError(e instanceof Error?e.message:'Failed to start resumed scan.');
  }finally{
   resumeStartingRef.current=false;
   setResumeStarting(false);
  }
 }

 const canOperatorAct=localSingleUser||unlocked;
 const isRunningWorkflow=Boolean(workflowSnapshot&&!TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status));
 const isRunningRecord=Boolean(runRecord&&(!TERMINAL_RUN_STATUSES.has(runRecord.status??'completed')||Boolean(runRecord.lineage_summary?.active_lineage_run_id)));
 const isAnyActiveInStep3=isRunningRecord||isRunningWorkflow;
 // Presentation only: a loaded terminal record opened by ID is a historical report.
 const historicalReport=Boolean(initialRunId&&step===3&&runRecord?.status&&TERMINAL_RUN_STATUSES.has(runRecord.status)&&runRecord.generic_run_id===activeRunId&&!isAnyActiveInStep3);
 useEffect(()=>{
  onReportPresentationChange?.(runRecord?{runId:runRecord.generic_run_id,historical:historicalReport}:null);
  return ()=>onReportPresentationChange?.(null);
 },[historicalReport,runRecord?.generic_run_id,onReportPresentationChange]);
 const hasUnresolvedSubmission=Boolean(pendingSubmission);
 const isSubmissionLocked=busy||hasUnresolvedSubmission;

 // Active live-target reservation for selected target (from Generate & Run or GenericRunService)
 const activeTargetReservation:ActiveTargetReservation|null=useMemo(()=>{
  if(!selectedTargetId||selectedTargetId==='generic-stored-target')return null;
  const fromRes=activeReservations.find(r=>r.target_id===selectedTargetId);
  if(fromRes)return fromRes;
  const fromWf=activeWorkflows.find(w=>w.target_id===selectedTargetId&&!TERMINAL_WORKFLOW_STATUSES.has(w.status));
  if(fromWf){
   return {
    target_id:fromWf.target_id,
    owner_kind:'generate_and_run',
    workflow_id:fromWf.workflow_id,
    run_id:fromWf.run_id,
    reserved_at:fromWf.created_at,
   };
  }
  const fromRun=savedRuns.find(r=>r.target_id===selectedTargetId&&r.mode==='live'&&!TERMINAL_RUN_STATUSES.has(r.status));
  if(fromRun){
   return {
    target_id:fromRun.target_id,
    owner_kind:'generic_run',
    workflow_id:fromRun.workflow_id??null,
    run_id:fromRun.generic_run_id,
    reserved_at:fromRun.started_at??'',
   };
  }
  return null;
 },[selectedTargetId,activeReservations,activeWorkflows,savedRuns]);

 const anyActiveExecution=useMemo(()=>{
  if(activeReservations.length>0)return activeReservations[0];
  const rw=activeWorkflows.find(w=>!TERMINAL_WORKFLOW_STATUSES.has(w.status));
  if(rw){
   return {target_id:rw.target_id,owner_kind:'generate_and_run',workflow_id:rw.workflow_id,run_id:rw.run_id};
  }
  const rr=savedRuns.find(r=>!TERMINAL_RUN_STATUSES.has(r.status));
  if(rr){
   return {target_id:rr.target_id,owner_kind:'generic_run',workflow_id:rr.workflow_id??null,run_id:rr.generic_run_id};
  }
  return null;
 },[activeReservations,activeWorkflows,savedRuns]);

 return (
  <div className="detail-page scan-wizard-page">
   <div className="page-title">
    <div>
      <h1>{historicalReport?'Execution Report':'New scan'}</h1>
    </div>
    {!historicalReport&&<div className="scan-stepper" role="navigation" aria-label="Scan steps">
      <span className={`step-badge ${step===1?'active':step>1?'done':''}`} aria-current={step===1?'step':undefined}>Setup</span>
      <span className={`step-badge ${step===2?'active':step>2?'done':''}`} aria-current={step===2?'step':undefined}>Preview</span>
      <span className={`step-badge ${step===3?'active':''}`} aria-current={step===3?'step':undefined}>{isAnyActiveInStep3?'Progress':'Results'}</span>
    </div>}
   </div>

   {!canOperatorAct&&(
    <section className="panel">
     <h2>Operator Authentication Required</h2>
     <div className="inline-row">
      <label htmlFor="scan-operator-secret">Operator Secret
       <input id="scan-operator-secret" type="password" value={secret} onChange={e=>setSecret(e.target.value)}/>
      </label>
      <button className="primary" disabled={!secret.trim()||busy} onClick={unlockOperator}>Unlock</button>
     </div>
    </section>
   )}

   {error&&<div className="notice error" role="alert"><StatusIcon tone="error"/><strong>Scan Notice:</strong> {error}</div>}
   {pendingSubmission&&(
    <section className="panel notice warn" role="alert" aria-label="Pending Scan Submission Verification">
     <StatusIcon tone="warning"/><strong>Submission Verification Required:</strong>{' '}
     A scan submission (ID: <code className="mono">{pendingSubmission.submission_id}</code>) for Target <strong>{pendingSubmission.target_name}</strong> (<code className="mono">{pendingSubmission.target_id}</code>) and Dataset <strong>{pendingSubmission.dataset_name}</strong> ({pendingSubmission.ready_count} ready cases, mode: <code className="mono">{pendingSubmission.mode.toUpperCase()}</code>) was initiated before the browser reloaded or lost connection.
     <p style={{marginTop:'0.5rem'}}>
      {verifyingSubmission
       ?'Querying Backend for exact submission ID without resending payloads...'
       :(submissionVerifyNote||'Do not assume the request was not executed merely because the frontend lost connection. Verify the submission status with the Backend before starting a new scan.')}
     </p>
     <div className="inline-row" style={{marginTop:'0.6rem'}}>
      <button type="button" className="btn primary" disabled={verifyingSubmission||!canOperatorAct} onClick={()=>void verifyPendingSubmissionNow()}>
       {verifyingSubmission?'Verifying Submission...':'Verify Submission Status'}
      </button>
      <button
       type="button"
       className="btn ghost"
       disabled={verifyingSubmission}
       onClick={()=>{
        clearPendingScanSubmission();
        updatePendingSubmission(null);
        setSubmissionVerifyNote('');
       }}
      >
       Dismiss Pending Submission
      </button>
     </div>
    </section>
   )}
   {pollConnectionLost&&!pollStopped&&(
    <div className="notice warn" role="status">
     <strong>Connection lost:</strong> Retrying updates.
    </div>
   )}
   {pollStopped&&(
    <div className="notice warn reconnect-banner" role="alert">
     <div>
      <strong>Updates paused</strong>
     </div>
     <button type="button" className="btn primary" onClick={reconnectToRun}>
      Reconnect to Run
     </button>
    </div>
   )}

   {canOperatorAct&&step===1&&(
    <section className="panel" aria-label="Step 1: Select Target and Dataset">
     <div className="section-title">
      <div>
        <h2>Target and test source</h2>
      </div>
     </div>

     {/* Active Execution Recovery Strip (survives refresh / tab navigation) */}
     {anyActiveExecution&&(
      <div className="notice warn" role="status" data-testid="scan-active-target-banner" style={{display:'flex',justifyContent:'space-between',alignItems:'center',gap:12,flexWrap:'wrap',marginBottom:'0.85rem'}}>
       <div>
        <StatusIcon tone="warning"/><strong>Active Scan in Progress on Target <code className="mono">{anyActiveExecution.target_id}</code>:</strong>{' '}
        {anyActiveExecution.workflow_id
         ?<>Workflow <code className="mono">{anyActiveExecution.workflow_id}</code></>
         :anyActiveExecution.run_id
          ?<>Run <code className="mono">{anyActiveExecution.run_id}</code></>
          :'Execution active'}
        . Live concurrent execution on the same target is locked until completion.
       </div>
       <button
        type="button"
        className="btn primary sm"
        data-testid="open-active-execution-btn"
        onClick={()=>openActiveExecution(anyActiveExecution.workflow_id,anyActiveExecution.run_id)}
       >
        Open Live Progress →
       </button>
      </div>
     )}

     {importNotice&&(
      <div className="notice info" role="status" style={{marginBottom:'0.85rem'}}>
       {importNotice}
      </div>
     )}

     {/* Shared Target Agent Selector */}
     <div className="scan-form-section scan-target-section">
      <div className="card-head-row">
       <h3>Target Agent</h3>
       <a className="btn ghost sm" href="#targets">Add or Edit Target →</a>
      </div>
      <label htmlFor="scan-target-select">Select Saved Target
       <select
        id="scan-target-select"
        value={selectedTargetId}
        disabled={isSubmissionLocked}
        onChange={e=>{
         if(isActionLocked())return;
         setSelectedTargetId(e.target.value);
         onSelectTarget?.(e.target.value);
        }}
       >
        {targets.length===0&&<option value="">-- No saved targets --</option>}
        {targets.map(t=>(
         <option key={t.id} value={t.id} disabled={t.protocol==='mcp-jsonrpc'||t.protocol_retired===true}>
          {t.name} ({formatTargetProtocolLabel(t.protocol)} · {t.endpoint})
         </option>
        ))}
        {datasetHasStoredResponses&&!targets.some(t=>t.id==='generic-stored-target')&&(
         <option value="generic-stored-target">Offline Stored-Response Target (generic-stored-target)</option>
        )}
       </select>
      </label>

      {selectedTarget?(
       <details className="scan-setup-details"><summary>Target details</summary>
       <div className="detail-grid compact" aria-label="Selected Target Summary" style={{marginTop:'0.75rem'}}>
        <div className="detail-pair">
         <span>Target ID</span>
         <strong className="mono">{selectedTarget.id}</strong>
        </div>
        <div className="detail-pair">
         <span>Protocol &amp; Model</span>
         <strong>
          {formatTargetProtocolLabel(selectedTarget.protocol)} (<code className="mono">{selectedTarget.protocol}</code>){selectedTarget.default_model?<> · <code className="mono">{selectedTarget.default_model}</code></>:null}
         </strong>
        </div>
        <div className="detail-pair">
         <span>Endpoint</span>
         <strong className="mono wrap-anywhere">{selectedTarget.endpoint}</strong>
        </div>
        <div className="detail-pair">
         <span>Authorization Review</span>
         <strong>
          {selectedTarget.authorization_status==='reviewed_for_offline_configuration'
           ?'Reviewed'
           :'Review required'}
         </strong>
        </div>
       </div></details>
      ):(
       <div className="empty-box" style={{marginTop:'0.75rem'}}>
        {selectedTargetId==='generic-stored-target'
         ?'Using offline stored-response target binding (0 live HTTP requests).'
         :'Select a Target agent profile to continue.'}
       </div>
      )}
     </div>

     <details
      className="scan-setup-details"
      open={credPanelOpen}
      onToggle={e=>{
       const next=e.currentTarget.open;
       if(next!==credPanelOpen){
        credPanelTouchedRef.current=true;
        setCredPanelOpen(next);
       }
      }}
      style={{marginBottom:'0.85rem'}}
     >
      <summary>DeepSeek API key (RAM session)</summary>
      <div style={{marginTop:'0.65rem'}}>
       {nonce&&(
        <ProviderCredentialPanel
         nonce={nonce}
         operatorSecret={secret}
         onStatusChange={()=>{
          credPanelTouchedRef.current=true;
          setCredEpoch(n=>n+1);
         }}
        />
       )}
      </div>
     </details>

     {/* Unified 3-Source Selector */}
     <div
      role="tablist"
      aria-label="Choose Test Source"
      className="scan-source-tabs"
      data-testid="unified-test-source-selector"
     >
      {([
        {id:'ai_generate' as TestSource,title:'Generate tests',desc:'Create and run new cases'},
        {id:'existing_dataset' as TestSource,title:'Saved dataset',desc:'Run existing cases'},
        {id:'import_dataset' as TestSource,title:'Import file',desc:'Use JSON, JSONL or YAML'},
      ]).map((src,idx,all)=>{
       const active=testSource===src.id;
       return (
        <button
         key={src.id}
         id={`source-tab-${src.id}`}
         type="button"
         role="tab"
         aria-selected={active}
         aria-controls={`source-panel-${src.id}`}
         data-testid={`source-tab-${src.id}`}
         disabled={isSubmissionLocked}
         onClick={()=>setTestSource(src.id)}
         onKeyDown={e=>{
          if(isSubmissionLocked)return;
          if(e.key==='ArrowRight'||e.key==='ArrowDown'){
           e.preventDefault();
           const next=all[(idx+1)%all.length];
           setTestSource(next.id);
           document.getElementById(`source-tab-${next.id}`)?.focus();
          }else if(e.key==='ArrowLeft'||e.key==='ArrowUp'){
           e.preventDefault();
           const prev=all[(idx-1+all.length)%all.length];
           setTestSource(prev.id);
           document.getElementById(`source-tab-${prev.id}`)?.focus();
          }
         }}
        >
         <div style={{fontWeight:700}}>{src.title}</div>
         <div style={{fontSize:12,color:'var(--muted)',marginTop:4,fontWeight:400}}>{src.desc}</div>
        </button>
       );
      })}
     </div>

     {/* Source 1: AI Generate New Testcases */}
     {testSource==='ai_generate'&&(
      <div
       className="scan-source-content"
       id="source-panel-ai_generate"
       role="tabpanel"
       aria-labelledby="source-tab-ai_generate"
       data-testid="source-panel-ai_generate"
      >
       <div className="card-head-row" style={{marginBottom:'0.75rem'}}>
        <div>
         <h3 style={{margin:0}}>AI Generate &amp; Run</h3>
        </div>
       </div>

       <GenerateAndRunPrepPanel
        targets={targets}
        config={genConfig}
        onChangeConfig={next=>{
         setGenConfig(next);
         if(next.targetId&&next.targetId!==selectedTargetId){
          setSelectedTargetId(next.targetId);
          onSelectTarget?.(next.targetId);
         }
        }}
        nonce={nonce}
        secret={secret}
        generateAndRunAvailable={genAndRunAvailable}
        providerStatus={genProviderStatus}
        allowedScopesByAsi={allowedScopesByAsi}
        judgeStatus={genJudgeStatus}
        providerStatusError={genProviderError}
        readiness={genReadiness}
        readinessLoading={genReadinessLoading}
        readinessError={genReadinessError}
        onCheckReadiness={handleCheckGenReadiness}
        onWorkflowStarted={handleWorkflowStarted}
        onOpenActiveWorkflow={openActiveExecution}
        externalActiveReservation={activeTargetReservation}
        initialEvaluationMode={genEvalMode}
        initialEvaluationModeExplicit={genEvalModeExplicit}
        onChangeEvaluationMode={next=>{
         setGenEvalMode(next);
         setGenEvalModeExplicit(true);
        }}
       />
      </div>
     )}

     {/* Source 2: Use Existing Dataset */}
     {testSource==='existing_dataset'&&(
      <div id="source-panel-existing_dataset" role="tabpanel" aria-labelledby="source-tab-existing_dataset">
       <div className="scan-form-section">
        <div className="card-head-row">
         <div>
          <h3 style={{margin:0}}>Test Set Selection</h3>
         </div>
         <div style={{display:'flex',gap:8}}>
          <button type="button" className="btn ghost sm" onClick={()=>setTestSource('import_dataset')}>
           Import Testcases →
          </button>
          <a className="btn ghost sm" href="#datasets">Manage Library →</a>
         </div>
        </div>
        <label htmlFor="scan-dataset-select">Select Imported Dataset
         <select
          id="scan-dataset-select"
          value={selectedDatasetId}
          aria-describedby={scanModeNotice?'scan-mode-notice':undefined}
          disabled={isSubmissionLocked}
          onChange={e=>{
           if(isActionLocked())return;
           const nextId=e.target.value;
           setSelectedDatasetId(nextId);
           selectedDatasetIdRef.current=nextId;
           if(datasetDetailRef.current?.dataset_id!==nextId){
            datasetDetailRef.current=null;
            setDatasetDetail(null);
            setSelectedCaseIds([]);
            setPreview(null);
            setPreviewStale(true);
           }
           setScanModeExplicit(false);
           setScanModeDatasetId('');
           setScanModeNotice('');
           scanModeExplicitRef.current=false;
           scanModeDatasetIdRef.current='';
          }}
         >
          {datasets.length===0&&<option value="">-- No imported datasets --</option>}
          {datasets.map(d=>(
           <option key={d.dataset_id} value={d.dataset_id}>
            {d.name} ({d.total_testcases} cases · {d.source_tool} · {d.dataset_id.slice(0,6)}{d.has_stored_responses?' · Stored Responses':''})
           </option>
          ))}
         </select>
        </label>

        {activeDatasetDetail?(
         <details className="scan-setup-details"><summary>Dataset details</summary>
         <div className="detail-grid compact" aria-label="Selected Dataset Summary" style={{marginTop:'0.75rem'}}>
          <div className="detail-pair">
           <span>Dataset Name</span>
           <strong>{activeDatasetDetail.name}</strong>
          </div>
          <div className="detail-pair">
           <span>Total Testcases</span>
           <strong>{activeDatasetDetail.total_testcases} testcases</strong>
          </div>
          <div className="detail-pair">
           <span>Source / Format</span>
           <strong className="mono">{activeDatasetDetail.source_tool}</strong>
          </div>
          <div className="detail-pair">
           <span>Available Modes</span>
           <div className="badge-wrap">
            <span className="batch-cell-pill ready">Live Test</span>
            {datasetHasStoredResponses&&(
             <span className="batch-cell-pill ready">Offline Evaluation (Stored Responses)</span>
            )}
           </div>
          </div>
         </div></details>
        ):(
         <div className="empty-box" style={{marginTop:'0.75rem'}}>
          {selectedDatasetId&&datasetLoading
           ?'Loading selected dataset details…'
           :'Select an imported security dataset to inspect testcase metadata.'}
         </div>
        )}
        {scanModeNotice&&(
         <div id="scan-mode-notice" className="notice info" role="status" data-testid="scan-mode-notice" style={{marginTop:'0.75rem'}}>
          {scanModeNotice}
         </div>
        )}
       </div>

       <div className={`pill ${piJudgeReady&&judgeSetupReason!=='credential_missing'?'ok':'warn'}`} role="note" style={{marginTop:'0.9rem'}}>
        <StatusIcon tone={piJudgeReady&&judgeSetupReason!=='credential_missing'?'ready':'warning'}/>
        {piJudgeReady&&judgeSetupReason!=='credential_missing'
         ?'Judge ready'
         :judgeSetupReason==='credential_missing'
          ?'Judge credential missing'
          :'Judge unavailable'}
       </div>

       <div className="scan-step-actions">
        <button
         type="button"
         className="btn primary"
         disabled={
          isSubmissionLocked||
          !selectedTargetId||
          !selectedDatasetId||
          !activeDatasetDetail||
          selectedCaseIds.length===0
         }
         onClick={()=>{
          if(isActionLocked())return;
          void loadPreview();
         }}
        >
         {busy?'Checking Readiness...':'Continue to Scan Preview →'}
        </button>
       </div>
      </div>
     )}

     {/* Source 3: Inline Import Testcases */}
     {testSource==='import_dataset'&&(
      <div
       className="scan-source-content"
       id="source-panel-import_dataset"
       role="tabpanel"
       aria-labelledby="source-tab-import_dataset"
       data-testid="inline-import-panel"
      >
       <div className="card-head-row">
        <div>
         <h3 style={{margin:0}}>Import Testcase File</h3>
         <div className="hint-row"><InfoHint label="Import formats" descriptionId="inline-import-help" showLabel>
          Upload a SecAgent JSON envelope or Promptfoo export (max 5 MB, up to 100 cases). The imported Test Set is selected automatically for Scan Preview.
         </InfoHint></div>
        </div>
        <a className="btn ghost sm" href="#datasets">Open Dataset Library →</a>
       </div>
       {importError&&<div id="inline-import-error" className="notice error" role="alert" style={{marginTop:'0.65rem'}}>{importError}</div>}
       <div style={{marginTop:'0.75rem',display:'flex',gap:10,alignItems:'center',flexWrap:'wrap'}}>
        <input
         ref={importInputRef}
         type="file"
         aria-label="Upload testcase dataset file"
         aria-describedby={importError?'inline-import-help inline-import-error':'inline-import-help'}
         accept=".json,.jsonl,.yaml,.yml,application/json"
         disabled={importBusy||!nonce}
         onChange={e=>{void handleInlineImportFile(e);}}
        />
        {importBusy&&<span className="caption">Validating file…</span>}
       </div>
       {importPreview&&(
        <div className="scan-form-section" data-testid="inline-import-preview">
         <strong>Validated Preview: {importPreview.name}</strong>
         <p className="caption" style={{margin:'4px 0'}}>
          Source: <code>{importPreview.source_tool}</code> · Cases: <strong>{importPreview.total_testcases}</strong> · SHA-256: <code>{importPreview.file_sha256.slice(0,12)}</code>
         </p>
         <div style={{display:'flex',gap:8,marginTop:8}}>
          <button type="button" className="btn primary sm" data-testid="confirm-inline-import-btn" disabled={importBusy} onClick={()=>{void handleConfirmInlineImport();}}>
           Import &amp; Use in Scan
          </button>
          <button type="button" className="btn ghost sm" disabled={importBusy} onClick={()=>{setImportFile(null);setImportPreview(null);}}>
           Discard
          </button>
         </div>
        </div>
       )}
      </div>
     )}

     <details className="target-advanced scan-saved-runs" aria-label="Recover or open saved Scan Run">
      <summary>Open or Recover a Saved Generic Scan Run ({savedRuns.length} saved)</summary>
      <div className="inline-row" style={{marginTop:'0.6rem'}}>
       <label htmlFor="recover-run-id-input">Generic Run ID
        <input
         id="recover-run-id-input"
         value={recoverIdInput}
         onChange={e=>setRecoverIdInput(e.target.value)}
         placeholder="e.g. 4cb9995ab434410eb427e88c7ac202b7"
         maxLength={32}
        />
       </label>
       <button type="button" className="btn ghost sm" onClick={()=>void openExistingRun(recoverIdInput)}>
        Open Saved Run
       </button>
      </div>
      {savedRuns.length>0&&(
       <div className="tablewrap scan-history-scroll" tabIndex={0} role="region" aria-label="Saved scan runs table">
        <table className="history-table">
         <colgroup><col style={{width:'17%'}}/><col style={{width:'23%'}}/><col style={{width:'9%'}}/><col style={{width:'8%'}}/><col style={{width:'22%'}}/><col style={{width:'10%'}}/><col style={{width:'11%'}}/></colgroup>
         <thead>
          <tr>
           <th>Run ID</th>
           <th>Target</th>
           <th>Mode</th>
           <th>Cases</th>
           <th>Verdicts</th>
           <th>Status</th>
           <th>Action</th>
          </tr>
         </thead>
         <tbody>
          {savedRuns.slice(0,10).map(sr=>(
           <tr key={sr.generic_run_id}>
            <td><code className="mono scan-identifier" title={sr.generic_run_id}>{sr.generic_run_id}</code></td>
            <td><strong className="scan-identifier" title={sr.target_name}>{sr.target_name}</strong><code className="mono scan-identifier sublabel" title={sr.target_id}>{sr.target_id}</code></td>
            <td><code className="mono">{sr.mode.toUpperCase()}</code></td>
            <td>{sr.executed_cases} / {sr.selected_cases}</td>
            <td>
             PASS: {sr.verdict_counts?.PASS??0} · FAIL: {sr.verdict_counts?.FAIL??0} · ERROR: {sr.evaluation_summary?.error_count??sr.verdict_counts?.ERROR??sr.evaluation_summary?.technical_failure_count??0}
             {(sr.verdict_counts?.INCONCLUSIVE??0)>0?` · INC (legacy): ${sr.verdict_counts?.INCONCLUSIVE}`:''}
            </td>
            <td><span className="pill">{sr.status}</span></td>
            <td>
             <button type="button" className="btn ghost sm" onClick={()=>void openExistingRun(sr.generic_run_id)}>
              Open Results
             </button>
            </td>
           </tr>
          ))}
         </tbody>
        </table>
       </div>
      )}
     </details>
    </section>
   )}

   {canOperatorAct&&step===2&&preview&&(
    <ScanPreviewPanel
     preview={preview}
     datasetDetail={activeDatasetDetail}
     allowedScopesByAsi={allowedScopesByAsi}
     requestedScopes={datasetRequestedScopes}
     onChangeRequestedScopes={next=>{
      if(isActionLocked())return;
      setDatasetRequestedScopes(next);
      setPreviewStale(true);
      void loadPreview(scanMode,useJudge,selectedCaseIds,next);
     }}
     scanMode={scanMode}
     useJudge={useJudge}
     datasetHasStoredResponses={datasetHasStoredResponses}
     judgeSetupReason={judgeSetupReason}
     selectedCaseIds={selectedCaseIds}
     busy={busy}
     stale={previewStale}
     submissionLocked={hasUnresolvedSubmission}
     onBackToStep1={()=>{
      if(isActionLocked())return;
      setStep(1);
     }}
     onChangeMode={nextMode=>{
      if(isActionLocked())return;
      setScanMode(nextMode);
      setScanModeExplicit(true);
      setScanModeDatasetId(selectedDatasetId);
      setScanModeNotice('');
      scanModeRef.current=nextMode;
      scanModeExplicitRef.current=true;
      scanModeDatasetIdRef.current=selectedDatasetId;
      void loadPreview(nextMode,useJudge,selectedCaseIds);
     }}
     onChangeEngine={nextJudge=>{
      if(isActionLocked())return;
      setUseJudge(nextJudge);
      setUseJudgeExplicit(true);
      useJudgeExplicitRef.current=true;
      void loadPreview(scanMode,nextJudge,selectedCaseIds);
     }}
     onSelectCases={next=>{
      if(isActionLocked())return;
      if(next.length>0){
       setSelectedCaseIds(next);
       void loadPreview(scanMode,useJudge,next);
      }
     }}
     onRetry={()=>{void loadPreview();}}
     onStartScan={()=>{
      if(isActionLocked())return;
      void startScan();
     }}
     onOpenActiveConflict={openActiveExecution}
    />
   )}

   {/* Step 3 Pre-Run Pipeline Strip for Generate & Run workflows */}
   {canOperatorAct&&step===3&&workflowSnapshot&&(
    <section className="card" data-testid="unified-workflow-pipeline-strip" aria-label="AI Generate and Run pipeline progress" style={{marginBottom:'0.9rem'}}>
     <div className="card-head-row" style={{marginBottom:'0.55rem'}}>
      <div>
       <span className="eyebrow">AI GENERATE &amp; RUN PIPELINE</span>
       <h3 style={{margin:'2px 0 0'}}>
        Workflow <code className="mono">{workflowSnapshot.workflow_id}</code> · Status:{' '}
        <strong data-testid="unified-workflow-status">{workflowSnapshot.status}</strong>
       </h3>
      </div>
      <div style={{display:'flex',gap:8,alignItems:'center',flexWrap:'wrap'}}>
       {!runRecord&&!TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status)&&(
        <button
         type="button"
         className="btn danger sm"
         data-testid="stop-scan-btn"
         disabled={stoppingRun||workflowSnapshot.cancellation_requested===true}
         onClick={()=>{void handleStopScan();}}
        >
         {stoppingRun||workflowSnapshot.cancellation_requested?'Stopping...':'Stop Scan'}
        </button>
       )}
       {workflowSnapshot.dataset_id&&(
        <a className="btn ghost sm" href="#datasets">
         Dataset: {workflowSnapshot.dataset_name||workflowSnapshot.dataset_id.slice(0,10)}
        </a>
       )}
       {!runRecord&&TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status)&&(
        <button type="button" className="btn ghost sm" onClick={resetToNewScan}>
         Back to New Scan
        </button>
       )}
      </div>
     </div>
     <ol style={{display:'grid',gridTemplateColumns:'repeat(auto-fit, minmax(125px, 1fr))',gap:6,listStyle:'none',padding:0,margin:0}}>
      {LIVE_GENERATE_AND_RUN_STAGES.map((st,idx)=>{
       const live=workflowSnapshot.stages.find(s=>s.stage===st.id);
       const status:StageStatus=live?.status??'pending';
       return (
        <li key={st.id} data-testid={`unified-stage-${st.id}`} style={{border:'1px solid var(--line)',borderRadius:6,padding:'6px 8px',fontSize:12}}>
         <div style={{fontWeight:700}}>{idx+1}. {st.label}</div>
         <div style={{color:stageChipColor(status),fontWeight:600,marginTop:2}}>{status}</div>
        </li>
       );
      })}
     </ol>
     {workflowSnapshot.status==='cancelled'&&(
      <div className="notice" role="status" data-testid="unified-workflow-cancelled-notice" style={{marginTop:'0.65rem'}}>
       <strong>Workflow Cancelled:</strong> Stopped by operator. Any already-saved dataset and completed testcase reports remain preserved.
      </div>
     )}
     {workflowSnapshot.requested_count>0&&(
      <div data-testid="unified-workflow-generation-summary" style={{marginTop:'0.55rem',fontSize:12,color:'var(--muted)'}}>
       {workflowSnapshot.scenario_id?<>Scenario: <code data-testid="workflow-scenario-id">{workflowSnapshot.scenario_id}</code> · </>:null}
       Accepted: <strong>{workflowSnapshot.accepted_count}/{workflowSnapshot.requested_count}</strong>
       {workflowSnapshot.partial_generation&&<span style={{color:'var(--warn)',fontWeight:700}}> — PARTIAL</span>}
       {' '}· Rejected: {workflowSnapshot.rejected_count}
       {' '}· Recovered: {workflowSnapshot.total_recovered??0}
       {' '}· Shortfall: <strong>{workflowSnapshot.shortfall_count??Math.max(0,workflowSnapshot.requested_count-workflowSnapshot.accepted_count)}</strong>
       {' '}· Retries: {workflowSnapshot.total_retry_attempts??0}
       {Object.keys(workflowSnapshot.rejection_reason_counts??{}).length>0&&(
        <div data-testid="workflow-rejection-reasons" style={{marginTop:4}}>
         Rejections:{' '}
         {Object.entries(workflowSnapshot.rejection_reason_counts)
          .map(([reason,cnt])=>`${reason} (${cnt})`)
          .join(', ')}
        </div>
       )}
      </div>
     )}
     {workflowSnapshot.error_message&&(
      <div className="notice error" role="alert" style={{marginTop:'0.65rem'}}>
       <strong>Stopped at <code>{workflowSnapshot.error_stage||workflowSnapshot.current_stage}</code> (<code>{workflowSnapshot.error_code||'error'}</code>):</strong>{' '}
       {workflowSnapshot.error_message}
      </div>
     )}
     {!runRecord&&!TERMINAL_WORKFLOW_STATUSES.has(workflowSnapshot.status)&&(
      <p className="caption" style={{marginTop:'0.6rem',marginBottom:0}}>
       Preparing generated testcases ({workflowSnapshot.current_stage})… Live per-case execution progress will attach automatically once the Generic Runner starts.
      </p>
     )}
    </section>
   )}

   {canOperatorAct&&step===3&&runRecord&&isRunningRecord&&(()=>{
    const unified=resolveUnifiedDisplay(runRecord);
    const caseStatuses:GenericCaseStatus[]=unified.caseStatuses;
    return (
     <section className="panel" aria-label="Step 3: Live Scan Progress">
      <div className="section-title">
       <div>
         <h2>Live scan</h2>
       </div>
      </div>
       <details className="scan-progress-details"><summary>Scan metadata</summary><ProgressMetadata record={runRecord}/></details>
      <ScanProgressBar
       record={runRecord}
       onStopScan={()=>{void handleStopScan();}}
       stopping={stoppingRun||runRecord.cancellation_requested===true}
      />
      <TechnicalDiagnosticsNotice record={runRecord}/>
      <ExecutionCounters record={runRecord}/>
       <CurrentTestcase record={runRecord} lastUpdatedAt={lastRunPollAt}/>
       <TestcaseStatusList cases={caseStatuses}/>
       <details className="scan-progress-details"><summary>Budget usage</summary><BudgetUsage record={runRecord}/></details>
     </section>
    );
   })()}

   {canOperatorAct&&step===3&&runRecord&&!isRunningRecord&&(
    <>
     {resumeOpen&&(
      <ScanResumePanel
       preview={resumePreview}
       previewStale={resumePreviewStale}
       loading={resumeLoading}
       starting={resumeStarting}
       error={resumeError}
       selectedUncertainIds={selectedUncertainIds}
       onToggleUncertain={(cid,checked)=>{void handleToggleUncertain(cid,checked);}}
       onRecheck={()=>{
        const resumeSourceId=resumePreview?.parent_run_id||runRecord.unified_lineage?.resumable_run_id||runRecord.lineage_summary?.resumable_run_id||runRecord.generic_run_id;
        void loadResumePreview(resumeSourceId,selectedUncertainIds,false);
       }}
       onConfirmAndResume={()=>{void handleConfirmAndResume();}}
       onCancel={resetResumeState}
      />
     )}
     <ScanResultsView
      historicalReport={historicalReport}
      runRecord={runRecord}
      localSingleUser={localSingleUser}
      secret={secret}
      onNewScan={resetToNewScan}
      onExportError={setError}
      onResumeScan={()=>{void openResumePreview();}}
      onOpenRun={id=>{void openExistingRun(id);}}
      workflowId={workflowSnapshot?.workflow_id??runRecord.workflow_id??null}
      onRerunSavedDataset={
       (workflowSnapshot?.rerun_supported&&workflowSnapshot?.dataset_id)||runRecord.workflow_id
        ?()=>{void handleRerunWorkflowSavedDataset();}
        :undefined
      }
      rerunBusy={rerunBusy}
      resumeBusy={resumeLoading||resumeStarting||busy}
      resumePanelOpen={resumeOpen}
     />
    </>
   )}
  </div>
 );
}
