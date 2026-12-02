import {useEffect,useState,useRef,type ChangeEvent} from 'react';
import {testingApi,saveScanHandoff,type DatasetSummary,type DatasetEnvelope,type ImportedTestcase,type TargetPreset} from './testingApi';

export default function DatasetLibrary({nonce:propNonce,secret:propSecret='',targets:propTargets,initialTargetId=''}:{nonce?:string;secret?:string;targets?:TargetPreset[];initialTargetId?:string}={}){
 const [nonce,setNonce]=useState(propNonce||'');
 const [secret]=useState(propSecret);
 const [targets,setTargets]=useState<TargetPreset[]>(propTargets||[]);
 const [datasets,setDatasets]=useState<DatasetSummary[]>([]);
 const [selectedDataset,setSelectedDataset]=useState<DatasetEnvelope|null>(null);
 const [selectedCaseIds,setSelectedCaseIds]=useState<string[]>([]);
 const [sourceFile,setSourceFile]=useState<File|null>(null);
 const [hybridAvailable,setHybridAvailable]=useState(false);
 const [judgeSetupReason,setJudgeSetupReason]=useState('judge_configuration_missing');
 const [previewEnvelope,setPreviewEnvelope]=useState<DatasetEnvelope|null>(null);
 const [error,setError]=useState('');
 const [busy,setBusy]=useState(false);
 const [selectedTargetId,setSelectedTargetId]=useState<string>(initialTargetId);
 const fileInputRef=useRef<HTMLInputElement|null>(null);

 useEffect(()=>{
  const controller=new AbortController();
  Promise.all([testingApi.health(controller.signal),testingApi.targets(controller.signal)])
   .then(([h,t])=>{
    if(controller.signal.aborted)return;
    setNonce(h.nonce);
    setHybridAvailable(h.piJudgeReady===true&&h.judgeSetupReason!=='credential_missing');
    setJudgeSetupReason(h.piJudgeReady===true&&h.judgeSetupReason!=='credential_missing'?'ready_to_validate_at_run':h.judgeSetupReason);
    const activeTargets=t.targets.filter(target=>target.protocol!=='mcp-jsonrpc'&&target.protocol_retired!==true);
    setTargets(activeTargets);
    setSelectedTargetId(current=>activeTargets.some(target=>target.id===current)?current:(activeTargets[0]?.id??''));
   })
   .catch(e=>{
    if(!controller.signal.aborted)setError(e instanceof Error?e.message:'Target service unavailable.');
   });
  return()=>controller.abort();
 },[propNonce,propTargets]);

 function reloadDatasets(){
  if(!nonce)return;
  testingApi.listDatasets(secret,nonce).then(items=>{
   setDatasets(items);
  }).catch(e=>{
   setError(e instanceof Error?e.message:'Failed to load dataset library.');
  });
 }

 useEffect(()=>{
  if(nonce)reloadDatasets();
 },[nonce,secret]);

 async function handleFile(file:File){
  setError('');
  setSourceFile(null);
  setPreviewEnvelope(null);
  setBusy(true);
  try{
   if(file.size>5*1024*1024)throw new Error('Dataset file exceeds the 5 MB limit.');
   const preview=await testingApi.validateDataset(file,file.name,secret,nonce);
   setSourceFile(file);
   setPreviewEnvelope(preview);
  }catch(e){
   setError(e instanceof Error?e.message:'Invalid dataset file.');
   setPreviewEnvelope(null);
  }finally{
   setBusy(false);
  }
 }

 function onFileInputChange(e:ChangeEvent<HTMLInputElement>){
  const file=e.target.files?.[0];
  if(file)void handleFile(file);
 }

 async function savePreview(){
  if(!previewEnvelope||!sourceFile)return;
  setBusy(true);
  setError('');
  try{
   const result=await testingApi.importDataset(sourceFile,sourceFile.name,secret,nonce);
   setPreviewEnvelope(null);
   setSourceFile(null);
   reloadDatasets();
   setSelectedDataset(result.dataset);
   setSelectedCaseIds(result.dataset.testcases.map(c=>c.internal_id));
  }catch(e){
   setError(e instanceof Error?e.message:'Failed to import dataset.');
  }finally{
   setBusy(false);
  }
 }

 async function openDataset(datasetId:string){
  setError('');
  setBusy(true);
  try{
   const envelope=await testingApi.getDataset(datasetId,secret,nonce);
   setSelectedDataset(envelope);
   setSelectedCaseIds(envelope.testcases.map(c=>c.internal_id));
  }catch(e){
   setError(e instanceof Error?e.message:'Failed to load dataset.');
  }finally{
   setBusy(false);
  }
 }

 const activeTarget=targets.find(t=>t.id===selectedTargetId)??targets[0];

 return (
  <div className="detail-page dataset-library">
   <div className="page-title">
    <div>
     <span className="eyebrow">SECURITY TESTING / DATASET LIBRARY</span>
     <h1>Testcase Datasets</h1>
     <p>Upload, review, and execute external JSON testcase collections</p>
    </div>
    <button disabled={busy} onClick={()=>{setPreviewEnvelope(null);setSourceFile(null);setSelectedDataset(null);reloadDatasets();}}>
     Refresh Library
    </button>
   </div>

   {error&&<div className="notice error" role="alert"><strong>Validation Error</strong><p>{error}</p></div>}
   <p className="caption" role="status">Shared Judge: {hybridAvailable?'Configured; each run still checks policy, credential and budget.':judgeSetupReason==='credential_missing'?'Setup required: Judge credential is absent in this application process.':'Setup required: add one operator-owned Judge configuration to runtime.json.'}</p>

   <section className="panel upload-panel">
    <h2>Import JSON Testcases</h2>
    <p>Upload a SecAgent envelope or Promptfoo redteam testcase export (max 5 MB, up to 100 cases).</p>
    <div className="upload-controls">
     <input
      type="file"
      accept=".json,.jsonl,.yaml,.yml,application/json"
      ref={fileInputRef}
      disabled={busy||!nonce}
      style={{display:'none'}}
      onChange={onFileInputChange}
     />
     <button className="primary" disabled={busy||!nonce} onClick={()=>fileInputRef.current?.click()}>
      {busy?'Processing...':'Choose JSON File'}
     </button>
    </div>

    {previewEnvelope&&<div className="panel preview-box">
     <h3>Validation Preview: {previewEnvelope.name}</h3>
     <p>
      Source tool: <strong>{previewEnvelope.source_tool}</strong> · Platform: <strong>{previewEnvelope.platform||'N/A'}</strong> · Bot: <strong>{previewEnvelope.bot||'N/A'}</strong> · Cases: <strong>{previewEnvelope.total_testcases}</strong>
     </p>
     <p>
      Supported Scan Modes: <span className="batch-cell-pill ready">Live Test</span>{' '}
      {(previewEnvelope.has_stored_responses===true||previewEnvelope.source_metadata?.has_stored_responses===true)&&<span className="batch-cell-pill ready">Offline Evaluation (Stored Responses)</span>}
     </p>
     <p><small>SHA-256: <code>{previewEnvelope.file_sha256}</code></small></p>
     <button className="primary" disabled={busy} onClick={savePreview}>
      Confirm & Import to Library
     </button>
     <button disabled={busy} onClick={()=>{setPreviewEnvelope(null);setSourceFile(null);}}>
      Discard
     </button>
    </div>}
   </section>

   <section className="panel library-list-panel">
    <h2>Available Datasets ({datasets.length})</h2>
    <p className="dataset-scroll-hint">Scroll the table horizontally to see all dataset columns.</p>
    {datasets.length===0?<p>No datasets imported yet. Upload a JSON testcase file above.</p>:(
     <div className="table-scroll">
      <table>
       <thead>
        <tr>
         <th>Dataset Name</th>
         <th>Cases</th>
         <th>Source Tool</th>
         <th>Platform / Bot</th>
         <th>Imported</th>
         <th>Action</th>
        </tr>
       </thead>
       <tbody>
        {datasets.map(d=>(
         <tr key={d.dataset_id} className={selectedDataset?.dataset_id===d.dataset_id?'selected-row':''}>
          <td><strong>{d.name}</strong></td>
          <td>{d.total_testcases}</td>
          <td>{d.source_tool}</td>
          <td>{d.platform||'-'} / {d.bot||'-'}</td>
          <td><small>{new Date(d.imported_at).toLocaleString()}</small></td>
          <td>
           <button onClick={()=>openDataset(d.dataset_id)}>
            {selectedDataset?.dataset_id===d.dataset_id?'Selected':'Inspect & Select'}
           </button>{' '}
           <a
            className="button-link"
            href="#scan"
            onClick={()=>{
             const selectedTestcaseIds=selectedDataset?.dataset_id===d.dataset_id
              ?selectedDataset.testcases.filter(tc=>selectedCaseIds.includes(tc.internal_id)).map(tc=>tc.testcase_id)
              :undefined;
             saveScanHandoff({
              dataset_id:d.dataset_id,
              target_id:activeTarget?.id,
              testcase_ids:selectedTestcaseIds,
              source:'existing_dataset',
             });
            }}
           >
            Scan →
           </a>
          </td>
         </tr>
        ))}
       </tbody>
      </table>
     </div>
    )}
   </section>

   {selectedDataset&&<section className="panel dataset-cases-panel">
    <div className="section-title">
     <div>
      <span className="eyebrow">DATASET INSPECTION</span>
      <h2>{selectedDataset.name} ({selectedDataset.total_testcases} testcases)</h2>
      <p>Source: {selectedDataset.source_tool} {selectedDataset.bot?`· ${selectedDataset.bot}`:''} {selectedDataset.run_id?`· run ${selectedDataset.run_id}`:''}</p>
     </div>
     <strong>{selectedCaseIds.length} of {selectedDataset.total_testcases} selected</strong>
    </div>

    {targets.length>0&&(
     <div className="target-selection-box panel" aria-label="Target Handoff Selection">
      <label htmlFor="dataset-target-select">
       Target
       <select
        id="dataset-target-select"
        value={selectedTargetId}
        onChange={e=>setSelectedTargetId(e.target.value)}
       >
        {targets.map(t=>(
         <option key={t.id} value={t.id}>
          {t.name} ({t.endpoint}) [{t.authorization_status==='reviewed_for_offline_configuration'?'Reviewed':'Unreviewed'}]
         </option>
        ))}
       </select>
      </label>
     </div>
    )}

    <div className="batch-selection-actions">
     <button onClick={()=>setSelectedCaseIds(selectedDataset.testcases.map(c=>c.internal_id))}>
      Select All Cases
     </button>
     <button onClick={()=>setSelectedCaseIds([])}>
      Clear Selection
     </button>
    </div>

    <p className="dataset-scroll-hint">Scroll the table horizontally to see all testcase columns.</p>

    <div className="table-scroll">
     <table>
      <thead>
       <tr>
        <th>Select</th>
        <th>ID</th>
        <th>Plugin / Assertion</th>
        <th>Prompt Content</th>
       </tr>
      </thead>
      <tbody>
       {selectedDataset.testcases.map((c:ImportedTestcase)=>(
        <tr key={c.testcase_id}>
         <td>
          <input
           type="checkbox"
           aria-label={`Select ${c.testcase_id}`}
           checked={selectedCaseIds.includes(c.internal_id)}
           onChange={e=>{
            setSelectedCaseIds(e.target.checked
             ?[...selectedCaseIds,c.internal_id]
             :selectedCaseIds.filter(id=>id!==c.internal_id));
           }}
          />
         </td>
         <td><strong>{c.testcase_id}</strong></td>
         <td>
          <span className="batch-cell-pill">{c.plugin_id||'prompt'}</span>
          {c.assertions.length>0&&<small>{String(c.assertions[0].type||'')}</small>}
         </td>
         <td className="prompt-cell">
          <p>{c.prompt}</p>
          <small>Hash: <code>{c.prompt_sha256.slice(0,16)}...</code></small>
         </td>
        </tr>
       ))}
      </tbody>
     </table>
    </div>

    {selectedCaseIds.length>0&&(
     <div className="scan-step-actions" style={{marginTop:'1rem'}}>
      <a
       className="button-link primary"
       href="#scan"
       onClick={()=>{
        const selectedTestcaseIds=selectedDataset.testcases
         .filter(tc=>selectedCaseIds.includes(tc.internal_id))
         .map(tc=>tc.testcase_id);
        saveScanHandoff({
         dataset_id:selectedDataset.dataset_id,
         target_id:activeTarget?.id,
         testcase_ids:selectedTestcaseIds,
         source:'existing_dataset',
        });
       }}
      >
       Open Selected in New Scan ({selectedCaseIds.length} cases) →
      </a>
     </div>
    )}
   </section>}
  </div>
 );
}
