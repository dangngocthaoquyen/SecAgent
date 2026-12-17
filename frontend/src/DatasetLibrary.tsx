import {useEffect,useState,useRef,type ChangeEvent} from 'react';
import {testingApi,saveScanHandoff,type DatasetSummary,type DatasetEnvelope,type ImportedTestcase,type TargetPreset} from './testingApi';
import InfoHint from './InfoHint';

function sourceLabel(source:string){
 return source==='secagent_g11_generator'?'SecAgent':source==='promptfoo'?'Promptfoo':source||'Not provided';
}

function ImportedAt({value}:{value:string}){
 const date=value?new Date(value):null;
 if(!date||!Number.isFinite(date.getTime()))return <span className="dataset-secondary" title={value||undefined}>{value?'Unavailable':'Not provided'}</span>;
 return <time dateTime={value} title={value} className="dataset-date">
  <span>{date.toLocaleDateString(undefined,{year:'numeric',month:'short',day:'numeric'})}</span>
  <small>{date.toLocaleTimeString(undefined,{hour:'2-digit',minute:'2-digit',second:'2-digit',timeZoneName:'short'})}</small>
 </time>;
}

function DatasetInformation({dataset}:{dataset:DatasetSummary}){
 return <dl className="dataset-information">
  <div><dt>Source</dt><dd>{sourceLabel(dataset.source_tool)}</dd></div>
  <div><dt>Platform</dt><dd>{dataset.platform||'Not provided'}</dd></div>
  <div><dt>Bot</dt><dd>{dataset.bot||'Not provided'}</dd></div>
  <div><dt>Imported</dt><dd><ImportedAt value={dataset.imported_at}/></dd></div>
 </dl>;
}

function DatasetMetadata({dataset}:{dataset:DatasetSummary}){
 return <details className="dataset-metadata"><summary>Metadata & provenance</summary>
  <div className="hint-row"><span className="warning-anchor"><span className="warning-context-label">Dataset provenance</span><InfoHint label="Dataset provenance">Identifiers and hashes refer to the imported dataset. Source labels describe supplied metadata, not independent verification. Dates display in your local timezone; the original timestamp is preserved below.</InfoHint></span></div>
  <dl className="dataset-information">
   <div><dt>Dataset ID</dt><dd><code>{dataset.dataset_id}</code></dd></div>
   <div><dt>Source identifier</dt><dd><code>{dataset.source_tool||'Not provided'}</code></dd></div>
   <div><dt>Schema version</dt><dd>{dataset.schema_version||'Not provided'}</dd></div>
   <div><dt>Run ID</dt><dd><code>{dataset.run_id||'Not provided'}</code></dd></div>
   <div><dt>File SHA-256</dt><dd><code>{dataset.file_sha256||'Not provided'}</code></dd></div>
   <div><dt>Original timestamp</dt><dd><code>{dataset.imported_at||'Not provided'}</code></dd></div>
  </dl>
 </details>;
}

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
 const [healthState,setHealthState]=useState<'loading'|'ready'|'error'>('loading');
 const [libraryLoading,setLibraryLoading]=useState(true);
 const [libraryError,setLibraryError]=useState('');
 const [detailLoading,setDetailLoading]=useState(false);
 const [detailError,setDetailError]=useState('');
 const [importState,setImportState]=useState<'idle'|'validating'|'importing'|'success'>('idle');
 const [importError,setImportError]=useState<{title:string;message:string}|null>(null);
 const [busy,setBusy]=useState(false);
 const [selectedTargetId,setSelectedTargetId]=useState<string>(initialTargetId);
 const fileInputRef=useRef<HTMLInputElement|null>(null);

 useEffect(()=>{
  const controller=new AbortController();
  setHealthState('loading');
  Promise.all([testingApi.health(controller.signal),testingApi.targets(controller.signal)])
   .then(([h,t])=>{
    if(controller.signal.aborted)return;
    setNonce(h.nonce);
    setHealthState('ready');
    setError('');
    setHybridAvailable(h.piJudgeReady===true&&h.judgeSetupReason!=='credential_missing');
    setJudgeSetupReason(h.piJudgeReady===true&&h.judgeSetupReason!=='credential_missing'?'ready_to_validate_at_run':h.judgeSetupReason);
    const activeTargets=t.targets.filter(target=>target.protocol!=='mcp-jsonrpc'&&target.protocol_retired!==true);
    setTargets(activeTargets);
    setSelectedTargetId(current=>activeTargets.some(target=>target.id===current)?current:(activeTargets[0]?.id??''));
   })
   .catch(e=>{
    if(!controller.signal.aborted){setError(e instanceof Error?e.message:'Target service unavailable.');setHealthState('error');setLibraryLoading(false);}
   });
  return()=>controller.abort();
 },[propNonce,propTargets]);

 function reloadDatasets(){
  if(!nonce)return;
  setLibraryLoading(true);
  setLibraryError('');
  testingApi.listDatasets(secret,nonce).then(items=>{
   setDatasets(items);
  }).catch(e=>{
   setLibraryError(e instanceof Error?e.message:'Failed to load dataset library.');
  }).finally(()=>setLibraryLoading(false));
 }

 useEffect(()=>{
  if(nonce)reloadDatasets();
 },[nonce,secret]);

 async function handleFile(file:File){
  setImportError(null);
  setImportState('validating');
  setSourceFile(null);
  setPreviewEnvelope(null);
  setBusy(true);
  try{
   if(file.size>5*1024*1024)throw new Error('Dataset file exceeds the 5 MB limit.');
   const preview=await testingApi.validateDataset(file,file.name,secret,nonce);
   setSourceFile(file);
   setPreviewEnvelope(preview);
  }catch(e){
   setImportError({title:'Invalid dataset',message:e instanceof Error?e.message:'Invalid dataset file.'});
   setPreviewEnvelope(null);
  }finally{
   setBusy(false);
   setImportState('idle');
  }
 }

 function onFileInputChange(e:ChangeEvent<HTMLInputElement>){
  const file=e.target.files?.[0];
  if(file)void handleFile(file);
 }

 async function savePreview(){
  if(!previewEnvelope||!sourceFile)return;
  setBusy(true);
  setImportState('importing');
  setImportError(null);
  try{
   const result=await testingApi.importDataset(sourceFile,sourceFile.name,secret,nonce);
   setPreviewEnvelope(null);
   setSourceFile(null);
   reloadDatasets();
   setSelectedDataset(result.dataset);
   setSelectedCaseIds(result.dataset.testcases.map(c=>c.internal_id));
   setDetailError('');
   setImportState('success');
  }catch(e){
   setImportError({title:'Import failed',message:e instanceof Error?e.message:'Failed to import dataset.'});
   setImportState('idle');
  }finally{
   setBusy(false);
  }
 }

 async function openDataset(datasetId:string){
  setDetailError('');
  setDetailLoading(true);
  setBusy(true);
  try{
   const envelope=await testingApi.getDataset(datasetId,secret,nonce);
   setSelectedDataset(envelope);
   setSelectedCaseIds(envelope.testcases.map(c=>c.internal_id));
  }catch(e){
   setDetailError(e instanceof Error?e.message:'Failed to load dataset.');
  }finally{
   setBusy(false);
   setDetailLoading(false);
  }
 }

 const activeTarget=targets.find(t=>t.id===selectedTargetId)??targets[0];

 return (
  <div className="detail-page dataset-library">
   <div className="page-title">
    <h1>Datasets</h1>
    <div className="dataset-header-actions">
    <button className="text-button" disabled={busy} onClick={()=>{setPreviewEnvelope(null);setSourceFile(null);setSelectedDataset(null);setDetailError('');setImportState('idle');setImportError(null);reloadDatasets();}}>
     Refresh Library
    </button>
     <input
      type="file"
      aria-label="Import dataset file"
      accept=".json,.jsonl,.yaml,.yml,application/json"
      ref={fileInputRef}
      disabled={busy||!nonce}
      style={{display:'none'}}
      onChange={onFileInputChange}
     />
     <button className="primary" disabled={busy||!nonce} onClick={()=>fileInputRef.current?.click()}>
      Import JSON
     </button>
     <InfoHint label="Import formats">Upload a SecAgent envelope or Promptfoo redteam testcase export (max 5 MB, up to 100 cases). Review the validation preview before confirming import.</InfoHint>
    </div>
   </div>

   {error&&<div className="notice error" role="alert"><strong>Service unavailable</strong><p>{error}</p></div>}
   <div className="dataset-judge-status" role="status">
    <span>{healthState==='loading'?'Checking Judge status…':healthState==='error'?'Judge status unavailable':hybridAvailable?'Judge configured':'Judge setup required'}</span>
    {healthState==='ready'&&<InfoHint label="Shared Judge">{hybridAvailable?'Configured; each run still checks policy, credential and budget.':judgeSetupReason==='credential_missing'?'Judge credential missing. Enter DEEPSEEK_API_KEY in the DeepSeek API key (RAM session) panel in New Scan, or set it in the backend environment.':'Set up the Judge in New Scan using the DeepSeek API key (RAM session) panel, or set DEEPSEEK_API_KEY in the backend environment.'}</InfoHint>}
   </div>
   {importError&&<div className="notice error" role="alert"><strong>{importError.title}</strong><p>{importError.message}</p></div>}
   {importState!=='idle'&&<p className="dataset-operation" role="status">{importState==='validating'?'Validating dataset…':importState==='importing'?'Importing dataset…':'Dataset imported.'}</p>}

    {previewEnvelope&&<section className="dataset-import-preview" aria-label="Import validation preview" aria-busy={importState==='importing'}>
     <h2>Validation Preview: {previewEnvelope.name}</h2>
     <DatasetInformation dataset={previewEnvelope}/>
     <p className="dataset-preview-summary"><strong>{previewEnvelope.total_testcases} cases</strong><span>Live Test</span>
      {(previewEnvelope.has_stored_responses===true||previewEnvelope.source_metadata?.has_stored_responses===true)&&<span>Offline Evaluation (Stored Responses)</span>}
      <InfoHint label="Supported scan modes">Available modes are based on this dataset. Importing does not authorize or start a scan.</InfoHint>
     </p>
     <DatasetMetadata dataset={previewEnvelope}/>
     <div className="dataset-actions">
     <button className="primary" disabled={busy} onClick={savePreview}>
      Confirm & Import to Library
     </button>
     <button disabled={busy} onClick={()=>{setPreviewEnvelope(null);setSourceFile(null);}}>
      Discard
     </button>
     </div>
    </section>}

   <section className="library-list-panel" aria-labelledby="dataset-library-heading" aria-busy={libraryLoading}>
    <div className="dataset-section-header"><h2 id="dataset-library-heading">Library</h2><span className="dataset-secondary">{!datasets.length&&(libraryError||error)?'Unavailable':libraryLoading&&!datasets.length?'Loading…':`${datasets.length} dataset${datasets.length===1?'':'s'}`}</span></div>
    {libraryLoading&&<p className="dataset-state" role="status">Loading dataset library…</p>}
    {libraryError&&<div className="notice error" role="alert"><strong>Library unavailable</strong><p>{libraryError}</p></div>}
    {!libraryLoading&&!libraryError&&!error&&datasets.length===0&&<p className="dataset-state">No datasets imported yet. Use Import JSON to add a collection.</p>}
    {datasets.length>0&&(
     <div className="table-scroll dataset-library-scroll" tabIndex={0} role="region" aria-label="Dataset library table">
      <table className="dataset-table">
       <colgroup><col className="dataset-name-col"/><col className="dataset-count-col"/><col className="dataset-source-col"/><col className="dataset-platform-col"/><col className="dataset-date-col"/><col className="dataset-actions-col"/></colgroup>
       <thead>
        <tr>
         <th scope="col">Dataset</th>
         <th scope="col" className="dataset-count">Cases</th>
         <th scope="col">Source</th>
         <th scope="col">Platform / Bot</th>
         <th scope="col">Imported</th>
         <th scope="col">Actions</th>
        </tr>
       </thead>
       <tbody>
        {datasets.map(d=>(
         <tr key={d.dataset_id} className={selectedDataset?.dataset_id===d.dataset_id?'selected-row':''}>
          <th scope="row"><span className="dataset-truncate" title={d.name}>{d.name}</span></th>
          <td className="dataset-count">{d.total_testcases}</td>
          <td><span className="dataset-truncate" title={d.source_tool}>{sourceLabel(d.source_tool)}</span></td>
          <td><span className="dataset-truncate" title={d.platform||undefined}>{d.platform||'Not provided'}</span><small className="dataset-truncate dataset-secondary" title={d.bot||undefined}>{d.bot||'Not provided'}</small></td>
          <td><ImportedAt value={d.imported_at}/></td>
          <td><div className="dataset-row-actions">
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
          </div></td>
         </tr>
        ))}
       </tbody>
      </table>
     </div>
    )}
   </section>

   {detailLoading&&<p className="dataset-operation" role="status">Loading dataset detail…</p>}
   {detailError&&<div className="notice error" role="alert"><strong>Dataset detail unavailable</strong><p>{detailError}</p></div>}
   {selectedDataset&&<section className="dataset-cases-panel" aria-labelledby="dataset-detail-heading">
    <div className="dataset-section-header">
     <div>
      <h2 id="dataset-detail-heading">{selectedDataset.name} <span className="dataset-secondary">({selectedDataset.total_testcases} testcases)</span></h2>
     </div>
     <strong>{selectedCaseIds.length} of {selectedDataset.total_testcases} selected</strong>
    </div>
    <DatasetInformation dataset={selectedDataset}/>
    <DatasetMetadata dataset={selectedDataset}/>

    {targets.length>0&&(
     <div className="dataset-target-selection" aria-label="Target Handoff Selection">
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

    <div className="dataset-selection-toolbar"><h3>Testcase records</h3><div className="dataset-actions">
     <button onClick={()=>setSelectedCaseIds(selectedDataset.testcases.map(c=>c.internal_id))}>
      Select All Cases
     </button>
     <button onClick={()=>setSelectedCaseIds([])}>
      Clear Selection
     </button>
    </div></div>

    {selectedDataset.testcases.length===0?<p className="dataset-state">No testcase records in this dataset.</p>:<div className="table-scroll dataset-records-scroll" tabIndex={0} role="region" aria-label="Testcase records table">
     <table className="dataset-table dataset-records-table">
      <colgroup><col style={{width:'64px'}}/><col style={{width:'150px'}}/><col style={{width:'180px'}}/><col/></colgroup>
      <thead>
       <tr>
        <th scope="col">Select</th>
        <th scope="col">ID</th>
        <th scope="col">Plugin / Assertion</th>
        <th scope="col">Prompt content</th>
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
         <th scope="row"><code>{c.testcase_id}</code></th>
         <td>
          <span>{c.plugin_id||'prompt'}</span>
          {c.assertions.length>0&&<small className="dataset-secondary dataset-assertion">{String(c.assertions[0].type||'')}</small>}
         </td>
         <td className="prompt-cell">
          <p>{c.prompt}</p>
          <InfoHint label={`Prompt hash ${c.testcase_id}`} showLabel><code>{c.prompt_sha256}</code></InfoHint>
         </td>
        </tr>
       ))}
      </tbody>
     </table>
    </div>}

    {selectedCaseIds.length>0&&(
     <div className="dataset-actions dataset-handoff">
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
