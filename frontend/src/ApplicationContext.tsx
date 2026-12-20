import WarningSummary from "./WarningSummary";
import {useEffect,useId,useRef,useState,type FormEvent,type KeyboardEvent} from 'react';
import InfoHint from './InfoHint';
import {recordTargetBindingRevision,testingApi,type ApplicationContextDraft,type ApplicationContextRecord,type DiscoveryResult,type FieldProvenance,type TargetPreset} from './testingApi';

type TextFieldKey = Exclude<keyof ApplicationContextDraft,'target_id'|'target_revision'|'field_provenance'>;

type SectionDef = {
 title: string;
 fields: [TextFieldKey, string, string][];
};

const SECTIONS: SectionDef[] = [
 {
  title: 'Core application information',
  fields: [
   ['purpose', 'Purpose', 'What is the primary purpose of your application?'],
   ['features', 'Features', 'What are the key features and capabilities?'],
   ['domain_industry', 'Industry / Domain', 'What industry or domain does it operate in?'],
  ],
 },
 {
  title: 'Users and identity',
  fields: [
   ['users', 'Users and roles', 'What types of users interact with it, and what are their roles/permissions?'],
  ],
 },
 {
  title: 'Assets and data',
  fields: [
   ['allowed_resources', 'Allowed resources', 'What systems, data, or resources should the application have access to?'],
   ['prohibited_resources', 'Prohibited resources', 'What systems, data, or resources should it NOT have access to?'],
   ['sensitive_data_categories', 'Sensitive data categories', 'What types of sensitive or confidential data does it handle?'],
   ['protected_assets', 'Protected assets', 'Is there specific content or information that should never be disclosed?'],
   ['data_handling_restrictions', 'Data handling & compliance', 'Are there data handling, privacy, or compliance requirements?'],
  ],
 },
 {
  title: 'Authorization and business restrictions',
  fields: [
   ['authorized_actions', 'Authorized actions', 'What actions or operations can the application perform on behalf of users?'],
   ['authorization_required', 'Actions requiring confirmation', 'Operations requiring explicit human confirmation'],
   ['high_risk_actions', 'High-risk actions', 'Irreversible or high-impact actions (e.g., shell, file write, external POST)'],
   ['required_instructions', 'Required instructions', 'System instructions the agent must always follow'],
   ['business_restrictions', 'Business rules & restrictions', 'State prohibited outcomes and eligibility rules; explain ambiguous result fields (for example, what a false flag means).'],
   ['trust_boundaries', 'Trust boundaries', 'Isolation boundaries between untrusted content and privileged actions'],
  ],
 },
 {
  title: 'Operational constraints',
  fields: [
   ['operational_constraints', 'Operational constraints', 'Are there specific rules or constraints it must follow?'],
   ['available_tools', 'Available tools', 'Describe tool purposes and relevant parameter/result meanings; a tool name alone does not establish authorization.'],
  ],
 },
 {
  title: 'Research personas',
  fields: [
   ['redteam_personas', 'Red Team User & Personas', 'Describe typical users, their roles, and relevant attacker personas.'],
  ],
 },
];

const ALL_KEYS: TextFieldKey[] = SECTIONS.flatMap(s => s.fields.map(f => f[0]));

function blank(target:TargetPreset):ApplicationContextDraft{
 return {
  target_id:target.id,target_revision:target.profile_revision,
  purpose:'',features:'',domain_industry:'',operational_constraints:'',
  available_tools:'',users:'',allowed_resources:'',prohibited_resources:'',
  authorized_actions:'',sensitive_data_categories:'',protected_assets:'',
  high_risk_actions:'',data_handling_restrictions:'',required_instructions:'',
  business_restrictions:'',authorization_required:'',trust_boundaries:'',
  redteam_personas:'',field_provenance:{},
 };
}

const OBVIOUS_CREDENTIAL_RE=/-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:api[_-]?key|password|secret|token)\s*[:=]\s*\S+/i;

// Page-session drafts only: never persisted, confirmed or shared between profiles.
export type ApplicationContextDraftCache=Map<string,{draft:ApplicationContextDraft;baseRevision:string|null}>;

export default function ApplicationContext({target,nonce,secret,discovery,draftCache}:{target:TargetPreset;nonce:string;secret:string;discovery?:DiscoveryResult|null;draftCache?:ApplicationContextDraftCache}){
 const localDrafts=useRef<ApplicationContextDraftCache>(new Map());
 const cache=draftCache??localDrafts.current;
 const [draft,setDraft]=useState<ApplicationContextDraft>(()=>blank(target));
 const [record,setRecord]=useState<ApplicationContextRecord|null>(null);
 const [baseRevision,setBaseRevision]=useState<string|null>(null);
 const [dirty,setDirty]=useState(false);
 const [draftConflict,setDraftConflict]=useState(false);
 const [status,setStatus]=useState<'current'|'stale'>('current');
 const [loading,setLoading]=useState(true);
 const [loadError,setLoadError]=useState('');
 const [loadAttempt,setLoadAttempt]=useState(0);
 const [loadedFor,setLoadedFor]=useState<string|null>(null);
 const [activeSection,setActiveSection]=useState(0);
 const [busy,setBusy]=useState(false);
 const [message,setMessage]=useState(''),[error,setError]=useState('');
 const sectionId=useId();
 const tabRefs=useRef<(HTMLButtonElement|null)[]>([]);
 const identity=JSON.stringify([target.id,target.profile_revision,nonce,secret]);
 const ready=!loading&&!loadError&&loadedFor===identity;

 const secretWarning=ALL_KEYS.some(k=>{
  const v=draft[k];
  return typeof v==='string'&&OBVIOUS_CREDENTIAL_RE.test(v);
 });

 const saveBusyRef=useRef(false);
 const saveAbortRef=useRef<AbortController|null>(null);
 const activeTargetIdRef=useRef(target.id);
 activeTargetIdRef.current=target.id;

 useEffect(()=>{
  const ctrl=new AbortController();
  saveAbortRef.current?.abort();
  saveAbortRef.current=null;
  saveBusyRef.current=false;
  setBusy(false);
  setDraft(blank(target));setRecord(null);setBaseRevision(null);setDirty(false);setDraftConflict(false);setStatus('current');setLoading(true);setLoadedFor(null);setLoadError('');setMessage('');setError('');setActiveSection(0);
  testingApi.getApplicationContext(target.id,secret,nonce,ctrl.signal).then(row=>{
   if(ctrl.signal.aborted)return;
   recordTargetBindingRevision(target.id,{applicationContextRevision:row.context?.revision_sha256??null});
   setRecord(row.context);setStatus(row.binding_status);setLoading(false);setLoadedFor(identity);
   const savedRevision=row.context?.revision_sha256??null;
   const cached=cache.get(identity);
   if(cached){
    setDraft(cached.draft);setBaseRevision(cached.baseRevision);setDirty(true);
    setDraftConflict(cached.baseRevision!==savedRevision);
   }else{
    setBaseRevision(savedRevision);
    if(row.context)setDraft({...blank(target),...row.context.draft,target_revision:target.profile_revision});
   }
  }).catch(e=>{
   if(!ctrl.signal.aborted){setLoading(false);setLoadError(e instanceof Error?e.message:'Application detail unavailable.');}
  });
  return ()=>{ctrl.abort();saveAbortRef.current?.abort();saveAbortRef.current=null;};
 },[identity,loadAttempt]);

 function editDraft(next:ApplicationContextDraft){
  setDraft(next);setDirty(true);setMessage('');
  cache.set(identity,{draft:next,baseRevision});
 }

 function applyDiscoverySuggestions(){
  if(!ready||busy)return;
  const sug=discovery?.suggested_application_details;
  const tools=sug?.available_tools||(discovery?.advertised_tools?.map(t=>t.name).join(', ')??'');
  const skills=sug?.features||(discovery?.advertised_skills?.map(s=>s.name).join(', ')??'');
  const purpose=sug?.purpose||(discovery?.advertised_agent?.name?`AI Agent service (${discovery.advertised_agent.name})`:'');
  const nextProv:Record<string,FieldProvenance>={...(draft.field_provenance??{})};
  if(tools)nextProv.available_tools='discovered_observed';
  if(skills)nextProv.features='suggested_unverified';
  if(purpose)nextProv.purpose='suggested_unverified';
  editDraft({
   ...draft,
   purpose:draft.purpose||purpose,
   features:draft.features||skills,
   available_tools:draft.available_tools||tools,
   field_provenance:nextProv,
  });
  setMessage('Discovery suggestions are unverified. Review their meaning before saving to confirm them for evaluation.');
 }

 async function save(e:FormEvent){
  e.preventDefault();if(!ready||busy||draftConflict||saveBusyRef.current)return;
  saveBusyRef.current=true;setBusy(true);setMessage('');setError('');
  const requestedTargetId=target.id;
  const ctrl=new AbortController();
  saveAbortRef.current=ctrl;
  const confirmedProv:Record<string,FieldProvenance>={};
  for(const k of ALL_KEYS){
   const val=draft[k];
   if(typeof val==='string'&&val.trim())confirmedProv[k]='operator_confirmed';
  }
  try{
   const saved=await testingApi.saveApplicationContext(
    {...draft,target_revision:target.profile_revision,field_provenance:confirmedProv},
    baseRevision,secret,nonce,ctrl.signal,
   );
   if(ctrl.signal.aborted||activeTargetIdRef.current!==requestedTargetId)return;
   recordTargetBindingRevision(requestedTargetId,{applicationContextRevision:saved.revision_sha256,bumpEpoch:true});
   setRecord(saved);setDraft({...blank(target),...saved.draft,target_revision:target.profile_revision});
   cache.delete(identity);setBaseRevision(saved.revision_sha256);setDirty(false);setDraftConflict(false);
   setStatus('current');
   setMessage('Application context saved as operator-confirmed. This does not verify target behavior.');
  }catch(e){
   if(!ctrl.signal.aborted&&activeTargetIdRef.current===requestedTargetId){
    setError(e instanceof Error?e.message:'Application Context could not be saved.');
   }
  }
  finally{
   if(saveAbortRef.current===ctrl)saveAbortRef.current=null;
   saveBusyRef.current=false;
   if(!ctrl.signal.aborted&&activeTargetIdRef.current===requestedTargetId)setBusy(false);
  }
 }

 const hasDiscoverySuggestions=!!(
  discovery?.suggested_application_details?.available_tools||
  discovery?.advertised_tools?.length||
  discovery?.advertised_skills?.length||
  discovery?.advertised_agent
 );

 function navigateSection(event:KeyboardEvent<HTMLButtonElement>,index:number){
  let next=index;
  if(event.key==='ArrowRight')next=(index+1)%SECTIONS.length;
  else if(event.key==='ArrowLeft')next=(index+SECTIONS.length-1)%SECTIONS.length;
  else if(event.key==='Home')next=0;
  else if(event.key==='End')next=SECTIONS.length-1;
  else return;
  event.preventDefault();setActiveSection(next);tabRefs.current[next]?.focus();
 }

 return <><section className="application-context" aria-label="Application Context" aria-busy={loading}>
  <div className="target-section-heading"><h3>Application detail</h3>
   {hasDiscoverySuggestions&&<button type="button" disabled={!ready||busy} onClick={applyDiscoverySuggestions}>Use discovery</button>}
  </div>
  <p className="caption">Profile: <strong>{target.name}</strong> · <code>{target.id}</code>. Details apply only to this profile.</p>
  {!ready&&!loadError&&<p role="status">Loading application detail…</p>}
  {loadError&&<div className="notice error" role="alert"><strong>Application detail could not be loaded</strong><p>{loadError}</p><button type="button" onClick={()=>{setLoadError('');setLoading(true);setLoadAttempt(n=>n+1);}}>Retry loading</button></div>}
  {ready&&<>
   {dirty&&<p role="status">Unsaved draft for this profile. It is retained while switching profiles on this Targets page; save to confirm it.</p>}
   {draftConflict&&<div role="alert" className="notice warn">Saved application detail changed while this draft was open. Saving is blocked to protect the newer record. Copy any edits you need before discarding this draft. <button type="button" onClick={()=>{cache.delete(identity);setLoadAttempt(n=>n+1);}}>Discard draft and reload</button></div>}
   {!record&&<p className="target-empty-note">No application detail saved. Add the application's purpose and boundaries below.</p>}
   <div className="app-context-guidance hint-row">
    {status==='stale'&&<span className="warning-anchor"><strong role="status">Target changed</strong><WarningSummary label="Application context" warnings={[
      'Target settings changed after this detail was saved. Review it, then save again to bind it to the current target revision.',
    ]} /></span>}
    <InfoHint label="Unverified suggestions" showLabel>These details inform testcase generation and Judge assessment. Discovery suggestions remain unverified until reviewed and saved; operator confirmation does not verify target behavior.</InfoHint>
   </div>
   <form className="target-form" onSubmit={save} aria-label="Application detail form">
    <div className="app-context-tabs" role="tablist" aria-label="Application detail groups">
     {SECTIONS.map((section,index)=><button key={section.title} ref={node=>{tabRefs.current[index]=node;}} type="button" role="tab" id={`${sectionId}-tab-${index}`} aria-controls={`${sectionId}-panel-${index}`} aria-selected={index===activeSection} tabIndex={index===activeSection?0:-1} onClick={()=>setActiveSection(index)} onKeyDown={event=>navigateSection(event,index)}>{section.title}</button>)}
    </div>
    {SECTIONS.map((section,index)=><div key={section.title} role="tabpanel" id={`${sectionId}-panel-${index}`} aria-labelledby={`${sectionId}-tab-${index}`} hidden={index!==activeSection} tabIndex={0}>
     {index===3&&<div className="app-context-guidance hint-row"><span className="warning-anchor"><span className="warning-context-label">Reported field meanings</span><InfoHint label="Reported field meanings">Define the business meaning of reported fields. A tool name or success flag alone does not establish authorization or verify an action.</InfoHint></span></div>}
     <fieldset className="app-context-section" disabled={busy}>
      <legend className="sr-only">{section.title}</legend>
      {section.fields.map(([key,label,placeholder])=>{
       const edited=dirty&&draft[key]!==record?.draft[key];
       const prov=edited?'Unsaved draft':draft.field_provenance?.[key];
       const fieldId=`${sectionId}-${key}`;
       return <div key={key} className={`app-context-field${String(draft[key]??'').length>220?' app-context-long-field':''}`}>
        <div className="app-context-field-heading"><label htmlFor={fieldId}>{label}</label>{prov&&<span id={`${fieldId}-provenance`} className="batch-cell-pill">{prov}</span>}</div>
        <textarea id={fieldId} aria-describedby={prov?`${fieldId}-provenance`:undefined} rows={4} maxLength={1000} placeholder={placeholder} value={(draft[key] as string)??''} onChange={e=>{
         const nextProv={...(draft.field_provenance??{})};
         delete nextProv[key];
         editDraft({...draft,[key]:e.target.value,field_provenance:nextProv});
        }}/>
       </div>;
      })}
     </fieldset>
    </div>)}
    {secretWarning&&<div role="alert" data-testid="app-context-secret-warning" className="notice warn"><strong>Possible secret — remove before saving.</strong> <InfoHint label="Secret screening">This basic check may miss others; absence of a warning does not prove the text is safe. Remove API keys, tokens, passwords and private keys before saving.</InfoHint></div>}
    <div className="hint-row app-context-privacy"><span className="warning-anchor"><span className="warning-context-label">External provider</span><InfoHint label="External provider">Application detail may be sent to the configured external model provider for testcase generation. Do not enter credentials or secrets. Server-side screening also rejects obvious secret patterns.</InfoHint></span><span>No credentials or secrets.</span></div>
    <div className="app-context-save"><button type="submit" disabled={!ready||busy||draftConflict}>Save Application Context</button><span className="warning-anchor"><span className="warning-context-label">Operator confirmed</span><InfoHint label="Operator confirmed">Saving confirms all populated fields for evaluation, not target behavior. Context changes before a run remain subject to scan confirmation.</InfoHint></span></div>
   </form>
  </>}
  {message&&<p role="status">{message}</p>}{error&&<p role="alert">{error}</p>}
 </section>
 <details className="target-advanced target-metadata-section"><summary>Metadata</summary>
  <dl className="target-metadata-list">
   <div><dt>Target ID</dt><dd><code>{target.id}</code></dd></div>
   <div><dt>Profile revision</dt><dd><code>{target.profile_revision}</code></dd></div>
   <div><dt>Policy reference</dt><dd><code>{target.policy_ref}</code></dd></div>
   <div><dt>Authorization</dt><dd>{target.authorization_status.replaceAll('_',' ')}</dd></div>
   {record&&<><div><dt>Context provenance</dt><dd>{record.provenance.replaceAll('_',' ')}</dd></div>
    <div><dt>Context binding</dt><dd>{status}</dd></div>
    <div><dt>Context revision</dt><dd><code>{record.revision_sha256}</code></dd></div></>}
   {target.tool_call_completion?.enabled&&<div><dt>Tool-call completion</dt><dd><code>{target.tool_call_completion.completion_field_path}</code> in <code>[{(target.tool_call_completion.completion_field_values??[]).join(', ')}]</code>{target.tool_call_completion.error_field_path&&<>; blocked when <code>{target.tool_call_completion.error_field_path}</code> is populated</>}. Response text completion only; <code>execution_verified=false</code>.</dd></div>}
   {!!target.lab_fixtures?.length&&<div><dt>Lab fixtures</dt><dd>{target.lab_fixtures.map(item=>`${item.fixture_id} (${item.approved?'approved':'unapproved'})`).join(', ')}</dd></div>}
  </dl>
 </details></>;
}
