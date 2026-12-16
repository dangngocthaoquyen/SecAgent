import WarningSummary from "./WarningSummary";
import { useCallback,useEffect,useRef,useState } from 'react';
import { testingApi,draftFor,saveScanHandoff,type TargetPreset,type ValidationResult } from './testingApi';
import TargetManager,{targetKey,type ConnectionState} from './TargetManager';
import InfoHint from './InfoHint';
import { Facts,value } from './EvidenceViews';
const LEGACY_PLATFORM = '__legacy_platform__';
function platformOf(target:TargetPreset){return target.platform_id??LEGACY_PLATFORM;}
export default function TargetConfiguration({initialTargetId='',onSelectDataset}:{initialTargetId?:string;onSelectDataset?:(id:string)=>void}={}){
 const [catalog,setCatalog]=useState<TargetPreset[]|null>(null),[protocols,setProtocols]=useState<{id:string;state:string}[]>([]),[credentialAliases,setCredentialAliases]=useState<string[]>([]),[credentialAliasAvailability,setCredentialAliasAvailability]=useState<Record<string,string>>({}),[nonce,setNonce]=useState(''),[platform,setPlatform]=useState(''),[selected,setSelected]=useState(''),[model,setModel]=useState(''),[timeout,setTimeout]=useState(30),[error,setError]=useState(''),[result,setResult]=useState<ValidationResult|null>(null),[busy,setBusy]=useState(false),[revision,setRevision]=useState(0);
 const [discoveryFlowActive,setDiscoveryFlowActive]=useState(false);
 const [connection,setConnection]=useState<{key:string;state:ConnectionState}|null>(null);
 const updateConnection=useCallback((key:string,state:ConnectionState)=>setConnection({key,state}),[]);
 const [evidenceEnabled,setEvidenceEnabled]=useState(false);
 const [managementEnabled,setManagementEnabled]=useState(false);
 const [localSingleUser,setLocalSingleUser]=useState(false);
 const pending=useRef<AbortController|null>(null),desiredTarget=useRef(initialTargetId);const target=catalog?.find(t=>t.id===selected);
 const platforms=Array.from(new Map(catalog?.map(t=>[platformOf(t),t.platform_name??'Configured targets'])??[]).entries());
 const available=catalog?.filter(t=>platformOf(t)===platform)??[];
 function invalidate(){pending.current?.abort();setBusy(false);setResult(null);setError('');}
 useEffect(()=>{const c=new AbortController();setError('');setResult(null);Promise.all([testingApi.health(c.signal),testingApi.targets(c.signal)]).then(([h,r])=>{if(c.signal.aborted)return;const first=r.targets.find(t=>t.id===desiredTarget.current)??r.targets[0];desiredTarget.current='';setNonce(h.nonce);setEvidenceEnabled(h.evidenceSourcesEnabled===true);setManagementEnabled(h.managementEnabled);if(!h.managementEnabled)setDiscoveryFlowActive(false);setLocalSingleUser(h.localSingleUser);setCatalog(r.targets);setProtocols(r.protocols);setCredentialAliases(r.credential_aliases??[]);setCredentialAliasAvailability(r.credential_alias_availability??{});setPlatform(first?platformOf(first):'');setSelected(first?.id??'');setModel(first?.default_model??'');setTimeout(first?.timeout_default??30);}).catch(e=>{if(!c.signal.aborted)setError(e.message);});return()=>{c.abort();pending.current?.abort();};},[revision]);
 function selectPlatform(id:string){invalidate();const first=catalog?.find(t=>platformOf(t)===id);desiredTarget.current=first?.id??'';setPlatform(id);setSelected(first?.id??'');setModel(first?.default_model??'');setTimeout(first?.timeout_default??30);}
 function select(id:string){desiredTarget.current=id;invalidate();const t=catalog?.find(t=>t.id===id);setSelected(id);setModel(t?.default_model??'');setTimeout(t?.timeout_default??30);}
 async function validate(){if(!target||!nonce)return;invalidate();const c=new AbortController();pending.current=c;setBusy(true);try{const r=await testingApi.validate(draftFor(target,model,timeout),nonce,c.signal);if(!c.signal.aborted){if(r.target_id!==target.id||r.profile_revision!==target.profile_revision)throw Error('Workflow API returned a different profile. Reload the catalog.');setResult(r);}}catch(e){if(!c.signal.aborted)setError((e as Error).message);}finally{if(!c.signal.aborted)setBusy(false);}}
 // This endpoint validates configuration only; it never contacts the Target.
 useEffect(()=>{if(target&&nonce)void validate();return()=>pending.current?.abort();},[target,nonce,model,timeout]);
 const approvalRequired=result?.errors.length===1&&result.errors[0]==='operator_review_required';
 const retiredProtocol=target?.protocol==='mcp-jsonrpc'||target?.protocol_retired===true;
 const feedback=retiredProtocol?'Retired':busy?'Checking':!result?'Configuration not validated':approvalRequired?'Authorization pending':result.configuration_status==='valid'?'Configuration valid':'Configuration invalid';
 const settingsMatch=!!target&&model===target.default_model&&timeout===target.timeout_default;
 const connectionState=settingsMatch&&connection?.key===targetKey(target)?connection.state:'Not checked';
 const ready=!retiredProtocol&&result?.configuration_status==='valid'&&connectionState==='Connected';
 const responseScope=target?.protocol==='openai-chat'||target?.protocol==='http-json';
 const configValid=!retiredProtocol&&result?.configuration_status==='valid';
 return <div className="detail-page target-configuration">
  <div className="page-title"><h1>Targets</h1><button className="text-button" onClick={()=>{invalidate();desiredTarget.current=selected;setRevision(n=>n+1);}}>Reload</button></div>
  {error&&<div className="notice error" role="alert"><strong>Configuration unavailable</strong><p>{error}</p></div>}
  {!catalog&&!error&&<p role="status">Loading target catalog...</p>}
  {catalog&&<section className="panel target-main" aria-label="Target selection and connection">
   <TargetManager initialConnect={false} existingSelector={!!catalog.length&&<div className="target-selection">
    <div><label htmlFor="target-platform">Platform</label><select id="target-platform" value={platform} onChange={e=>selectPlatform(e.target.value)}>{platforms.map(([id,name])=><option key={id} value={id}>{value(name)}</option>)}</select></div>
    <div><div className="warning-anchor"><label htmlFor="target-preset">Target</label>{target&&!discoveryFlowActive&&<WarningSummary label="Target limitations" warnings={target.limitations.map(s=>value(s))} />}</div><select id="target-preset" value={selected} onChange={e=>select(e.target.value)}>{available.map(t=><option key={t.id} value={t.id}>{value(t.name)}</option>)}</select></div>
   </div>} existingTargetIds={catalog.map(t=>t.id)} existingProfiles={catalog} credentialAliases={credentialAliases} credentialAliasAvailability={credentialAliasAvailability} evidenceEnabled={evidenceEnabled} enabled={managementEnabled} localSingleUser={localSingleUser} nonce={nonce} target={target} settingsMatch={settingsMatch} configurationInvalid={!!result&&result.configuration_status==='invalid'&&!approvalRequired} onConnectionChange={updateConnection} onDiscoveryFlowChange={active=>{setDiscoveryFlowActive(active);if(active){invalidate();setConnection(null);}}} onChanged={id=>{invalidate();desiredTarget.current=id;setRevision(n=>n+1);}}/>
   {!discoveryFlowActive&&catalog.length===0&&<div className="target-empty"><h2>No targets yet</h2></div>}
  </section>}
  {target&&!discoveryFlowActive&&<>
   {!evidenceEnabled&&<div className="target-evidence-unavailable" role="status"><strong>Evidence sources</strong><span>Unavailable · {responseScope?'Response only':'Retired target'}</span></div>}
   <details className="panel target-fold" key={`advanced-${targetKey(target)}`}>
    <summary>Advanced Settings</summary>
    <div className="target-form">
     <label>Draft model<select value={model} onChange={e=>{invalidate();setModel(e.target.value);}} required>{target.models.map(m=><option key={m}>{m}</option>)}</select></label>
     <label>Draft timeout (seconds)<input type="number" min={target.timeout_min} max={target.timeout_max} step="1" required value={Number.isNaN(timeout)?'':timeout} onChange={e=>{invalidate();setTimeout(e.target.valueAsNumber);}}/></label>
    </div>
    <div className="hint-row"><span>Saved timeout: {target.timeout_default}s</span><InfoHint label="Draft settings">Draft values validate configuration only. They do not update the saved target or change scan settings.</InfoHint></div>
    <button disabled={busy||!nonce||retiredProtocol} onClick={()=>void validate()}>Validate Configuration</button>
    <p className="approved-endpoint">Full endpoint URL: <code>{target.endpoint}</code></p>
    <Facts rows={[["Request mapping",target.request_mapping],["Response parser",target.response_parser],["Credential alias",target.credential_alias],["Credential availability",target.credential_availability],["HTTP method",target.method],["Declared capabilities",target.capabilities.join(', ')],["Capability basis",target.capability_basis],...(target.capability_summary?([["Compatible scopes",target.capability_summary.compatible_scopes.join(', ')||'none'],["Unsupported scopes",target.capability_summary.unsupported_scopes.join(', ')||'none'],["Unverified scopes",target.capability_summary.unverified_scopes.join(', ')||'none'],["Evidence availability",target.capability_summary.evidence_availability.join(', ')]] as [string,unknown][]):[]),["Security execution authorization","Separate per-run grant required"]]}/>
    <Facts rows={protocols.map(p=>[p.id,p.state])}/>
   </details>
   <section className="panel target-readiness" aria-label="Readiness summary">
    <div><h2>{feedback}</h2>{result?.errors.map(code=><p key={code} className="target-readiness-reason">{code.replaceAll('_',' ')}</p>)}
     <div className="hint-row"><span>{retiredProtocol?'Read-only protocol':ready?'Response-level connection':'Connection not verified'}</span><span className="warning-anchor"><span>Per-run authorization</span><WarningSummary label="Connection and authorization limits" warnings={[
      retiredProtocol?'Historical protocol is read-only. Use an HTTP target for new scans.':ready?'Connection verified for response-level planning. Tool execution is not independently verified.':'Configuration validation does not contact the target or prove a working connection.',
      'Dataset, scope and a separate execution grant are checked before each run.',
     ]} /></span></div>
    </div>
    <div className="target-next">
     <a className="target-primary-link" href="#datasets" onClick={()=>onSelectDataset?.(target.id)}>Select Dataset</a>
     <button className="primary" disabled={!configValid} onClick={()=>{onSelectDataset?.(target.id);saveScanHandoff({target_id:target.id});location.hash='scan';}}>New Scan</button>
    </div>
   </section>
  </>}
 </div>;
}
