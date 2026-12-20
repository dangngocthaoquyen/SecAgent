import {useState} from 'react';
import {act,fireEvent,render,screen,waitFor,within} from '@testing-library/react';
import {expect,it,vi} from 'vitest';
import TargetManager from './TargetManager';
import ApplicationContext,{type ApplicationContextDraftCache} from './ApplicationContext';
import {testingApi,type ApplicationContextRecord,type TargetPreset} from './testingApi';
import {preset} from './test/targetFixtures';
import {applicationRecord} from './test/applicationDetailFixtures';

const nonce='n'.repeat(43);
const a:TargetPreset={...preset,id:'profile-a',name:'Profile A',protocol:'http-json',models:[],default_model:'',
 endpoint:'http://127.0.0.1:8000/api/agent/runs',
 http_config:{method:'POST',headers:{},body_template:{lab_id:'fixture-a',goal:'{{input}}'},response:{text_path:'answer'}}};
const b:TargetPreset={...a,id:'profile-b',name:'Profile B',profile_revision:'b'.repeat(64),
 http_config:{...a.http_config!,body_template:{lab_id:'fixture-b',goal:'{{input}}'}}};

function records(){
 const rows=new Map<string,ApplicationContextRecord>([a,b].map(t=>{
  const row=applicationRecord(t);
  return [t.id,{...row,draft:{...row.draft,purpose:`Saved ${t.name}`}}];
 }));
 vi.spyOn(testingApi,'getApplicationContext').mockImplementation(async id=>({context:rows.get(id)??null,binding_status:'current'}));
 const save=vi.spyOn(testingApi,'saveApplicationContext').mockImplementation(async(draft,expected)=>{
  expect(expected).toBe(rows.get(draft.target_id)?.revision_sha256??null);
  const row={...applicationRecord(draft.target_id===a.id?a:b),draft,revision_sha256:(draft.target_id===a.id?'c':'d').repeat(64)};
  rows.set(draft.target_id,row);return row;
 });
 return {rows,save};
}

function Workspace(){
 const [target,setTarget]=useState(a);
 return <TargetManager enabled localSingleUser nonce={nonce} target={target}
  existingProfiles={[a,b]} existingTargetIds={[a.id,b.id]}
  onChanged={id=>setTarget(id===b.id?b:a)}/>;
}
function choose(name:string){fireEvent.click(screen.getByRole('button',{name:new RegExp(`${name}.*ID:`)}));}

it('keeps unsaved AD separate across keyed profile remounts, and saves only the chosen profile',async()=>{
 const {rows,save}=records();const initialA=JSON.stringify(rows.get(a.id));
 render(<Workspace/>);
 fireEvent.change(await screen.findByRole('textbox',{name:'Purpose'}),{target:{value:'Draft for A'}});
 const field=screen.getByRole('textbox',{name:'Purpose'}).closest('.app-context-field')!;
 expect(within(field as HTMLElement).getByText('Unsaved draft')).toBeVisible();
 expect(within(field as HTMLElement).queryByText('operator_confirmed')).not.toBeInTheDocument();
 choose('Profile B');
 await waitFor(()=>expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Saved Profile B'));
 expect(screen.queryByText('Unsaved draft')).not.toBeInTheDocument();
 fireEvent.change(screen.getByRole('textbox',{name:'Purpose'}),{target:{value:'Saved update B'}});
 fireEvent.click(screen.getByRole('button',{name:'Save Application Context'}));
 await screen.findByText(/Application context saved as operator-confirmed/);
 expect(save).toHaveBeenCalledTimes(1);
 expect(save.mock.calls[0][0]).toMatchObject({target_id:b.id,target_revision:b.profile_revision,purpose:'Saved update B'});
 expect(JSON.stringify(rows.get(a.id))).toBe(initialA);
 choose('Profile A');
 await waitFor(()=>expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Draft for A'));
 expect(screen.getByText(/Unsaved draft for this profile/)).toBeVisible();
 fireEvent.click(screen.getByRole('button',{name:'Save Application Context'}));
 await waitFor(()=>expect(save).toHaveBeenCalledTimes(2));
 expect(save.mock.calls[1][0]).toMatchObject({target_id:a.id,target_revision:a.profile_revision,purpose:'Draft for A'});
 expect(rows.get(b.id)?.draft.purpose).toBe('Saved update B');
});

it('blocks a retained draft if its saved base changed, without overwriting either record',async()=>{
 const {rows,save}=records();render(<Workspace/>);
 fireEvent.change(await screen.findByRole('textbox',{name:'Purpose'}),{target:{value:'Older local A'}});
 choose('Profile B');await screen.findByDisplayValue('Saved Profile B');
 rows.set(a.id,{...rows.get(a.id)!,revision_sha256:'e'.repeat(64),draft:{...rows.get(a.id)!.draft,purpose:'Newer saved A'}});
 choose('Profile A');
 await screen.findByText(/Saved application detail changed while this draft was open/);
 expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Older local A');
 expect(screen.getByRole('button',{name:'Save Application Context'})).toBeDisabled();
 expect(save).not.toHaveBeenCalled();
 fireEvent.click(screen.getByRole('button',{name:'Discard draft and reload'}));
 await screen.findByDisplayValue('Newer saved A');
 expect(screen.getByRole('button',{name:'Save Application Context'})).toBeEnabled();
 expect(rows.get(b.id)?.draft.purpose).toBe('Saved Profile B');
});

it('does not apply a draft to a new target revision or operator session',async()=>{
 records();const cache:ApplicationContextDraftCache=new Map();
 const {rerender}=render(<ApplicationContext target={a} nonce={nonce} secret="" draftCache={cache}/>);
 fireEvent.change(await screen.findByRole('textbox',{name:'Purpose'}),{target:{value:'Old revision draft'}});
 const next={...a,profile_revision:'f'.repeat(64)};
 rerender(<ApplicationContext target={next} nonce={nonce} secret="" draftCache={cache}/>);
 await waitFor(()=>expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Saved Profile A'));
 fireEvent.change(screen.getByRole('textbox',{name:'Purpose'}),{target:{value:'Old operator draft'}});
 rerender(<ApplicationContext target={next} nonce={'x'.repeat(43)} secret="" draftCache={cache}/>);
 await waitFor(()=>expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Saved Profile A'));
});

it('ignores completion of a previous profile save after switching to a different profile',async()=>{
 records();let finish!:(row:ApplicationContextRecord)=>void;
 const save=vi.mocked(testingApi.saveApplicationContext).mockReturnValue(new Promise(resolve=>{finish=resolve;}));
 render(<Workspace/>);
 fireEvent.change(await screen.findByRole('textbox',{name:'Purpose'}),{target:{value:'Pending A'}});
 fireEvent.click(screen.getByRole('button',{name:'Save Application Context'}));
 choose('Profile B');await screen.findByDisplayValue('Saved Profile B');
 await act(async()=>finish({...applicationRecord(a),draft:save.mock.calls[0][0]}));
 expect(screen.getByRole('textbox',{name:'Purpose'})).toHaveValue('Saved Profile B');
 expect(screen.queryByText(/Application context saved as operator-confirmed/)).not.toBeInTheDocument();
 expect(save.mock.calls[0][4]?.aborted).toBe(true);
});

it('shows logical IDs and separate review state for profiles that share an endpoint',async()=>{
 records();vi.spyOn(testingApi,'reviewManaged').mockReturnValue(new Promise(()=>{}));
 render(<TargetManager enabled localSingleUser nonce={nonce} target={a}
  existingProfiles={[a,{...b,authorization_status:'review_required'}]} onChanged={vi.fn()}/>);
 expect(screen.getByText(`ID: ${a.id}`)).toBeVisible();
 expect(screen.getByText(`ID: ${b.id}`)).toBeVisible();
 expect(screen.getByLabelText('Profile A configuration review')).toHaveTextContent('Reviewed configuration');
 expect(screen.getByLabelText('Profile B configuration review')).toHaveTextContent('Review required');
 await screen.findByRole('textbox',{name:'Purpose'});
 expect(screen.getByText(/Details apply only to this profile/)).toHaveTextContent(a.id);
});

it('keeps exact-contract duplicates blocked even with a different ID and display name',async()=>{
 records();const validate=vi.spyOn(testingApi,'validateManaged');const save=vi.spyOn(testingApi,'saveManaged');
 render(<TargetManager enabled localSingleUser nonce={nonce} target={a}
  existingProfiles={[a]} existingTargetIds={[a.id]} onChanged={vi.fn()}/>);
 await screen.findByRole('textbox',{name:'Purpose'});
 fireEvent.click(screen.getByRole('button',{name:'+ New target'}));
 fireEvent.change(screen.getByLabelText('Protocol'),{target:{value:'http-json'}});
 fireEvent.change(screen.getByLabelText('Target identifier'),{target:{value:'new-logical-profile'}});
 fireEvent.change(screen.getByLabelText('Target display name'),{target:{value:'Independent name'}});
 fireEvent.change(screen.getByLabelText('Endpoint URL'),{target:{value:a.endpoint}});
 // The actual body and mapping determine duplication, not the new logical name.
 const body=screen.getByLabelText(/Request JSON body template/);
 fireEvent.change(body,{target:{value:JSON.stringify(a.http_config!.body_template)}});
 const textPath=screen.getByLabelText(/Response text path/);
 fireEvent.change(textPath,{target:{value:'answer'}});
 expect(screen.getByText(/An identical invocation contract cannot be saved/)).toBeVisible();
 expect(screen.getByRole('button',{name:'Save Configuration'})).toBeDisabled();
 expect(validate).not.toHaveBeenCalled();expect(save).not.toHaveBeenCalled();
});
