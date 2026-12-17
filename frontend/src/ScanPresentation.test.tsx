import {useState} from 'react';
import {fireEvent,render,screen,within} from '@testing-library/react';
import {expect,it,vi} from 'vitest';
import GeneratorConfigForm from './GeneratorConfigForm';
import InfoHint from './InfoHint';
import {createDefaultGeneratorConfig,type TargetReadinessReport} from './generatorApi';
import {presentationTarget,presentationReadiness} from './test/scanPresentationFixtures';

const provider={provider_id:'fixture',model:'synthetic-reader',configured:true,credential_available:false,ready:false,reason:'credential_missing',supports_json_mode:true,max_output_tokens_ceiling:4096,retry_policy:'caller_managed_single_attempt' as const};

it('keeps blockers visible and preserves warning groups, messages and affected scopes',()=>{
 const readiness:TargetReadinessReport={...presentationReadiness,overall_status:'blocked',asi_assessments:{...presentationReadiness.asi_assessments,
  ASI05:{...presentationReadiness.asi_assessments.ASI05!,status:'blocked',blockers:['scope_not_confirmed'],findings:[...presentationReadiness.asi_assessments.ASI05!.findings,{severity:'blocker',code:'scope_not_confirmed',message:'Synthetic configuration needs operator review.'}]}}};
 const config=createDefaultGeneratorConfig(presentationTarget.id);config.selectedAsi.ASI05=true;
 render(<GeneratorConfigForm targets={[presentationTarget]} config={config} onChange={vi.fn()} providerStatus={provider} readiness={readiness} readinessLoading={false} onCheckReadiness={vi.fn()} showExecutionScopeSelector/>);
 const blocker=screen.getByTestId('readiness-blockers-alert');
 expect(blocker).toBeVisible();expect(blocker).toHaveTextContent('Synthetic configuration needs operator review.');
 expect(blocker.querySelector('.status-icon-error')).toBeInTheDocument();
 expect(screen.getByTestId('readiness-badge-ASI05')).toHaveTextContent('blocked');
 const trigger=within(screen.getByTestId('readiness-warnings-disclosure')).getByRole('button');
 expect(screen.getByRole('heading',{name:'ASI categories'}).contains(trigger)).toBe(true);
 expect(trigger.closest('summary, label')).toBeNull();
 expect(trigger).toHaveAttribute('aria-expanded','false');
 expect(trigger.querySelector('.status-icon-warning')).toBeInTheDocument();
 expect(trigger).toHaveTextContent('');
 fireEvent.click(trigger);
 const warnings=screen.getByRole('region', {name:/Setup: \d+ warnings?/});
 expect(warnings).toBeVisible();
 expect(warnings).toHaveTextContent('ASI01, ASI05');
 expect(warnings).toHaveTextContent('not independently runtime-verified');
 expect(warnings).toHaveTextContent('Readiness does not probe the target. Review the declared synthetic resources.');
 expect(warnings).toHaveTextContent('response_command_artifact');
 expect(screen.getByText(/Server credential is missing/)).toBeVisible();
 fireEvent.focus(screen.getByRole('button',{name:'About Server credential'}));
 expect(screen.getByRole('tooltip')).toHaveTextContent('DeepSeek API key (RAM session) panel in New Scan');
});

it('preserves form values across Advanced disclosures and keeps privacy warnings accessible',()=>{
 function Harness(){
  const [config,setConfig]=useState(createDefaultGeneratorConfig(presentationTarget.id));
  return <GeneratorConfigForm targets={[presentationTarget]} config={config} onChange={setConfig} providerStatus={provider} readiness={presentationReadiness} readinessLoading={false} onCheckReadiness={vi.fn()} showExecutionScopeSelector/>;
 }
 render(<Harness/>);
 fireEvent.change(screen.getByRole('spinbutton',{name:'ASI01 testcase count'}),{target:{value:'9'}});
 const advanced=screen.getByTestId('advanced-generation-options');
 fireEvent.click(advanced.querySelector('summary')!);
 fireEvent.change(screen.getByRole('combobox',{name:'Generation language'}),{target:{value:'vi'}});
 fireEvent.change(screen.getByRole('textbox',{name:'Focus note'}),{target:{value:'Read synthetic notes at https://example.invalid/notes'}});
 expect(screen.getByTestId('focus-note-url-warning')).toBeVisible();
 expect(screen.getByTestId('focus-note-url-warning').querySelector('.status-icon-warning')).toBeInTheDocument();
 expect(screen.getByRole('textbox',{name:'Focus note'})).toHaveAccessibleDescription(/before sending context to external LLMs/);
 fireEvent.click(advanced.querySelector('summary')!);fireEvent.click(advanced.querySelector('summary')!);
 expect(screen.getByRole('combobox',{name:'Generation language'})).toHaveValue('vi');
 expect(screen.getByRole('spinbutton',{name:'ASI01 testcase count'})).toHaveValue(9);
 expect(screen.getByRole('textbox',{name:'Focus note'})).toHaveValue('Read synthetic notes at https://example.invalid/notes');
 const scope=screen.getByTestId('advanced-scope-overrides');fireEvent.click(scope.querySelector('summary')!);
 expect(within(scope).getByRole('combobox',{name:'ASI01 evaluation scope'})).toHaveValue('');
});

it('allows a hint to retain an existing form description ID without adding a labelable control to its label',()=>{
 render(<><label htmlFor="sample-input">Sample<input id="sample-input" aria-describedby="sample-description"/></label><InfoHint label="Sample guidance" descriptionId="sample-description">Supporting text remains available to assistive technology.</InfoHint></>);
 expect(screen.getByRole('textbox')).toHaveAccessibleDescription('Supporting text remains available to assistive technology.');
 fireEvent.focus(screen.getByRole('button',{name:'About Sample guidance'}));
 expect(screen.getByRole('tooltip')).toHaveAttribute('id','sample-description');
 fireEvent.keyDown(document,{key:'Escape'});expect(screen.queryByRole('tooltip')).not.toBeInTheDocument();
});
