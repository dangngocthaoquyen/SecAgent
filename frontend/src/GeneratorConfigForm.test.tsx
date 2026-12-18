import {render, screen} from '@testing-library/react';
import {expect, it, vi} from 'vitest';
import GeneratorConfigForm from './GeneratorConfigForm';
import {allowedScopesFromStatus, createDefaultGeneratorConfig, generatorApi} from './generatorApi';
import {preset} from './test/targetFixtures';

it('preserves a selected override when refreshing generator status rejects',async()=>{
 const config={...createDefaultGeneratorConfig(preset.id),requestedScopes:{ASI01:'agent_run'}};
 config.selectedAsi.ASI01=true;
 const onChange=vi.fn();
 const props={targets:[preset],config,onChange,providerStatus:null,readiness:null,readinessLoading:false,onCheckReadiness:vi.fn(),showExecutionScopeSelector:true};
 const view=render(<GeneratorConfigForm {...props} allowedScopesByAsi={{ASI01:['agent_run']}}/>);
 expect(screen.getByLabelText('ASI01 evaluation scope')).toHaveValue('agent_run');
 vi.spyOn(generatorApi,'getStatus').mockRejectedValue(new Error('status unavailable'));
 const scopes=await generatorApi.getStatus('n'.repeat(43)).then(allowedScopesFromStatus).catch(()=>({}));
 view.rerender(<GeneratorConfigForm {...props} allowedScopesByAsi={scopes} providerStatusError="Status unavailable"/>);
 expect(screen.getByLabelText('ASI01 evaluation scope')).toHaveValue('agent_run');
 expect(screen.getByRole('option',{name:'agent_run (unavailable)'})).toBeDisabled();
 expect(onChange).not.toHaveBeenCalled();
});
