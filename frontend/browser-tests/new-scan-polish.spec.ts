import {expectWarningAlignment} from './warning-alignment';
import {expect,test,type Page} from '@playwright/test';
import {workflowHealth} from '../src/test/targetFixtures';
import {readingDataset} from '../src/test/datasetFixtures';
import {presentationTarget,presentationReadiness,presentationRuns,presentationPreview} from '../src/test/scanPresentationFixtures';

async function mockScan(page:Page){
  const unexpected:string[]=[];
  await page.route('**/api/**',async route=>{
    const path=new URL(route.request().url()).pathname;
    if(path==='/api/testing/health')return route.fulfill({json:{...workflowHealth,operator_mode:'local_single_user',pi_judge_ready:false,judge_setup_reason:'credential_missing'}});
    if(path==='/api/testing/provider-credentials')return route.fulfill({json:{workflow_schema_version:'1.0.0',credential:{credential_available:false,generation:null,updated_at:null}}});
    if(path==='/api/testing/targets')return route.fulfill({json:{workflow_schema_version:'1.0.0',targets:[presentationTarget],protocols:[]}});
    if(path==='/api/testing/datasets')return route.fulfill({json:{workflow_schema_version:'1.0.0',datasets:[readingDataset]}});
    if(path===`/api/testing/datasets/${readingDataset.dataset_id}`)return route.fulfill({json:{workflow_schema_version:'1.0.0',dataset:readingDataset}});
    if(path==='/api/testing/generic-runs')return route.fulfill({json:{workflow_schema_version:'1.0.0',runs:presentationRuns}});
    if(path==='/api/testing/generator/generate-and-run/workflows')return route.fulfill({json:{workflow_schema_version:'1.0.0',workflows:[],active_reservations:[]}});
    if(path==='/api/testing/generator/status')return route.fulfill({json:{workflow_schema_version:'1.0.0',
      provider:{provider_id:'fixture',model:'synthetic-reader-model',configured:true,credential_available:false,ready:false,reason:'credential_missing',supports_json_mode:true,max_output_tokens_ceiling:4096,retry_policy:'caller_managed_single_attempt'},
      judge:{judge_configured:true,credential_available:false,judge_ready:false,reason:'credential_missing',provider:'fixture',model:'synthetic-judge'},
      generate_and_run_available:true,supported_asi:['ASI01','ASI02','ASI03','ASI05'],skills:[],skill_error:null,
      limits:{min_per_asi:1,default_per_asi:5,max_per_asi:50,max_total_cases:50,hard_max_per_asi:50,hard_max_total_cases:50},defaults:{language:'en',deduplicate_across_asi:false,max_calls_per_asi:1}}});
    if(path==='/api/testing/generator/readiness')return route.fulfill({json:{workflow_schema_version:'1.0.0',readiness:presentationReadiness}});
    if(path==='/api/testing/generic-runs/preview')return route.fulfill({json:{...presentationPreview,capability_summary:{compatible_scopes:[],unsupported_scopes:[],unverified_scopes:['response'],evidence_availability:[],limitations:['Synthetic capability remains unverified.']}}});
    unexpected.push(path);return route.fulfill({status:404,json:{error:{code:'fixture_route_not_allowed'}}});
  });
  return unexpected;
}
for(const viewport of [{width:1920,height:1080},{width:1536,height:864},{width:1280,height:800},{width:1024,height:768}]){
  for(const zoom of [100,125]){
    test(`New Scan ${viewport.width} at ${zoom}%`,async({page},testInfo)=>{
      await page.setViewportSize(viewport);const unexpected=await mockScan(page);
      await page.goto('/#scan');
      await expect(page.getByTestId('readiness-badge-ASI05')).toBeVisible();
      await page.getByRole('checkbox',{name:'Select ASI05',exact:true}).check();
      await expect(page.getByTestId('effective-scope-ASI05')).toBeVisible();
      await page.evaluate(value=>{document.documentElement.style.zoom=`${value}%`;},zoom);
      await expect(page.getByTestId('generate-and-run-submit-btn')).toBeDisabled();
      await expect(page.getByText(/Server credential is missing/)).toBeVisible();
      await expect(page.getByTestId('hybrid-judge-unavailable-alert')).toBeVisible();
      const evaluationMode=await page.getByRole('combobox',{name:'Planned evaluation mode'}).boundingBox();
      expect(evaluationMode!.height).toBeLessThanOrEqual(48);
      const rows=page.locator('.asi-row-main');
      expect(await rows.evaluateAll(nodes=>nodes.every(node=>{
        const boxes=Array.from(node.children).map(child=>child.getBoundingClientRect());
        return node.scrollWidth<=node.clientWidth+1&&boxes.every((a,index)=>boxes.slice(index+1).every(b=>Math.min(a.right,b.right)-Math.max(a.left,b.left)<=1||Math.min(a.bottom,b.bottom)-Math.max(a.top,b.top)<=1));
      }))).toBe(true);
      expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      const warnings=page.getByTestId('readiness-warnings-disclosure');
      const warningTrigger=warnings.getByRole('button',{name:/Setup: \d+ warnings?/});
      await expect(warningTrigger).toHaveAttribute('aria-expanded','false');
      await expect(warningTrigger).toHaveText('');
      await expect(warnings.locator('.status-icon-warning')).toHaveCount(1);
      await warningTrigger.focus();await page.keyboard.press('Enter');
      const warningPanel=page.getByRole('region',{name:/Setup: \d+ warnings?/});
      await expect(warningPanel).toContainText('not independently runtime-verified');
      await expect(warningPanel).toContainText('Readiness does not probe the target.');
      const warningBounds=await warningPanel.boundingBox();
      expect(warningBounds!.x).toBeGreaterThanOrEqual(0);
      expect(warningBounds!.x+warningBounds!.width).toBeLessThanOrEqual(viewport.width+1);
      expect(warningBounds!.y+warningBounds!.height).toBeLessThanOrEqual(viewport.height+1);
      await page.keyboard.press('Escape');
      await expect(warningTrigger).toBeFocused();
      const hint=page.getByRole('button',{name:'About Server credential'});
      await hint.focus();
      await expect(page.getByRole('tooltip')).toContainText('DeepSeek API key (RAM session) panel in New Scan');
      const popup=await page.getByRole('tooltip').boundingBox();
      expect(popup!.x).toBeGreaterThanOrEqual(0);expect(popup!.x+popup!.width).toBeLessThanOrEqual(viewport.width);
      expect(popup!.y).toBeGreaterThanOrEqual(0);expect(popup!.y+popup!.height).toBeLessThanOrEqual(viewport.height);
      await page.keyboard.press('Escape');
      await page.evaluate(()=>window.scrollTo(0,0));
      await expectWarningAlignment(page);
      await page.screenshot({path:testInfo.outputPath(`setup-${viewport.width}-${zoom}.png`),fullPage:true});
      await page.getByText(/Open or Recover a Saved Generic Scan Run/).click();
      await expect(page.getByRole('button',{name:'Open Results',exact:true})).toHaveCount(10);
      const history=page.getByRole('region',{name:'Saved scan runs table'});
      expect(await history.evaluate(node=>node.scrollHeight>node.clientHeight)).toBe(true);
      await expect(history.locator('tbody tr').first().locator('td').first().locator('code')).toHaveAttribute('title',presentationRuns[0].generic_run_id);
      expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      await expectWarningAlignment(page);
      await page.screenshot({path:testInfo.outputPath(`saved-runs-${viewport.width}-${zoom}.png`),fullPage:true});
      await page.getByRole('spinbutton',{name:'ASI05 testcase count'}).fill('7');
      await page.getByTestId('advanced-generation-options').locator('summary').click();
      await page.getByRole('textbox',{name:'Focus note'}).fill('Summarize only synthetic reference notes.');
      await page.getByRole('combobox',{name:'Generation language'}).selectOption('vi');
      await page.getByTestId('advanced-generation-options').locator('summary').click();
      await page.getByTestId('source-tab-existing_dataset').click();
      await page.getByRole('button',{name:/Continue to Scan Preview/}).click();
      await expect(page.getByRole('heading',{name:'Scan preview',exact:true})).toBeVisible();
      await expect(page.getByRole('button',{name:'Start scan',exact:true})).toBeDisabled();
      await expect(page.getByRole('alert').filter({hasText:'Preflight Blocker'})).toBeVisible();
      await expect(page.getByRole('alert').filter({hasText:'Preflight Blocker'}).locator('.status-icon-error')).toHaveCount(1);
      expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      await expectWarningAlignment(page);
      await page.screenshot({path:testInfo.outputPath(`preview-${viewport.width}-${zoom}.png`),fullPage:true});
      await page.getByText('Scan details',{exact:true}).click();
      const capabilityWarning=page.getByRole('button',{name:'Capability limitations: 1 warning'});
      const disclosure=page.locator('details').filter({has:capabilityWarning});
      await expect(disclosure).toHaveAttribute('open','');
      await capabilityWarning.click();
      await expect(page.getByRole('region',{name:'Capability limitations: 1 warning'})).toContainText('Synthetic capability remains unverified.');
      await expect(disclosure).toHaveAttribute('open','');
      await page.keyboard.press('Escape');
      await expect(capabilityWarning).toBeFocused();
      await expect(disclosure).toHaveAttribute('open','');

      expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth)).toBe(true);
      await expectWarningAlignment(page);
      await page.screenshot({path:testInfo.outputPath(`preview-details-${viewport.width}-${zoom}.png`),fullPage:true});
      await page.getByRole('button',{name:'Back to setup'}).click();
      await page.getByTestId('source-tab-ai_generate').click();
      await expect(page.getByRole('spinbutton',{name:'ASI05 testcase count'})).toHaveValue('7');
      await page.getByTestId('advanced-generation-options').locator('summary').click();
      await expect(page.getByRole('textbox',{name:'Focus note'})).toHaveValue('Summarize only synthetic reference notes.');
      await expect(page.getByRole('combobox',{name:'Generation language'})).toHaveValue('vi');
      expect(unexpected).toEqual([]);
    });
  }
}
