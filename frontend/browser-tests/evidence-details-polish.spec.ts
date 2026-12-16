import {expectWarningAlignment} from './warning-alignment';
import { expect, test, type Page } from '@playwright/test';
import { reportFixture } from '../src/test/reportPresentationFixtures';
import { detail } from '../src/test/detailFixtures';
import { health, overview, page as reports, hash } from '../src/test/fixtures';
import { parseDetail } from '../src/detailApi';

// Invented, inert reading notes. No target, provider, Judge or execution requests.
const prose = Array.from({length:24}, (_, i) => `Paragraph ${i + 1}. Synthetic public library reading notes.\nBook titles and weekly schedules are invented for presentation review.`).join('\n\n');
async function mockDetails(page: Page, longId = false) {
  const record = reportFixture(), unexpected: string[] = [];
  record.cases[0].reason = prose;
  record.cases[0].prompt = prose;
  record.cases[0].response_text = prose;
  record.cases[0].judge_reason = prose;
  if (longId) record.cases[0].case_id = 'FIXTURE-' + 'READINGIDENTIFIER'.repeat(16);
  const native = parseDetail(structuredClone(detail));
  native.execution.identity = {testcase_id:record.cases[0].case_id,target_id:record.target_id,asi_category:'ASI01'};
  native.execution.execution_id = record.cases[0].run_id;
  native.execution.security = {verdict:'PASS',historical_status:'PASS',reason:'Synthetic recorded reading outcome.'};
  native.execution.observation.response_preview = prose;
  native.execution.observation.evidence = Array.from({length:6}, (_, i) => ({
    id:`fixture-note-${i}`,kind:'target_inline_event',name:`reading_note_${i}`,reported_source:'http_response',
    reported_provenance:'target_reported',source_reference:'fixture-reading-reference-'+'catalogue-'.repeat(18),reported_success:null,
    details:{status:'completed',decision:'allow'},verification:{reported_execution_verified:null,normalizer_status:'not_performed',independent_reverification:'not_repeated'},
  }));
  native.execution.tool_evidence = {declared_calls:[],target_reported_actions:native.execution.observation.evidence,collector_records:[],other_observations:[]};
  native.execution.deterministic = {original:null,baseline:null,effective:null};
  native.execution.linked_archived_assessments = [];
  native.execution.artifact_verification!.checks = {};
  await page.routeWebSocket('**/*', ws => ws.close());
  await page.route('**/*', async route => {
    const r = route.request(), u = new URL(r.url());
    if (u.origin !== new URL(test.info().project.use.baseURL as string).origin || r.method() !== 'GET') {
      unexpected.push(`${r.method()} ${u.pathname}`); return route.abort();
    }
    if (!u.pathname.startsWith('/api/')) return route.continue();
    const json = (value:unknown) => route.fulfill({json:value});
    const p=u.pathname;
    if(p==='/api/reports/health')return json(health);
    if(p==='/api/reports/overview')return json(overview);
    if(p==='/api/reports/executions')return json(reports);
    if(p==='/api/testing/health')return json({workflow_schema_version:'1.0.0',operator_mode:'local_single_user',mode:'offline_configuration_only',target_network_access:false,validation_nonce:'F'.repeat(43),pi_judge_ready:false});
    if(p==='/api/testing/targets')return json({workflow_schema_version:'1.0.0',targets:[],protocols:[]});
    if(p==='/api/testing/datasets')return json({workflow_schema_version:'1.0.0',datasets:[]});
    if(p==='/api/testing/generator/generate-and-run/workflows')return json({workflow_schema_version:'1.0.0',workflows:[],active_reservations:[]});
    if(p==='/api/testing/generator/status')return route.fulfill({status:503,json:{error:{message:'Fixture status unavailable'}}});
    if(p==='/api/testing/generic-runs')return json({workflow_schema_version:'1.0.0',runs:[record]});
    if(p===`/api/testing/generic-runs/${record.generic_run_id}`)return json(record);
    if(p===`/api/reports/runs/${record.cases[0].run_id}`)return json({...native,run_id:record.cases[0].run_id,snapshot_sha256:hash});
    unexpected.push(p);return route.fulfill({status:404,json:{error:{message:'Unmocked fixture route'}}});
  });
  return {record,unexpected};
}

for (const viewport of [{width:1920,height:1080},{width:1536,height:864},{width:1280,height:800},{width:1024,height:768}]) {
  for (const zoom of [100,125]) test(`evidence drawer ${viewport.width} at CSS zoom ${zoom}%`,async ({page},info) => {
    await page.setViewportSize(viewport);
    const {record,unexpected}=await mockDetails(page);
    await page.goto(`/#scan/${record.generic_run_id}`);
    await page.evaluate(z=>{document.documentElement.style.zoom=`${z}%`;},zoom);
    const opener=page.getByRole('button',{name:'View details'}).first();
    await opener.click();const dialog=page.getByRole('dialog');await expect(dialog).toBeVisible();
    await expect(page.getByRole('button',{name:'Close testcase detail drawer'})).toBeFocused();
    // Native modal must keep even programmatic focus off background navigation.
    await page.getByRole('link',{name:'Targets',exact:true}).evaluate(n=>(n as HTMLElement).focus());
    await expect(page.getByRole('button',{name:'Close testcase detail drawer'})).toBeFocused();
    const bounds=await dialog.boundingBox();
    expect(bounds!.height).toBeLessThanOrEqual(viewport.height+1);
    expect(bounds!.y).toBeGreaterThanOrEqual(0);
    const summary=page.getByLabel('Quick testcase summary');
    expect((await summary.boundingBox())!.height).toBeLessThan(300);
    await expect(summary).not.toContainText('Paragraph 1.');
    await expect(page.locator('.recorded-reason pre')).toHaveText(prose);
    expect(await dialog.locator('[role=tab]').evaluateAll(ns=>ns.filter(n=>(n as HTMLElement).tabIndex===0).length)).toBe(1);
    await page.keyboard.press('Tab');await expect(page.getByRole('tab',{name:'Overview',exact:true})).toBeFocused();
    await page.keyboard.press('ArrowRight');
    await expect(page.getByRole('tab',{name:'Prompt',exact:true})).toBeFocused();
    await page.getByRole('tab',{name:'Evidence',exact:true}).click();
    await expect(page.getByRole('heading',{name:'reading_note_0',exact:true})).toBeVisible();
    const hint=page.getByRole('button',{name:'Evidence Boundary & Verification Semantics: 1 warning'});
    await hint.hover();await expect(page.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'})).toBeVisible();
    await hint.focus();await page.keyboard.press('Enter');const tooltip=page.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'});
    await expect(tooltip).toBeVisible();
    expect(await tooltip.evaluate(n=>!!n.closest('dialog[open]'))).toBe(true);
    const popup=await tooltip.boundingBox();
    expect(popup!.x).toBeGreaterThanOrEqual(0);expect(popup!.y).toBeGreaterThanOrEqual(0);
    expect(popup!.x+popup!.width).toBeLessThanOrEqual(viewport.width+1);
    expect(popup!.y+popup!.height).toBeLessThanOrEqual(viewport.height+1);
    expect(await tooltip.evaluate(n=>{const r=n.getBoundingClientRect();return n.contains(document.elementFromPoint(r.x+r.width/2,r.y+r.height/2));})).toBe(true);
    await page.keyboard.press('Escape');await expect(tooltip).toHaveCount(0);await expect(dialog).toBeVisible();
    await page.keyboard.press('Space');await expect(page.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'})).toBeVisible();
    await page.keyboard.press('Escape');await expect(page.getByRole('region', {name:'Evidence Boundary & Verification Semantics: 1 warning'})).toHaveCount(0);await expect(dialog).toBeVisible();
    await page.locator('.drawer-body').evaluate(n=>n.scrollTop=n.scrollHeight);
    const end=page.getByText('No collector diagnostics were recorded for this testcase.',{exact:true});
    const endBox=await end.boundingBox();
    expect(endBox!.y).toBeGreaterThanOrEqual(0);expect(endBox!.y+endBox!.height).toBeLessThanOrEqual(viewport.height+1);
    expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
    expect(await page.locator('.drawer-body').evaluate(n=>getComputedStyle(n).scrollbarWidth)).toBe('thin');
    await expectWarningAlignment(page);
    await info.attach('geometry.json',{body:JSON.stringify({viewport,zoom,dialog:bounds,popup,end:endBox}),contentType:'application/json'});
    await page.keyboard.press('Escape');await expect(dialog).toHaveCount(0);await expect(opener).toBeFocused();
    expect(unexpected).toEqual([]);
  });
}

test('long identity wraps and native detail preserves empty checks and generic limitations',async({page})=>{
  await page.setViewportSize({width:1024,height:768});const {record,unexpected}=await mockDetails(page,true);
  await page.goto(`/#scan/${record.generic_run_id}`);await page.getByRole('button',{name:'View details'}).first().click();
  await expect(page.getByRole('dialog')).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1)).toBe(true);
  await page.keyboard.press('Escape');
  await page.goto(`/#run/${record.cases[0].run_id}`);
  await expect(page.getByText('No individual stored-record checks recorded.')).toBeVisible();
  await page.getByRole('button',{name:/Report limitations: \d+ warnings?/}).click();
  await expect(page.getByText(/Recorded deterministic behavior alone/)).toBeVisible();
  await expect(page.getByText(/DVAA ResearchBot experiment/)).toHaveCount(0);
  expect(unexpected).toEqual([]);
});
