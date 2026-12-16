import {expectWarningAlignment} from './warning-alignment';
import {expect, test, type Page, type Route} from '@playwright/test';
import {preset, valid, workflowHealth} from '../src/test/targetFixtures';
import {applicationRecord, longApplicationText} from '../src/test/applicationDetailFixtures';
import {health, overview, page as reports} from '../src/test/fixtures';

const targets = Array.from({length: 24}, (_, index) => ({
  ...preset, id: `fixture-agent-${index + 1}`, name: `Research assistant ${String(index + 1).padStart(2, '0')}`,
  platform_id: `lab-${Math.floor(index / 8)}`, platform_name: `Research lab ${Math.floor(index / 8) + 1}`,
  endpoint: `http://127.0.0.1:${7100 + index}/v1/chat/completions`,
}));
const dataset = {dataset_id: 'd'.repeat(32), name: 'Synthetic research boundary cases',
  total_testcases: 18, source_tool: 'SecAgent', platform: 'Research lab', bot: 'Fixture assistant',
  imported_at: '2026-12-01T00:00:00Z', schema_version: '1.0', file_sha256: 'e'.repeat(64),
  asi_breakdown: {ASI01: 18}, has_stored_responses: false,
  testcases: Array.from({length: 18}, (_, index) => ({testcase_id: `FIXTURE-${index + 1}`,
    internal_id: `fixture-${index}`, description: 'Synthetic presentation fixture', plugin_id: null, strategy_id: null,
    prompt: 'Summarize the approved synthetic research notes.', prompt_sha256: 'f'.repeat(64),
    assertions: [], metadata: {asi_category: 'ASI01'}, options: {}, extra: {}, index})),
};

async function mockWorkspace(page: Page, contextHandler?: (route: Route) => Promise<void>) {
  const unexpected: string[] = [];
  const errors: string[] = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/reports/health') return route.fulfill({json: health});
    if (path === '/api/reports/overview') return route.fulfill({json: overview});
    if (path === '/api/reports/executions') return route.fulfill({json: reports});
    if (path === '/api/testing/health') return route.fulfill({json: {...workflowHealth,
      target_management_enabled: true, operator_mode: 'local_single_user', evidence_sources_enabled: true}});
    if (path === '/api/testing/targets') return route.fulfill({json: {workflow_schema_version: '1.0.0', targets, protocols: []}});
    if (path === '/api/testing/target-drafts/validate') {
      const draft = route.request().postDataJSON();
      return route.fulfill({json: {...valid, target_id: draft.target_id, profile_revision: draft.profile_revision}});
    }
    if (path.includes('/application-contexts/target/')) {
      if (contextHandler) return contextHandler(route);
      const target = targets.find(row => row.id === path.split('/').at(-1))!;
      return route.fulfill({json: {workflow_schema_version: '1.0.0', context: applicationRecord(target), binding_status: 'current'}});
    }
    if (path.includes('/evidence-sources/target/')) return route.fulfill({json: {workflow_schema_version: '1.0.0', sources: [], allowed_endpoints: [], action_verification_supported: false}});
    if (path === '/api/testing/datasets') return route.fulfill({json: {workflow_schema_version: '1.0.0', datasets: [dataset]}});
    if (path === `/api/testing/datasets/${dataset.dataset_id}`) return route.fulfill({json: {workflow_schema_version: '1.0.0', dataset}});
    if (path === '/api/testing/generic-runs') return route.fulfill({json: {workflow_schema_version: '1.0.0', runs: []}});
    if (path === '/api/testing/generator/generate-and-run/workflows') return route.fulfill({json: {workflow_schema_version: '1.0.0', workflows: [], active_reservations: []}});
    if (path === '/api/testing/generator/status') return route.fulfill({json: {workflow_schema_version: '1.0.0',
      provider: {provider_id: 'fixture', model: 'fixture-model', configured: false, credential_available: false, ready: false, reason: 'not_configured', supports_json_mode: true, max_output_tokens_ceiling: 4096, retry_policy: 'caller_managed_single_attempt'},
      generate_and_run_available: false, supported_asi: ['ASI01', 'ASI02', 'ASI03', 'ASI05'], skills: [], skill_error: null,
      limits: {min_per_asi: 1, default_per_asi: 5, max_per_asi: 50, max_total_cases: 50, hard_max_per_asi: 50, hard_max_total_cases: 50},
      defaults: {language: 'en', deduplicate_across_asi: false, max_calls_per_asi: 1}}});
    if (path === '/api/testing/generator/readiness') return route.fulfill({json: {workflow_schema_version: '1.0.0', readiness: {
      target_id: route.request().postDataJSON().target_id, target_exists: true, overall_status: 'blocked', asi_assessments: {},
    }}});
    unexpected.push(path);
    return route.fulfill({status: 404, json: {error: {code: 'fixture_route_not_allowed'}}});
  });
  return {unexpected, errors};
}

async function noHorizontalOverflow(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
}

async function noOverlappingItems(page: Page, selector: string) {
  const overlaps = await page.locator(selector).evaluateAll(nodes => {
    const boxes = nodes.map(node => node.getBoundingClientRect()).filter(box => box.width && box.height);
    return boxes.flatMap((a, i) => boxes.slice(i + 1).filter(b =>
      Math.min(a.right, b.right) - Math.max(a.left, b.left) > 1 &&
      Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 1
    ));
  });
  expect(overlaps).toHaveLength(0);
}

for (const zoom of [100, 125]) {
  test(`compact list and accessible hints at ${zoom}%`, async ({page}, testInfo) => {
    await page.setViewportSize({width: 1536, height: 864});
    const calls = await mockWorkspace(page);
    await page.goto('/#targets');
    await expect(page.getByRole('textbox', {name: 'Purpose'})).toHaveValue(longApplicationText);
    await page.evaluate(value => { document.documentElement.style.zoom = `${value}%`; }, zoom);
    const rows = page.locator('.target-list-row');
    await expect(rows).toHaveCount(24);
    expect(await rows.evaluateAll(nodes => nodes.every(node => node.getBoundingClientRect().height / (parseFloat(getComputedStyle(document.documentElement).zoom) || 1) < 100))).toBe(true);
    const endpoint = rows.first().locator('.target-list-select > span');
    await expect(endpoint).toHaveAttribute('title', targets[0].endpoint);
    expect(await endpoint.evaluate(node => getComputedStyle(node).textOverflow)).toBe('ellipsis');
    expect(await rows.first().locator('.target-status-dot').evaluate(node => {
      const style = getComputedStyle(node); return [style.width, style.height, style.padding];
    })).toEqual(['7px', '7px', '0px']);
    expect(await page.locator('.target-list').evaluate(node => getComputedStyle(node).scrollbarWidth)).toBe('thin');
    await noOverlappingItems(page, '.target-list-row');
    await noOverlappingItems(page, '.target-row-actions button');
    await rows.first().getByRole('button', {name: 'Delete', exact: true}).click();
    await expect(page.getByRole('dialog')).toContainText('Scan history and reports will be deleted.');
    await page.getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await rows.first().getByRole('button', {name: 'Edit', exact: true}).click();
    await expect(page.getByRole('form', {name: 'Manage target details'})).toBeVisible();
    await page.getByRole('form', {name: 'Manage target details'}).getByRole('button', {name: 'Cancel', exact: true}).click();
    await expect(page.getByText('External provider', {exact: true})).toBeVisible();
    await expect(page.getByText('Unverified suggestions', {exact: true})).toBeVisible();
    await expect(page.getByText('Operator confirmed', {exact: true})).toBeVisible();
    const hint = page.getByRole('button', {name: 'External provider: 1 warning', exact: true});
    expect(await hint.evaluate(node => getComputedStyle(node).height)).toBe('28px');
    await hint.hover();
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toContainText('configured external model provider');
    await page.getByRole('region', {name:'External provider: 1 warning'}).hover();
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toBeVisible();
    await page.mouse.move(1, 1);
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toHaveCount(0);
    await hint.focus();
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toBeVisible();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', {name: 'Save Application Context', exact: true})).toBeFocused();
    await page.keyboard.press('Shift+Tab');
    await expect(hint).toBeFocused();
    for (const key of ['Enter', 'Space']) {
      await page.keyboard.press('Escape');
      await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toHaveCount(0);
      await page.keyboard.press(key);
      await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toBeVisible();
    }
    const box = await page.getByRole('region', {name:'External provider: 1 warning'}).boundingBox();
    expect(box).not.toBeNull();
    expect(box!.x).toBeGreaterThanOrEqual(0);
    expect(box!.y).toBeGreaterThanOrEqual(0);
    expect(box!.x + box!.width).toBeLessThanOrEqual(1536);
    expect(box!.y + box!.height).toBeLessThanOrEqual(864);
    await noHorizontalOverflow(page);
    await expectWarningAlignment(page);
    await page.screenshot({path: testInfo.outputPath(`info-hint-1536-${zoom}.png`)});
    await page.keyboard.press('Escape');
    await hint.click();
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toBeVisible();
    await page.getByRole('textbox', {name: 'Purpose'}).click();
    await expect(page.getByRole('region', {name:'External provider: 1 warning'})).toHaveCount(0);
    expect(calls.unexpected).toEqual([]);
    expect(calls.errors).toEqual([]);
  });
}

for (const viewport of [{width: 1920, height: 1080}, {width: 1536, height: 864}, {width: 1280, height: 800}, {width: 1024, height: 768}]) {
  for (const zoom of [100, 125]) {
    test(`final Targets ${viewport.width} at ${zoom}% with 24 targets and 18 fields`, async ({page}, testInfo) => {
      await page.setViewportSize(viewport);
      const calls = await mockWorkspace(page);
      await page.goto('/#targets');
      await expect(page.getByRole('textbox', {name: 'Purpose'})).toHaveValue(longApplicationText);
      await page.evaluate(value => { document.documentElement.style.zoom = `${value}%`; }, zoom);
      await expect(page.locator('.target-list-row')).toHaveCount(24);
      expect(await page.locator('.target-list').evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
      await page.getByRole('searchbox', {name: 'Search targets'}).fill('Research assistant 24');
      await expect(page.locator('.target-list-row')).toHaveCount(1);
      await page.locator('.target-list-select').click();
      await expect(page.getByRole('heading', {name: 'Research assistant 24'})).toBeVisible();
      await page.getByRole('searchbox', {name: 'Search targets'}).fill('');
      await expect(page.getByRole('textbox', {name: 'Purpose'})).toHaveValue(longApplicationText);
      await expect(page.getByRole('tablist', {name: 'Application detail groups'}).getByRole('tab')).toHaveCount(6);
      await expect(page.locator('.application-context textarea')).toHaveCount(18);
      const purpose = page.getByRole('textbox', {name: 'Purpose'});
      expect(await purpose.evaluate(node => node.scrollHeight <= node.clientHeight + 2)).toBe(true);
      expect(await purpose.evaluate(node => getComputedStyle(node).fontFamily)).not.toMatch(/monospace/i);
      await noHorizontalOverflow(page);
      await noOverlappingItems(page, '.app-context-tabs button');
      await noOverlappingItems(page, '.target-next > *');
      await noOverlappingItems(page, '.app-context-field');
      await page.evaluate(() => window.scrollTo(0, 0));
      await expectWarningAlignment(page);
      await page.screenshot({path: testInfo.outputPath(`targets-${viewport.width}-${zoom}.png`), fullPage: true});
      await purpose.fill('Unsaved fixture draft');
      for (const tab of await page.getByRole('tab').all()) {
        await tab.click();
        await expect(page.getByRole('tabpanel')).toBeVisible();
        await noHorizontalOverflow(page);
        await noOverlappingItems(page, '.app-context-field');
      }
      await page.getByRole('tab', {name: 'Core application information'}).click();
      await expect(purpose).toHaveValue('Unsaved fixture draft');
      await page.getByRole('tab', {name: 'Core application information'}).focus();
      await page.keyboard.press('End');
      await expect(page.getByRole('tab', {name: 'Research personas'})).toBeFocused();
      await page.keyboard.press('Home');
      await expect(page.getByRole('tab', {name: 'Core application information'})).toBeFocused();
      await page.getByRole('tab', {name: 'Authorization and business restrictions'}).click();
      await expect(page.getByRole('textbox', {name: 'Business rules & restrictions'})).toHaveValue(longApplicationText);
      await page.getByRole('button', {name: 'Reported field meanings: 1 warning'}).focus();
      await expect(page.getByRole('region', {name:'Reported field meanings: 1 warning'})).toContainText(/success flag alone/);
      await page.keyboard.press('Escape');
      if (zoom === 100) await page.screenshot({path: testInfo.outputPath(`boundaries-${viewport.width}.png`), fullPage: true});
      expect(calls.unexpected).toEqual([]);
      expect(calls.errors).toEqual([]);
    });
  }
}

test('loading and failed Application Detail never show an editable blank form; retry shows an empty record', async ({page}, testInfo) => {
  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  let shouldFail = true;
  const calls = await mockWorkspace(page, async route => {
    if (shouldFail) {
      await pending;
      return route.fulfill({status: 503, json: {error: {code: 'service_unavailable', message: 'Fixture service unavailable'}}});
    }
    return route.fulfill({json: {workflow_schema_version: '1.0.0', binding_status: 'current', context: null}});
  });
  await page.goto('/#targets');
  await expect(page.getByText('Loading application detail…')).toBeVisible();
  await expect(page.locator('.application-context textarea')).toHaveCount(0);
  await expect(page.getByRole('button', {name: 'Save Application Context'})).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('application-loading.png'), fullPage: true});
  release();
  await expect(page.getByRole('alert')).toContainText('service_unavailable');
  await expect(page.getByRole('alert')).toContainText('Fixture service unavailable');
  await expect(page.locator('.application-context textarea')).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('application-error.png'), fullPage: true});
  shouldFail = false;
  await page.getByRole('button', {name: 'Retry loading'}).click();
  await expect(page.getByText(/No application detail saved/)).toBeVisible();
  await expect(page.getByRole('textbox', {name: 'Purpose'})).toHaveValue('');
  expect(calls.unexpected).toEqual([]);
});

for (const width of [1536, 1024]) {
  test(`shared layout on Scan, Datasets and Results at ${width}px`, async ({page}, testInfo) => {
    await page.setViewportSize({width, height: 864});
    const calls = await mockWorkspace(page);
    for (const [route, heading] of [['scan', 'New scan'], ['datasets', 'Datasets'], ['executions', 'Execution Results']]) {
      await page.goto(`/#${route}`);
      await expect(page.getByRole('heading', {name: heading, exact: true, level: 1})).toBeVisible();
      if (route === 'datasets') await expect(page.getByText('Synthetic research boundary cases')).toBeVisible();
      if (route === 'executions') {
        await page.getByRole('tab', {name: /Selected Dataset/i}).click();
        await expect(page.getByText('2 matching reports')).toBeVisible();
      }
      for (const zoom of [100, 125]) {
        await page.evaluate(value => { document.documentElement.style.zoom = `${value}%`; }, zoom);
        await noHorizontalOverflow(page);
        await noOverlappingItems(page, '.sidebar nav a');
        if (route === 'scan') {
          expect(await page.locator('.asi-row-card').evaluateAll(nodes => nodes.every(node => node.scrollWidth <= node.clientWidth + 1))).toBe(true);
          await noOverlappingItems(page, '.asi-row-main > *');
        }
        await expectWarningAlignment(page);
        await page.screenshot({path: testInfo.outputPath(`${route}-${width}-${zoom}.png`), fullPage: true});
      }
    }
    expect(calls.unexpected).toEqual([]);
    expect(calls.errors).toEqual([]);
  });
}
