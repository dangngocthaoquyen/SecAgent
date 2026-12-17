import {expectWarningAlignment} from './warning-alignment';
import { expect, test, type Page } from '@playwright/test';
import { reportFixture } from '../src/test/reportPresentationFixtures';
import { health, overview, page as reports } from '../src/test/fixtures';

async function mockReports(page: Page, scenario = 'long') {
  const unexpected: string[] = [];
  const record = reportFixture();
  await page.route('**/*', async route => {
    const request = route.request(), url = new URL(request.url());
    if (url.origin !== new URL(test.info().project.use.baseURL as string).origin) {
      unexpected.push('external origin'); return route.abort();
    }
    if (!url.pathname.startsWith('/api/')) return route.continue();
    if (request.method() !== 'GET') { unexpected.push(request.method()); return route.abort(); }
    const p = url.pathname;
    const json = (value: unknown) => route.fulfill({ json: value });
    if (p === '/api/reports/health') return json(health);
    if (p === '/api/reports/overview') return json(overview);
    if (p === '/api/reports/executions') return json(reports);
    if (p === '/api/testing/health') return json({ workflow_schema_version: '1.0.0', operator_mode: 'local_single_user', mode: 'offline_configuration_only', target_network_access: false, validation_nonce: 'F'.repeat(43), pi_judge_ready: false });
    if (p === '/api/testing/targets') return json({ workflow_schema_version: '1.0.0', targets: [], protocols: [] });
    if (p === '/api/testing/datasets') return json({ workflow_schema_version: '1.0.0', datasets: [] });
    if (p === '/api/testing/generator/generate-and-run/workflows') return json({ workflow_schema_version: '1.0.0', workflows: [], active_reservations: [] });
    if (p === '/api/testing/generator/status') return route.fulfill({ status: 503, json: { error: { message: 'Fixture unavailable' } } });
    if (p === '/api/testing/generic-runs') {
      if (scenario === 'loading') return;
      if (scenario === 'error') return route.fulfill({ status: 503, json: { error: { message: 'Synthetic history error' } } });
      return json({ workflow_schema_version: '1.0.0', runs: scenario === 'empty' ? [] : Array.from({ length: 36 }, (_, i) => ({ ...record, generic_run_id: (i + 1).toString(16).padStart(32, '0'), target_name: `${record.target_name} ${i + 1}` })) });
    }
    if (p === `/api/testing/generic-runs/${record.generic_run_id}`) {
      if (scenario === 'run-loading') return;
      return json(scenario === 'active' ? { ...record, status: 'running' } : record);
    }
    unexpected.push(p); return route.fulfill({ status: 404, json: { error: { message: 'Unmocked route' } } });
  });
  return unexpected;
}
async function annotate(page: Page) {
  await page.evaluate(() => {
    const label = document.createElement('div'); label.textContent = 'SYNTHETIC UI FIXTURE - NOT EXPERIMENTAL RESULTS';
    Object.assign(label.style, { position: 'fixed', bottom: '0', left: '0', background: '#172b3b', color: 'white', padding: '4px 8px', font: '11px system-ui', zIndex: '9999', pointerEvents: 'none' }); document.body.append(label);
  });
}
for (const viewport of [{ width: 1920, height: 1080 }, { width: 1536, height: 864 }, { width: 1280, height: 800 }, { width: 1024, height: 768 }]) {
  for (const zoom of [100, 125]) test(`read-only results ${viewport.width} at ${zoom}%`, async ({ page }, info) => {
    await page.setViewportSize(viewport);
    const unexpected = await mockReports(page);
    await page.goto('/#executions');
    await expect(page.getByRole('button', { name: 'View Cases', exact: true })).toHaveCount(36);
    await page.evaluate(z => { document.documentElement.style.zoom = `${z}%`; }, zoom);
    await expect(page.getByRole('heading', { name: 'Execution Results', level: 1 })).toBeVisible();
    await expect(page.getByText('On demand', { exact: true })).toBeVisible();
    const table = page.getByRole('region', { name: 'Scan runs table' });
    expect(await table.evaluate(node => node.scrollHeight > node.clientHeight && getComputedStyle(node).scrollbarWidth === 'thin')).toBe(true);
    expect(await table.locator('td .pill').evaluateAll(nodes => nodes.every(node => node.getBoundingClientRect().right <= node.closest('td')!.getBoundingClientRect().right + 1))).toBe(true);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const hint = page.getByRole('button', { name: /About Scan ID/ }).first();
    await hint.focus(); await page.keyboard.press('Enter');
    await expect(page.getByRole('tooltip')).toBeVisible();
    const popup = await page.getByRole('tooltip').boundingBox();
    expect(popup!.x).toBeGreaterThanOrEqual(0); expect(popup!.x + popup!.width).toBeLessThanOrEqual(viewport.width);
    await page.keyboard.press('Escape'); await expect(page.getByRole('tooltip')).toHaveCount(0);
    await expectWarningAlignment(page); await annotate(page); await page.screenshot({ path: info.outputPath('history.png') });
    await page.goto(`/#scan/${reportFixture().generic_run_id}`);
    await expect(page.getByRole('heading', { name: 'Execution Report', level: 1 })).toBeVisible();
    await expect(page.locator('.sidebar').getByRole('link', {name:'Execution Results'})).toHaveAttribute('aria-current','page');
    await expect(page.locator('.sidebar').getByRole('link', {name:'New Scan'})).not.toHaveAttribute('aria-current','page');
    expect(new URL(page.url()).hash).toBe(`#scan/${reportFixture().generic_run_id}`);
    await page.evaluate(z => { document.documentElement.style.zoom = `${z}%`; }, zoom);
    await expect(page.getByText(/75.0% of evaluated/)).toBeVisible();
    await expect(page.getByText(/67% of finalized/)).toBeVisible();
    await expect(page.getByText('Context changed')).toBeVisible();
    await expect(page.getByText('Evidence limitations', { exact: true })).toBeVisible();
    const denominator = page.getByRole('button', {name:'About Verdict denominators'});
    const totals = page.getByRole('button', {name:'About Distribution totals'});
    expect(await page.locator('.dist-head .info-hint-trigger').count()).toBe(1);
    await totals.scrollIntoViewIfNeeded();
    const denominatorBounds = await denominator.boundingBox(), totalsBounds = await totals.boundingBox();
    expect(totalsBounds!.y).toBeGreaterThan(denominatorBounds!.y + denominatorBounds!.height);
    await totals.focus(); await page.keyboard.press('Enter');
    await expect(page.getByRole('tooltip')).toContainText('Finalized: 18');
    await expect(page.getByRole('tooltip')).toContainText('ERROR: 2');
    await page.keyboard.press('Escape');
    await page.getByText('Report metadata', { exact: true }).click();
    await expect(page.getByText('a'.repeat(64), { exact: true })).toBeVisible();
    await page.getByLabel('Filter by Verdict').selectOption('ERROR');
    await expect(page.locator('.findings-card tbody tr')).toHaveCount(2);
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    const controls = page.locator('.findings-card .filters');
    expect(await controls.evaluate(node => Array.from(node.children).every(child => child.getBoundingClientRect().right <= node.getBoundingClientRect().right + 1))).toBe(true);
    await annotate(page); await page.locator('.findings-card').scrollIntoViewIfNeeded();
    await expectWarningAlignment(page);
    await page.screenshot({ path: info.outputPath('findings.png') });
    expect(unexpected).toEqual([]);
  });
}
for (const scenario of ['loading', 'empty', 'error']) test(`history ${scenario} is explicit`, async ({ page }) => {
  const unexpected = await mockReports(page, scenario); await page.goto('/#executions');
  if (scenario === 'loading') await expect(page.getByText(/Loading.*Scan Runs/i).first()).toBeVisible();
  if (scenario === 'empty') {
    // Wait for the existing available-dataset fallback before selecting the empty source.
    await expect(page.getByRole('tab', {name:/Selected Dataset/})).toHaveAttribute('aria-selected', 'true');
    await page.getByRole('tab', {name:'Scan Runs (0)', exact:true}).click();
    await expect(page.getByText(/No.*scan runs/i).first()).toBeVisible();
  }
  if (scenario === 'error') {
    // Existing fallback selects the available reporting dataset; inspect the failed source explicitly.
    await expect(page.getByText('Workflow API unavailable').first()).toBeVisible();
    await page.getByRole('tab', { name: 'Scan Runs', exact: true }).click();
    await expect(page.getByRole('alert').first()).toBeVisible();
  }
  expect(unexpected).toEqual([]);
});
test('active record retains New scan context', async ({ page }) => {
  await mockReports(page, 'active'); await page.goto(`/#scan/${reportFixture().generic_run_id}`);
  await expect(page.getByRole('region', { name: 'Step 3: Live Scan Progress' })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'New scan', exact: true })).toBeVisible();
  await expect(page.getByRole('heading', { name: 'Execution Report' })).toHaveCount(0);
  await expect(page.locator('.sidebar').getByRole('link', {name:'New Scan'})).toHaveAttribute('aria-current','page');
  await expect(page.locator('.sidebar').getByRole('link', {name:'Execution Results'})).not.toHaveAttribute('aria-current','page');
});

test('unresolved run ID does not imply historical navigation and leaving a report clears context', async ({page}) => {
  await mockReports(page,'run-loading'); await page.goto(`/#scan/${reportFixture().generic_run_id}`);
  await expect(page.locator('.sidebar').getByRole('link',{name:'New Scan'})).toHaveAttribute('aria-current','page');
  await expect(page.getByRole('heading',{name:'Execution Report'})).toHaveCount(0);
  // Register the new mock first; never expose a polling gap to the Vite API proxy.
  await mockReports(page);
  await page.reload(); await expect(page.getByRole('heading',{name:'Execution Report',exact:true})).toBeVisible();
  await expect(page.locator('.sidebar').getByRole('link',{name:'Execution Results'})).toHaveAttribute('aria-current','page');
  await page.locator('.sidebar').getByRole('link',{name:'Datasets'}).click();
  await expect(page.locator('.sidebar').getByRole('link',{name:'Datasets'})).toHaveAttribute('aria-current','page');
  await page.locator('.sidebar').getByRole('link',{name:'New Scan'}).click();
  await expect(page.locator('.sidebar').getByRole('link',{name:'New Scan'})).toHaveAttribute('aria-current','page');
  await expect(page.getByRole('heading',{name:'New scan',exact:true})).toBeVisible();
});
