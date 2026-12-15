import { expect, test } from '@playwright/test';
import { health, overview, page as executionPage } from '../src/test/fixtures';
import { evidenceRouteFixtures, scanId, caseRunId } from '../src/test/evidenceRouteFixtures';

test('Scan Results and Execution Results render the same normalized evidence using only fixture GETs', async ({ page }, testInfo) => {
  const { run, native } = evidenceRouteFixtures();
  const writes: string[] = [];
  const nativeReads: string[] = [];
  let readContext = 'scan';
  const screenshotPath = (name: string) => process.env.SECAGENT_UI_FIXTURE_OUTPUT
    ? `${process.env.SECAGENT_UI_FIXTURE_OUTPUT}/${name}` : testInfo.outputPath(name);
  // Never attach to the user's browser or allow fixture requests to reach a
  // target, provider, workflow mutation or unmocked backend endpoint.
  await page.route('**/*', async route => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin !== 'http://127.0.0.1:5173') return route.abort();
    if (!url.pathname.startsWith('/api/')) return route.continue();
    if (request.method() !== 'GET') {
      writes.push(url.pathname);
      return route.fulfill({ status: 405, json: { error: { code: 'fixture_read_only' } } });
    }
    const path = url.pathname;
    if (path === '/api/testing/health') return route.fulfill({ json: {
      workflow_schema_version: '1.0.0', status: 'ok', mode: 'offline_configuration_only', target_network_access: false,
      validation_nonce: 'n'.repeat(43), operator_mode: 'local_single_user', generic_runner_enabled: true,
    } });
    if (path === '/api/testing/targets' || path === '/api/testing/managed-targets')
      return route.fulfill({ json: { workflow_schema_version: '1.0.0', targets: [], protocols: [] } });
    if (path === '/api/testing/datasets') return route.fulfill({ json: { workflow_schema_version: '1.0.0', datasets: [] } });
    if (path === `/api/testing/generic-runs/${scanId}`) return route.fulfill({ json: run });
    if (path === '/api/testing/generic-runs') return route.fulfill({ json: { workflow_schema_version: '1.0.0', runs: [run] } });
    if (path === '/api/reports/health') return route.fulfill({ json: health });
    if (path === '/api/reports/overview') return route.fulfill({ json: overview });
    if (path === '/api/reports/executions') return route.fulfill({ json: executionPage });
    if (path === '/api/reports/saved-runs') return route.fulfill({ json: {
      api_schema_version: '1.0.0', page: 1, page_size: 25, total: 1, invalid_artifact_count: 0,
      items: [{ run_id: caseRunId, kind: 'controlled', testcase_id: run.cases[0].case_id, target_id: run.target_id,
        asi_category: 'ASI02', verdict: 'FAIL', started_at: null, report_sha256: native.snapshot_sha256, evidence_provenance: 'target_reported' }],
    } });
    if (path === `/api/reports/runs/${caseRunId}`) {
      nativeReads.push(readContext);
      return route.fulfill({ json: native });
    }
    return route.fulfill({ status: 404, json: { error: { code: 'fixture_not_found' } } });
  });
  await page.goto(`/#scan/${scanId}`);
  await page.getByRole('button', { name: 'View details' }).click();
  const drawer = page.getByRole('dialog');
  await drawer.getByRole('tab', { name: 'Evidence', exact: true }).click();
  await expect(drawer.getByText('Reported outcome only', { exact: true })).toBeVisible();
  const cards = drawer.locator('article.evidence-card');
  await expect(cards).toHaveCount(2);
  for (const card of await cards.all()) {
    await expect(card.locator('.facts > div').filter({ has: page.locator('dt', { hasText: /^Reported entry status$/ }) })).toHaveText('Reported entry statusUnavailable');
  }
  await expect(drawer.getByText('Response-bearing event (terminal role unconfirmed)', { exact: true })).toBeVisible();
  await expect(drawer.getByText('Result metadata only; outcome unknown', { exact: true })).toBeVisible();
  await expect(drawer.getByRole('region', { name: 'Evidence reading and coverage' })).toContainText('unknown');
  await expect(drawer).not.toContainText('PRIVATE_GENERIC_MUST_NOT_RENDER');
  await drawer.getByText('Reported entry status', { exact: true }).first().scrollIntoViewIfNeeded();
  await expect(drawer.getByText('Reported entry status', { exact: true }).first()).toBeInViewport();
  await page.screenshot({ path: screenshotPath('scan-results-after.png'), fullPage: true });
  // The development App mounts under React.StrictMode: each effect performs
  // an initial aborted GET and a replacement GET. These are fixture reads.
  expect(nativeReads).toEqual(['scan', 'scan']);

  readContext = 'execution';
  await page.goto('/#executions');
  await page.getByRole('tab', { name: /Native Reports/ }).click();
  await page.getByRole('link', { name: run.cases[0].case_id, exact: true }).click();
  await expect(page).toHaveURL(new RegExp('#run/' + caseRunId));
  await expect(page.getByRole('heading', { name: 'Evidence reading and coverage' })).toBeVisible();
  await expect(page.getByText('Reported outcome only', { exact: true }).first()).toBeVisible();
  await expect(page.getByText('Reported entry status', { exact: true }).first()).toBeVisible();
  await page.screenshot({ path: screenshotPath('execution-results-after.png'), fullPage: true });
  expect(nativeReads).toEqual(['scan', 'scan', 'execution', 'execution']);
  expect(writes).toEqual([]);
  expect(run.cases[0].verdict).toBe('FAIL');
  expect(native.execution.security.verdict).toBe('FAIL');
});
