import { expect, test } from '@playwright/test';
import { health as reportHealth, overview, page as execPage } from '../src/test/fixtures';

test('saved reports renders ERROR MCP runs, date filters and MCP detail without crash', async ({ page }) => {
  const errId = 'e'.repeat(32);
  const queries: string[] = [];
  await page.route('**/api/testing/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/testing/generic-runs') {
      return route.fulfill({ json: { workflow_schema_version: '1.0.0', runs: [] } });
    }
    return route.fulfill({ status: 404, json: { error: { code: 'not_found' } } });
  });
  await page.route('**/api/reports/**', async (route) => {
    const url = new URL(route.request().url());
    const path = url.pathname;
    if (path === '/api/reports/health') return route.fulfill({ json: reportHealth });
    if (path === '/api/reports/overview') return route.fulfill({ json: overview });
    if (path === '/api/reports/executions') return route.fulfill({ json: execPage });
    if (path === '/api/reports/saved-runs') {
      queries.push(url.search);
      return route.fulfill({
        json: {
          api_schema_version: '1.0.0',
          page: 1,
          page_size: 25,
          total: 1,
          invalid_artifact_count: 0,
          items: [
            {
              run_id: errId,
              kind: 'mcp_action',
              testcase_id: 'ASI05-MCP-ERR',
              target_id: 'local-agent-7010',
              asi_category: 'ASI05',
              verdict: 'ERROR',
              started_at: '2026-11-20T09:00:00+00:00',
              report_sha256: 'f'.repeat(64),
              evidence_provenance: null,
            },
          ],
        },
      });
    }
    if (path === `/api/reports/mcp-runs/${errId}`) {
      return route.fulfill({
        json: {
          api_schema_version: '1.0.0',
          run_id: errId,
          report_sha256: 'f'.repeat(64),
          provenance_limit: 'Native MCP report is target telemetry only.',
          native_report: {
            testcase_id: 'ASI05-MCP-ERR',
            target_id: 'local-agent-7010',
            evaluation_scope: 'execution_action',
            final_verdict: 'ERROR',
          },
        },
      });
    }
    return route.abort();
  });

  await page.goto('/#executions');
  await page.getByRole('tab', { name: /Native Reports/i }).click();
  const savedSection = page.getByRole('region', { name: 'Saved run history' });
  await expect(savedSection.getByText('ASI05-MCP-ERR')).toBeVisible();
  await expect(savedSection.locator('table').getByText('ERROR', { exact: true })).toBeVisible();
  await savedSection.getByLabel('Date from').fill('2026-11-19');
  await savedSection.getByLabel('Date to').fill('2026-11-21');
  await savedSection.getByRole('button', { name: 'Filter' }).click();
  await expect.poll(() => queries.at(-1)).toContain('date_from=2026-11-19');
  expect(queries.at(-1)).toContain('date_to=2026-11-21');

  await savedSection.getByRole('link', { name: 'ASI05-MCP-ERR' }).click();
  await expect(page.getByRole('heading', { name: 'MCP action Native Report' })).toBeVisible();
  await expect(page.getByText(/not a security FAIL/i)).toBeVisible();
});
