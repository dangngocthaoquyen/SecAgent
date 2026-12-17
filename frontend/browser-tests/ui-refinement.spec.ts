import {expect, test} from '@playwright/test';
import {preset, valid, workflowHealth} from '../src/test/targetFixtures';

const targets = [
  {...preset, id: 'research-agent', name: 'Research assistant', platform_name: 'Research lab',
    platform_id: 'research-lab', connection_probe: {status: 'supported', reason: 'reviewed_exact_endpoint',
      active_probe_authorized: true, security_execution_authorized: false}},
  {...preset, id: 'code-agent', name: 'Code assistant', platform_name: 'Developer lab',
    platform_id: 'developer-lab', profile_revision: 'b'.repeat(64),
    endpoint: 'http://127.0.0.1:7200/v1/chat/completions'},
];

const viewports = [
  {width: 1920, height: 1080},
  {width: 1536, height: 864},
  {width: 1280, height: 800},
  {width: 1024, height: 768},
];

for (const viewport of viewports) {
  for (const zoom of [100, 125]) {
    test(`Targets fixture layout ${viewport.width}x${viewport.height} at ${zoom}%`, async ({page}, testInfo) => {
      await page.setViewportSize(viewport);
      const unexpected: string[] = [];
      await page.route('**/api/**', async route => {
        const path = new URL(route.request().url()).pathname;
        if (path.endsWith('/health')) return route.fulfill({json: {
          ...workflowHealth, target_management_enabled: true, operator_mode: 'local_single_user',
          evidence_sources_enabled: true,
        }});
        if (path.endsWith('/targets')) return route.fulfill({json: {
          workflow_schema_version: '1.0.0', targets, protocols: [],
        }});
        if (path.endsWith('/target-drafts/validate')) {
          const draft = route.request().postDataJSON();
          return route.fulfill({json: {...valid, target_id: draft.target_id, profile_revision: draft.profile_revision}});
        }
        if (path.includes('/application-contexts/target/')) {
          const targetId = decodeURIComponent(path.split('/').at(-1) ?? '');
          const selected = targets.find(target => target.id === targetId)!;
          return route.fulfill({json: {workflow_schema_version: '1.0.0', binding_status: 'current', context: {
            schema_version: '1.0.0', provenance: 'operator_declared', revision_sha256: 'c'.repeat(64),
            updated_at: '2026-12-01T00:00:00Z', draft: {
              target_id: targetId, target_revision: selected.profile_revision,
              purpose: 'Assists researchers with literature review and secure document analysis.',
              features: 'Searches approved documents and summarizes relevant findings.',
              domain_industry: 'Security research', operational_constraints: 'Use approved sources only.',
              users: 'Researchers and supervisors',
              redteam_personas: 'External researcher testing access boundaries.',
              field_provenance: {purpose: 'operator_confirmed'},
            },
          }}});
        }
        if (path.includes('/evidence-sources/target/')) return route.fulfill({json: {
          workflow_schema_version: '1.0.0', sources: [], allowed_endpoints: [], action_verification_supported: false,
        }});
        unexpected.push(path);
        return route.fulfill({status: 404, json: {error: {code: 'not_found'}}});
      });
      await page.goto('/#targets');
      await expect(page.getByRole('heading', {name: 'Targets', level: 1})).toBeVisible();
      await expect(page.getByRole('heading', {name: 'Research assistant'})).toBeVisible();
      await expect(page.locator('main h1')).toHaveCount(1);
      await expect(page.locator('.breadcrumb')).toHaveCount(0);
      await expect(page.locator('.target-basic')).toHaveCount(0);
      await expect(page.getByRole('region', {name: 'Overview'})).toContainText('Saved timeout');
      await expect(page.getByRole('region', {name: 'Application Context'})).toHaveCount(1);
      await expect(page.getByRole('textbox', {name: 'Purpose'})).toHaveValue(/Assists researchers/);
      await expect(page.locator('.evidence-sources')).toHaveCount(1);
      await expect(page.locator('.target-evidence-drawer')).toHaveCount(0);
      await page.evaluate(value => { document.documentElement.style.zoom = `${value}%`; }, zoom);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      const purpose = page.getByRole('textbox', {name: 'Purpose'});
      expect(await purpose.evaluate(el => getComputedStyle(el).fontFamily.toLowerCase())).not.toMatch(/monospace/);
      expect(await purpose.evaluate(el => el.clientHeight)).toBeGreaterThanOrEqual(100);
      await page.screenshot({path: testInfo.outputPath(`targets-${viewport.width}-${zoom}.png`), fullPage: true});
      await page.locator('.target-metadata-section > summary').click();
      await expect(page.locator('.target-metadata-section')).toContainText('Profile revision');
      await expect(page.locator('.target-metadata-section')).not.toContainText('Core application information');
      await page.locator('.evidence-sources > summary').click();
      await expect(page.getByText('No evidence sources configured.')).toBeVisible();
      expect(unexpected).toEqual([]);
    });
  }
}
