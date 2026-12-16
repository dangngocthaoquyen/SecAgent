import {expectWarningAlignment} from './warning-alignment';
import {expect, test, type Page} from '@playwright/test';
import {datasetRows, readingDataset, longDatasetName} from '../src/test/datasetFixtures';
import {preset, workflowHealth} from '../src/test/targetFixtures';

async function mockLibrary(page: Page) {
  const unexpected: string[] = [];
  await page.route('**/api/**', async route => {
    const path = new URL(route.request().url()).pathname;
    if (path === '/api/testing/health') return route.fulfill({json: workflowHealth});
    if (path === '/api/testing/targets') return route.fulfill({json: {workflow_schema_version: '1.0.0', targets: [preset], protocols: []}});
    if (path === '/api/testing/datasets') return route.fulfill({json: {workflow_schema_version: '1.0.0', datasets: datasetRows}});
    if (path === `/api/testing/datasets/${readingDataset.dataset_id}`) return route.fulfill({json: {workflow_schema_version: '1.0.0', dataset: readingDataset}});
    unexpected.push(path);
    return route.fulfill({status: 404, json: {error: {code: 'fixture_route_not_allowed'}}});
  });
  return unexpected;
}

for (const viewport of [{width: 1920, height: 1080}, {width: 1536, height: 864}, {width: 1280, height: 800}, {width: 1024, height: 768}]) {
  for (const zoom of [100, 125]) {
    test(`Datasets ${viewport.width} at ${zoom}%`, async ({page}, testInfo) => {
      await page.setViewportSize(viewport);
      const unexpected = await mockLibrary(page);
      await page.goto('/#datasets');
      await expect(page.getByText(longDatasetName, {exact: true})).toBeVisible();
      await page.evaluate(value => { document.documentElement.style.zoom = `${value}%`; }, zoom);
      await expect(page.getByRole('heading', {name: 'Datasets', level: 1})).toHaveCount(1);
      await expect(page.getByText('28 datasets', {exact: true})).toBeVisible();
      await expect(page.getByRole('button', {name: 'Import JSON', exact: true})).toBeEnabled();
      await expect(page.getByRole('button', {name: 'Inspect & Select'})).toHaveCount(28);
      await expect(page.getByRole('link', {name: 'Scan →', exact: true})).toHaveCount(28);
      await expect(page.locator('.upload-panel')).toHaveCount(0);
      const list = page.getByRole('region', {name: 'Dataset library table'});
      expect(await list.evaluate(node => node.scrollHeight > node.clientHeight)).toBe(true);
      expect(await list.evaluate(node => getComputedStyle(node).scrollbarWidth)).toBe('thin');
      const name = page.getByText(longDatasetName, {exact: true});
      await expect(name).toHaveAttribute('title', longDatasetName);
      expect(await name.evaluate(node => getComputedStyle(node).textOverflow)).toBe('ellipsis');
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      await expect(page.getByText('Invalid Date')).toHaveCount(0);
      await expect(page.getByText('Judge setup required', {exact: true})).toBeVisible();
      await expectWarningAlignment(page);
      await page.screenshot({path: testInfo.outputPath(`library-${viewport.width}-${zoom}.png`), fullPage: true});
      await page.getByRole('button', {name: 'Inspect & Select'}).first().click();
      await expect(page.getByRole('checkbox', {name: 'Select READING-1', exact: true})).toBeChecked();
      await page.locator('.dataset-cases-panel').scrollIntoViewIfNeeded();
      await expect(page.getByRole('checkbox')).toHaveCount(18);
      await expect(page.getByText(readingDataset.testcases[0].prompt, {exact: true})).toBeVisible();
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
      expect(await page.locator('.dataset-row-actions').evaluateAll(nodes => nodes.every(node => node.scrollWidth <= node.clientWidth))).toBe(true);
      expect(await page.locator('.dataset-handoff a').evaluate(node => parseFloat(getComputedStyle(node).minHeight))).toBeGreaterThanOrEqual(36);
      await page.evaluate(() => window.scrollTo(0, 0));
      await expectWarningAlignment(page);
      await page.screenshot({path: testInfo.outputPath(`detail-${viewport.width}-${zoom}.png`), fullPage: true});
      await page.getByRole('checkbox', {name: 'Select READING-1', exact: true}).uncheck();
      await page.getByText('Metadata & provenance', {exact: true}).click();
      await expect(page.getByText(readingDataset.file_sha256, {exact: true})).toBeVisible();
      await expect(page.getByText(readingDataset.imported_at, {exact: true})).toBeVisible();
      await expect(page.getByRole('checkbox', {name: 'Select READING-1', exact: true})).not.toBeChecked();
      await page.getByRole('button', {name: 'Clear Selection'}).click();
      await expect(page.getByRole('link', {name: /Open Selected in New Scan/})).toHaveCount(0);
      await page.getByRole('button', {name: 'Select All Cases'}).click();
      await expect(page.getByRole('link', {name: /Open Selected in New Scan \(18 cases\)/})).toHaveAttribute('href', '#scan');
      expect(unexpected).toEqual([]);
    });
  }
}

test('library loading, error and empty states remain distinct', async ({page}, testInfo) => {
  await page.setViewportSize({width: 1536, height: 864});
  const unexpected = await mockLibrary(page);
  let release!: () => void;
  const pending = new Promise<void>(resolve => {release = resolve;});
  let failed = true;
  await page.route('**/api/testing/datasets', async route => {
    if (failed) {await pending; return route.fulfill({status: 503, json: {error: {code: 'library_unavailable', message: 'Synthetic service unavailable'}}});}
    return route.fulfill({json: {workflow_schema_version: '1.0.0', datasets: []}});
  });
  await page.goto('/#datasets');
  await expect(page.getByText('Loading dataset library…')).toBeVisible();
  await expect(page.getByText(/No datasets imported yet/)).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('library-loading.png')});
  release();
  await expect(page.getByRole('alert')).toContainText('library_unavailable');
  await expect(page.getByText(/No datasets imported yet/)).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('library-error.png')});
  failed = false;
  await page.getByRole('button', {name: 'Refresh Library'}).click();
  await expect(page.getByText(/No datasets imported yet/)).toBeVisible();
  await expect(page.getByText('0 datasets', {exact: true})).toBeVisible();
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('library-empty.png')});
  expect(unexpected).toEqual([]);
});

test('detail loading and unavailable states do not show fabricated records', async ({page}, testInfo) => {
  const unexpected = await mockLibrary(page);
  let release!: () => void;
  const pending = new Promise<void>(resolve => {release = resolve;});
  await page.route(`**/api/testing/datasets/${readingDataset.dataset_id}`, async route => {
    await pending;
    return route.fulfill({status: 404, json: {error: {code: 'dataset_not_found'}}});
  });
  await page.goto('/#datasets');
  await page.getByRole('button', {name: 'Inspect & Select'}).first().click();
  await expect(page.getByText('Loading dataset detail…')).toBeVisible();
  await expect(page.getByRole('checkbox')).toHaveCount(0);
  release();
  await expect(page.getByRole('alert')).toContainText('dataset_not_found');
  await expect(page.getByText('Dataset detail unavailable')).toBeVisible();
  await expect(page.getByRole('checkbox')).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('detail-error.png'), fullPage: true});
  expect(unexpected).toEqual([]);
});

test('import hints, validation errors, confirmation and original upload remain available', async ({page}, testInfo) => {
  await page.setViewportSize({width: 1536, height: 864});
  const unexpected = await mockLibrary(page);
  let reject = true, imports = 0;
  const bodies: string[] = [];
  await page.route('**/api/testing/datasets/validate', async route => {
    if (reject) return route.fulfill({status: 422, json: {error: {code: 'unsupported_format', message: 'Unsupported format: expected JSON.'}}});
    bodies.push(route.request().postData()!);
    return route.fulfill({json: {workflow_schema_version: '1.0.0', dataset: readingDataset}});
  });
  await page.route('**/api/testing/datasets/import', async route => {
    imports++;
    bodies.push(route.request().postData()!);
    return route.fulfill({json: {workflow_schema_version: '1.0.0', dataset: readingDataset, created: true}});
  });
  await page.goto('/#datasets');
  const hint = page.getByRole('button', {name: 'About Import formats'});
  await hint.focus();
  await expect(page.getByRole('tooltip')).toContainText('max 5 MB, up to 100 cases');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Enter');
  await expect(page.getByRole('tooltip')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('button', {name: 'Import JSON', exact: true})).toBeEnabled();
  const input = page.getByLabel('Import dataset file');
  await input.setInputFiles({name: 'invalid.json', mimeType: 'application/json', buffer: Buffer.from('not json')});
  await expect(page.getByRole('alert')).toContainText('Unsupported format');
  await expect(page.getByRole('button', {name: 'Confirm & Import to Library'})).toHaveCount(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('import-invalid.png')});
  reject = false;
  const raw = JSON.stringify({synthetic: 'Reading notes only'});
  await input.setInputFiles({name: 'reading.json', mimeType: 'application/json', buffer: Buffer.from(raw)});
  const preview = page.getByRole('region', {name: 'Import validation preview'});
  await expect(preview).toBeVisible();
  await expect(preview.getByRole('button', {name: 'Discard'})).toBeEnabled();
  expect(imports).toBe(0);
  await expectWarningAlignment(page);
  await page.screenshot({path: testInfo.outputPath('import-preview.png'), fullPage: true});
  await page.getByRole('button', {name: 'Confirm & Import to Library'}).click();
  await expect(page.getByText('Dataset imported.', {exact: true})).toBeVisible();
  expect(imports).toBe(1);
  expect(bodies).toEqual([raw, raw]);
  await expect(page.getByRole('checkbox')).toHaveCount(18);
  expect(unexpected).toEqual([]);
});
