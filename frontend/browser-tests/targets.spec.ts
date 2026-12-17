import { expect, test } from '@playwright/test';
import { catalog, workflowHealth, valid } from '../src/test/targetFixtures';
import { health, overview, page as rows } from '../src/test/fixtures';

test('offline Targets selection and validation on desktop and mobile; reporting navigation retained', async ({ page }) => {
  await page.route('**/api/testing/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path.endsWith('/health')) return route.fulfill({ json: workflowHealth });
    if (path.endsWith('/targets')) return route.fulfill({ json: catalog });
    if (path.endsWith('/target-drafts/validate')) return route.fulfill({ json: valid });
    if (path.endsWith('/generic-runs')) return route.fulfill({ json: { workflow_schema_version: '1.0.0', runs: [] } });
    return route.fulfill({ status: 404, json: { error: { code: 'not_found' } } });
  });
  await page.route('**/api/reports/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    await route.fulfill({ json: path.endsWith('/health') ? health : path.endsWith('/overview') ? overview : rows });
  });

  await page.goto('/#targets');
  await expect(page.getByRole('heading', { name: 'Reviewed lab' })).toBeVisible();
  await page.getByText('Advanced Settings', { exact: true }).click();
  await page.getByRole('button', { name: 'Validate Configuration' }).click();
  await expect(page.getByText('Configuration valid', { exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: /Test Connection/ })).toBeDisabled();

  await page.getByLabel('Target', { exact: true }).selectOption('lab-two');
  await expect(page.getByText('Review required', { exact: true })).toBeVisible();

  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);

  await page.getByRole('link', { name: 'Execution Results' }).click();
  await expect(page.getByRole('region', { name: 'Saved run history' })).toBeVisible();
});

test('groups synthetic agents by platform without implying connection or execution', async ({ page }) => {
  const other = {
    ...catalog.targets[0],
    id: 'lab-three',
    name: 'Other platform agent',
    platform_id: 'other-platform',
    platform_name: 'Other Platform',
    models: ['other-model'],
    default_model: 'other-model',
    timeout_default: 12,
  };
  await page.route('**/api/testing/**', async (route) => {
    const path = new URL(route.request().url()).pathname;
    await route.fulfill({
      json: path.endsWith('/health')
        ? workflowHealth
        : path.endsWith('/targets')
          ? { ...catalog, targets: [...catalog.targets, other] }
          : valid,
    });
  });

  await page.goto('/#targets');
  await page.getByLabel('Platform').selectOption('other-platform');
  await expect(page.getByRole('heading', { name: 'Other platform agent' })).toBeVisible();
  await expect(page.getByLabel('Target', { exact: true }).locator('option')).toHaveCount(1);
  await page.getByText('Advanced Settings', { exact: true }).click();
  await expect(page.getByLabel('Model')).toHaveValue('other-model');
  await expect(page.getByLabel('Timeout (seconds)')).toHaveValue('12');
  await expect(page.getByText('Configuration not validated')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Test Connection' })).toBeDisabled();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
});
