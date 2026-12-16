import {expect, type Page} from '@playwright/test';

/** Presentation-only geometry: each visible warning stays beside its own label. */
export async function expectWarningAlignment(page: Page) {
  const measurements = await page.locator('.warning-summary-trigger:visible').evaluateAll(buttons => buttons.map(button => {
    const anchor = button.closest('.warning-anchor');
    const label = anchor?.firstElementChild;
    const a = label?.getBoundingClientRect(), b = button.getBoundingClientRect();
    const zoom = Number.parseFloat(getComputedStyle(document.documentElement).zoom) || 1;
    return {
      name: button.getAttribute('aria-label'),
      attached: !!a && label !== button.parentElement,
      gap: a ? (b.left - a.right) / zoom : null,
      centerOffset: a ? Math.abs((b.top + b.bottom - a.top - a.bottom) / 2) / zoom : null,
      nestedControl: !!button.parentElement?.closest('summary, button, a, label'),
    };
  }));
  for (const row of measurements) {
    expect(row.attached, JSON.stringify(row)).toBe(true);
    expect(row.nestedControl, JSON.stringify(row)).toBe(false);
    expect(row.gap, JSON.stringify(row)).toBeGreaterThanOrEqual(6);
    expect(row.gap, JSON.stringify(row)).toBeLessThanOrEqual(8.5);
    expect(row.centerOffset, JSON.stringify(row)).toBeLessThanOrEqual(1);
  }
  return measurements;
}
