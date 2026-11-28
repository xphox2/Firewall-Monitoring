import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import {
  FLOW_DETECTIONS_FIXTURE,
  FLOW_STATS_FIXTURE,
  createDeferred,
  ensureFilterRowVisible,
  installStrictFlowsMocks,
  makePageOfSamples,
  sseResult,
} from './flows-fixtures';
import type { RawResponse } from './mocks';

async function horizontalOverflow(page: Page) {
  return page.evaluate(() => {
    const limit = document.documentElement.clientWidth;
    let worst = { selector: '', right: 0 };
    for (const el of Array.from(document.body.querySelectorAll('*'))) {
      let scrollable = false;
      for (let p = el.parentElement; p; p = p.parentElement) {
        const ox = getComputedStyle(p).overflowX;
        if (ox === 'auto' || ox === 'scroll') {
          scrollable = true;
          break;
        }
      }
      if (scrollable) continue;
      const rect = el.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      if (getComputedStyle(el).display === 'none') continue;
      if (rect.right > worst.right) {
        const cls =
          typeof el.className === 'string' && el.className.trim()
            ? '.' + el.className.trim().split(/\s+/).slice(0, 3).join('.')
            : '';
        worst = {
          selector: el.tagName.toLowerCase() + cls,
          right: Math.round(rect.right),
        };
      }
    }
    return { limit, worst };
  });
}

async function assertAccessibleAndNoOverflow(page: Page, stateName: string) {
  const { limit, worst } = await horizontalOverflow(page);
  expect(
    worst.right,
    `${stateName}: element ${worst.selector} reaches ${worst.right}px past ${limit}px viewport`,
  ).toBeLessThanOrEqual(limit + 1);

  const results = await new AxeBuilder({ page })
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
    .analyze();

  const serious = results.violations.filter(
    (v) => v.impact === 'serious' || v.impact === 'critical',
  );
  expect(
    serious.map((v) => ({
      id: v.id,
      impact: v.impact,
      help: v.help,
      nodes: v.nodes.slice(0, 3).map((n) => n.target.join(' ')),
    })),
    `${stateName}: serious or critical axe violations`,
  ).toEqual([]);
}

for (const theme of ['dark', 'light'] as const) {
  test(`populated Flows page passes axe and overflow in ${theme} theme across states`, async ({
    page,
  }) => {
    let holdStats = false;
    const heldStream = createDeferred<RawResponse>();

    await page.addInitScript((initialTheme: string) => {
      localStorage.setItem('fwmon-theme', initialTheme);
    }, theme);

    await installStrictFlowsMocks(page, [
      {
        match: (u) => u.pathname === '/admin/api/flows/stats/stream',
        raw: async () => {
          if (holdStats) return heldStream.promise;
          return sseResult({
            ...FLOW_STATS_FIXTURE,
            degraded: true,
            degraded_blocks: ['top_conversations'],
          });
        },
      },
      {
        match: (u) => u.pathname === '/admin/api/flows',
        body: makePageOfSamples(1, 100),
      },
      {
        match: (u) => u.pathname === '/admin/api/flows/detections',
        body: FLOW_DETECTIONS_FIXTURE,
      },
      {
        match: (u) => u.pathname === '/admin/api/flows/reclassify/status',
        body: { phase: 'rebuilding', rebuild_tier: 'daily', percent: 65, eta_hours: 2 },
      },
      {
        match: (u) => u.pathname === '/admin/api/flows/summary/status',
        body: {
          long_windows_live: true,
          tiers: { '1h': { verdict: 'catching_up', filled_to: '2026-11-28T10:00:00Z' } },
        },
      },
    ]);

    // Populated page with IPv6 source, active row, several chips, long ASN org, status banners.
    await page.goto(
      '/admin/v2/flows?src=2001%3Adb8%3A%3Aabcd%3A1234&country=DE&category=4&source=0',
    );
    await expect(page.locator('html')).toHaveAttribute('data-theme', theme);

    await expect(page.getByText('14,250')).toBeVisible();
    await expect(page.locator('.fwmon-flag').first()).toBeVisible();
    await ensureFilterRowVisible(page);
    await page.waitForTimeout(200);

    // Long ASN organisation names are truncated with ellipsis rather than overflowing.
    const viewportWidth = page.viewportSize()?.width ?? 1440;
    const topAsnClipped = await page
      .locator('button span.truncate.font-sans', {
        hasText: 'Example Global Telecommunications',
      })
      .evaluate((el) => ({
        clientWidth: el.clientWidth,
        scrollWidth: el.scrollWidth,
      }));
    expect(topAsnClipped.clientWidth).toBeGreaterThan(0);
    expect(topAsnClipped.scrollWidth).toBeGreaterThan(topAsnClipped.clientWidth);

    if (viewportWidth < 768 || viewportWidth >= 1280) {
      const chipOrgClipped = await page
        .getByTestId('flows-data-card')
        .locator('.fwmon-asn:visible', { hasText: 'AS64512' })
        .first()
        .locator('span.truncate')
        .evaluate((el) => ({
          clientWidth: el.clientWidth,
          scrollWidth: el.scrollWidth,
        }));
      expect(chipOrgClipped.clientWidth).toBeGreaterThan(0);
      expect(chipOrgClipped.clientWidth).toBeLessThanOrEqual(viewportWidth >= 1280 ? 160 : 192);
      expect(chipOrgClipped.scrollWidth).toBeGreaterThan(chipOrgClipped.clientWidth);
    }

    // 1. Conversations view + open mobile Filters panel + active row + chips
    await assertAccessibleAndNoOverflow(page, `${theme}: conversations + filters`);

    // 2. Populated Flow Samples tab + Load more button
    await page.getByRole('tab', { name: 'Flow Samples' }).click();
    await expect(page.getByText('100 loaded (recent samples only)')).toBeVisible();
    await assertAccessibleAndNoOverflow(page, `${theme}: samples tab`);

    // 3. Held loading panel (LongOpStatus visible over dimmed figures)
    holdStats = true;
    await page.getByRole('button', { name: '7d' }).click();
    await expect(page.getByTestId('long-op-status')).toBeVisible();
    await assertAccessibleAndNoOverflow(page, `${theme}: held loading panel`);
    holdStats = false;
    heldStream.resolve(sseResult(FLOW_STATS_FIXTURE));
    await expect(page.getByTestId('long-op-status')).toHaveCount(0);

    // 4. Open Detection detail drawer
    await page.getByTestId('flows-detections-card').getByRole('button', { name: 'Show' }).click();
    await expect(page.getByRole('dialog')).toContainText('Detection Details');
    await page.waitForTimeout(200);
    await assertAccessibleAndNoOverflow(page, `${theme}: detection drawer`);
  });
}
