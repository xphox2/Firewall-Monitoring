import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

/*
 * The filter bars are one wrapping row of compact controls.
 *
 * They were once one control per line: the shared select is a full-width
 * form control, and a full-width item in a wrapping row takes the whole
 * line. Nothing noticed, because the only geometry the suite measured was
 * sideways overflow. This measures the bars themselves, with names as long
 * as the real ones.
 */

const LONG_DEVICE = 'FW-HEADQUARTERS-DATACENTER-EAST-PRIMARY-CLUSTER-NODE-01';
const LONG_TYPE = 'INTERFACE_ERROR_RATE_THRESHOLD_EXCEEDED_ON_UPLINK';

const HANDLERS: ApiHandler[] = [
  {
    match: (url) => url.pathname === '/admin/api/devices',
    body: [
      { id: 1, name: LONG_DEVICE, site_id: 1 },
      { id: 2, name: 'FW-2', site_id: 1 },
    ],
  },
  {
    match: (url) => url.pathname === '/admin/api/probes',
    body: [{ id: 1, name: 'collector-branch-office-synology-01' }],
  },
  {
    match: (url) => url.pathname === '/admin/api/sites',
    body: [{ id: 1, name: 'Headquarters and Primary Datacenter Campus' }],
  },
  {
    match: (url) => url.pathname === '/admin/api/alerts',
    body: { alerts: [], total: 0 },
  },
  {
    match: (url) => url.pathname === '/admin/api/alerts/stats',
    body: {
      total: 1,
      by_severity: [{ key: 'critical', count: 1 }],
      by_type: [{ key: LONG_TYPE, count: 1 }],
      over_time: [],
    },
  },
  {
    match: (url) => url.pathname === '/admin/api/traps/stats',
    body: {
      total: 1,
      by_severity: [{ key: 'critical', count: 1 }],
      by_type: [],
      over_time: [],
    },
  },
];

interface Bar {
  name: string;
  route: string;
  testId: string;
  /** The most lines the bar may take at the desktop width. */
  maxLines: number;
}

const BARS: Bar[] = [
  { name: 'events stream', route: '/admin/v2/events?tab=stream', testId: 'events-stream-filter-bar', maxLines: 2 },
  { name: 'events security', route: '/admin/v2/events?tab=security', testId: 'events-security-filter-bar', maxLines: 2 },
  { name: 'syslog', route: '/admin/v2/syslog', testId: 'syslog-filter-bar', maxLines: 1 },
  { name: 'alerts', route: '/admin/v2/alerts', testId: 'alerts-filter-bar', maxLines: 1 },
  { name: 'traps', route: '/admin/v2/traps', testId: 'traps-filter-bar', maxLines: 1 },
  { name: 'threat intel', route: '/admin/v2/threat-intel?tab=feeds', testId: 'threat-intel-filter-bar', maxLines: 1 },
];

/** Geometry of a bar: how many lines its children take, and its controls' sizes. */
async function measure(page: Page, testId: string) {
  return page.getByTestId(testId).evaluate((bar) => {
    // Lines are told apart by vertical CENTRE: the funnel and a checkbox
    // label are shorter than a control, so their tops differ on one line.
    const centres = Array.from(bar.children)
      .map((child) => {
        const rect = child.getBoundingClientRect();
        return rect.top + rect.height / 2;
      })
      .sort((a, b) => a - b);
    let lines = 0;
    let last = Number.NEGATIVE_INFINITY;
    for (const centre of centres) {
      if (centre - last > 10) lines += 1;
      last = centre;
    }
    const heights = Array.from(
      bar.querySelectorAll('select, input:not([type=checkbox]), button'),
    ).map((el) => Math.round(el.getBoundingClientRect().height));
    const selectWidths = Array.from(bar.querySelectorAll('select')).map((el) =>
      Math.round(el.getBoundingClientRect().width),
    );
    return { lines, heights, selectWidths, barWidth: Math.round(bar.getBoundingClientRect().width) };
  });
}

for (const bar of BARS) {
  test(`the ${bar.name} filter bar is a compact row`, async ({ page }) => {
    await installApiMocks(page, HANDLERS);
    await page.goto(bar.route);

    const locator = page.getByTestId(bar.testId);
    await expect(locator).toBeVisible();
    // The long device name has arrived, so the selects are at their widest.
    if (bar.testId !== 'threat-intel-filter-bar') {
      await expect(locator.getByRole('option', { name: LONG_DEVICE })).toBeAttached();
    }
    if (bar.testId === 'alerts-filter-bar') {
      await expect(locator.getByRole('option', { name: LONG_TYPE })).toBeAttached();
    }

    const geometry = await measure(page, bar.testId);

    // A select is as wide as its content and capped; it never takes the line.
    expect(geometry.selectWidths.length).toBeGreaterThan(0);
    for (const width of geometry.selectWidths) {
      expect(width).toBeLessThanOrEqual(220);
      expect(width).toBeLessThan(geometry.barWidth - 40);
    }

    // Every control in the bar is the same height.
    expect(new Set(geometry.heights).size).toBe(1);
    expect(geometry.heights[0]).toBe(28);

    const width = page.viewportSize()?.width ?? 0;
    if (width >= 1440) {
      expect(geometry.lines).toBeLessThanOrEqual(bar.maxLines);
    }
  });
}

test('syslog: Clear resets the filters the page holds itself', async ({ page }) => {
  await installApiMocks(page, HANDLERS);
  await page.goto('/admin/v2/syslog');
  const bar = page.getByTestId('syslog-filter-bar');

  await expect(bar.getByRole('button', { name: /^Clear/ })).toHaveCount(0);

  const search = bar.getByLabel('Full-text search raw syslog messages');
  await search.fill('link down');
  await bar.getByLabel('Filter by syslog severity').selectOption('3');
  await bar.getByRole('button', { name: 'Clear 2' }).click();

  await expect(search).toHaveValue('');
  await expect(bar.getByLabel('Filter by syslog severity')).toHaveValue('');
  await expect(bar.getByRole('button', { name: /^Clear/ })).toHaveCount(0);
});

test('traps: Clear resets the filters the page holds itself, and no probe filter is offered', async ({ page }) => {
  await installApiMocks(page, HANDLERS);
  await page.goto('/admin/v2/traps');
  const bar = page.getByTestId('traps-filter-bar');

  // The trap endpoint has no probe parameter.
  await expect(bar.getByLabel('Filter by probe')).toHaveCount(0);

  const search = bar.getByLabel('Search the loaded traps by OID, type or message');
  const trapType = bar.getByLabel('Filter by trap type');
  await search.fill('1.3.6.1');
  await trapType.fill('linkDown');
  await bar.getByLabel('Filter by trap severity').selectOption('critical');
  await bar.getByRole('button', { name: 'Clear 3' }).click();

  await expect(search).toHaveValue('');
  await expect(trapType).toHaveValue('');
  await expect(bar.getByLabel('Filter by trap severity')).toHaveValue('');
});
