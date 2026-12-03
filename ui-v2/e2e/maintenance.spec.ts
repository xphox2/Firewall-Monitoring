import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';
import { dataView } from './helpers';

test('schedules a weekly recurring maintenance window', async ({ page }) => {
  const posted: Array<Record<string, unknown>> = [];
  let windows: Array<Record<string, unknown>> = [];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/maintenance-windows',
      method: 'GET',
      onRequest: () => windows,
    },
    {
      match: (url) => url.pathname === '/admin/api/maintenance-windows/active',
      body: [],
    },
    {
      match: (url) => url.pathname === '/admin/api/maintenance-windows',
      method: 'POST',
      onRequest: (request) => {
        const body = request.postDataJSON() as Record<string, unknown>;
        posted.push(body);
        windows = [{ id: 42, ...body }];
        return windows[0];
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/devices',
      body: [{ id: 1, name: 'FW-1' }],
    },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-types', body: [] },
  ]);

  await page.goto('/admin/v2/maintenance');
  await expect(page.getByRole('heading', { name: /Scheduled Maintenance/ })).toBeVisible();

  await page.getByRole('button', { name: 'Schedule Window' }).click();
  await expect(page.getByRole('heading', { name: 'Schedule Maintenance Window' })).toBeVisible();

  await page.getByPlaceholder('FortiOS 7.4 Patch Window').fill('Weekly patching');
  await page.getByLabel('Repeat this window').check();
  await page.getByLabel('Repeat frequency').selectOption('weekly');
  await page.getByText('Mon', { exact: true }).click();
  await page.getByText('Wed', { exact: true }).click();

  await page.getByRole('button', { name: 'Save Window' }).click();
  await expect(page.getByText('Maintenance window scheduled')).toBeVisible();
  // The list is refetched after the create: the card/table must show the
  // recurrence, not just accept the payload.
  const table = dataView(page);
  await expect(table.getByText('Weekly patching')).toBeVisible();
  await expect(table.getByText('Weekly · Mon, Wed')).toBeVisible();

  expect(posted).toHaveLength(1);
  expect(posted[0]).toMatchObject({
    name: 'Weekly patching',
    recurring: true,
    recur_rule: 'weekly',
    recur_days: 'mon,wed',
  });
  expect(String(posted[0].start_time)).toMatch(/Z$/);
  expect(String(posted[0].end_time)).toMatch(/Z$/);
});

// Four states, as the classic console: a series that has started and is
// between occurrences reads "Recurring", not "Scheduled".
test('labels each window active, scheduled, recurring or expired', async ({ page }) => {
  await page.clock.setFixedTime(new Date('2026-12-02T15:00:00Z'));
  const windows = [
    // Running now (one-off).
    { id: 1, name: 'Core swap', start_time: '2026-12-02T14:00:00Z', end_time: '2026-12-02T16:00:00Z' },
    // Not started yet.
    { id: 2, name: 'Firmware day', start_time: '2026-12-09T14:00:00Z', end_time: '2026-12-09T16:00:00Z' },
    // A daily series that started last week, not running at 15:00 UTC.
    {
      id: 3,
      name: 'Nightly backup',
      start_time: '2026-11-25T03:00:00Z',
      end_time: '2026-11-25T04:00:00Z',
      recurring: true,
      recur_rule: 'daily',
    },
    // Over.
    { id: 4, name: 'Old cutover', start_time: '2026-11-01T10:00:00Z', end_time: '2026-11-01T11:00:00Z' },
  ];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/maintenance-windows',
      method: 'GET',
      body: windows,
    },
    { match: (url) => url.pathname === '/admin/api/maintenance-windows/active', body: [windows[0]] },
    { match: (url) => url.pathname === '/admin/api/devices', body: [] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-types', body: [] },
  ]);

  await page.goto('/admin/v2/maintenance');
  const view = dataView(page);
  await expect(view.getByText('Nightly backup')).toBeVisible();
  for (const [name, status] of [
    ['Core swap', 'Active'],
    ['Firmware day', 'Scheduled'],
    ['Nightly backup', 'Recurring'],
    ['Old cutover', 'Expired'],
  ] as const) {
    // A table row on desktop, a card (a direct child of the card list) on a phone.
    const row = view.locator('tr, :scope > div').filter({ hasText: name });
    await expect(row.getByText(status, { exact: true })).toBeVisible();
  }
});
