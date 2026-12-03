import { expect, test } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

/*
 * Event-rule profiles: the toggle matrix and the assignments drawer behave as
 * the classic console's profile pages did.
 */

const PROFILES = [
  { id: 1, name: 'Default', is_default: true },
  { id: 2, name: 'Lab', counts: { site_count: 1, device_count: 0 } },
  { id: 3, name: 'Branches', counts: { site_count: 0, device_count: 0 } },
];

const ALERT_TYPES = [
  { type: 'CPU_HIGH', family: 'Metrics', description: 'CPU high' },
  { type: 'MEMORY_HIGH', family: 'Metrics', description: 'Memory high' },
  { type: 'LINK_DOWN', family: 'Availability', description: 'Link down' },
];

function pageHandlers(extra: ApiHandler[]): ApiHandler[] {
  return [
    ...extra,
    {
      match: (url) => url.pathname === '/admin/api/alert-config/overview',
      body: { global: {}, overrides: [] },
    },
    { match: (url) => url.pathname === '/admin/api/settings', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-policies', body: [] },
    { match: (url) => url.pathname === '/admin/api/event-rule-profiles', body: PROFILES },
    { match: (url) => url.pathname === '/admin/api/alert-types', body: ALERT_TYPES },
    { match: (url) => url.pathname === '/admin/api/event-rules', method: 'GET', body: [] },
    { match: (url) => url.pathname === '/admin/api/devices', body: [{ id: 7, name: 'FW-7' }] },
    {
      match: (url) => url.pathname === '/admin/api/sites',
      body: [
        { id: 4, name: 'Branch North' },
        { id: 5, name: 'Branch South' },
      ],
    },
  ];
}

test('assigning a site that already has another profile asks before moving it', async ({ page }) => {
  const assigned: unknown[] = [];
  await installApiMocks(
    page,
    pageHandlers([
      {
        match: (url) => url.pathname === '/admin/api/event-rule-profiles/3/assignments',
        method: 'GET',
        body: { sites: [], devices: [] },
      },
      {
        match: (url) => url.pathname === '/admin/api/event-rule-profiles/3/assignments',
        method: 'PUT',
        onRequest: (request) => {
          assigned.push(request.postDataJSON());
          return { ok: true };
        },
      },
      // Branch North carries "Lab"; Branch South has no profile yet.
      {
        match: (url) => url.pathname === '/admin/api/sites/4/alert-config',
        body: { site_id: 4, event_profile_id: 2 },
      },
      {
        match: (url) => url.pathname === '/admin/api/sites/5/alert-config',
        body: { site_id: 5, event_profile_id: null },
      },
    ]),
  );

  await page.goto('/admin/v2/configuration/alerting?tab=event-rules');
  // Branches is the third card; its Assignments button opens the drawer.
  await page.getByRole('button', { name: 'Assignments' }).nth(1).click();
  await expect(page.getByRole('heading', { name: 'Assignments — Branches' })).toBeVisible();

  // A site with another profile: the move is asked about, and Cancel writes nothing.
  await page.getByLabel('Site to assign').selectOption('4');
  await page.getByRole('button', { name: 'Add', exact: true }).first().click();
  const question = page.getByRole('dialog', { name: 'Move site?' });
  await expect(question.getByText('This site currently uses profile “Lab”. Move it to “Branches”?')).toBeVisible();
  await question.getByRole('button', { name: 'Cancel' }).click();
  expect(assigned).toEqual([]);

  // Confirming moves it.
  await page.getByRole('button', { name: 'Add', exact: true }).first().click();
  await page.getByRole('dialog', { name: 'Move site?' }).getByRole('button', { name: 'Move', exact: true }).click();
  await expect.poll(() => assigned).toEqual([{ site_ids: [4] }]);

  // A site with no profile is assigned straight away.
  await page.getByLabel('Site to assign').selectOption('5');
  await page.getByRole('button', { name: 'Add', exact: true }).first().click();
  await expect.poll(() => assigned).toEqual([{ site_ids: [4] }, { site_ids: [5] }]);
  await expect(page.getByText(/currently uses profile/)).toHaveCount(0);
});

test('the toggle matrix folds families and says where a root row comes from', async ({ page }) => {
  await installApiMocks(
    page,
    pageHandlers([
      {
        match: (url) => url.pathname === '/admin/api/event-rule-profiles/1',
        body: { id: 1, name: 'Default', is_default: true, toggles: [{ alert_type: 'LINK_DOWN', enabled: false }] },
      },
    ]),
  );

  await page.goto('/admin/v2/configuration/alerting?tab=event-rules');
  await page.getByRole('button', { name: 'Matrix' }).first().click();
  await expect(page.getByRole('heading', { name: 'Toggle matrix — Default' })).toBeVisible();

  // Root rows: no stored row reads as the root default, a stored Off as an override.
  await expect(page.getByText('On (root default)')).toHaveCount(2);
  await expect(page.getByText('Overridden here — Off')).toBeVisible();

  // Fold the Metrics family: its rows go, the other family stays.
  const metrics = page.getByRole('button', { name: 'Metrics (2)' });
  await expect(metrics).toHaveAttribute('aria-expanded', 'true');
  await metrics.click();
  await expect(metrics).toHaveAttribute('aria-expanded', 'false');
  await expect(page.getByText('CPU high')).toHaveCount(0);
  await expect(page.getByText('Link down')).toBeVisible();

  // A filter never hides a match inside a folded family.
  await page.getByLabel('Filter alert types').fill('cpu');
  await expect(page.getByText('CPU high')).toBeVisible();
  await page.getByLabel('Filter alert types').fill('');
  await expect(page.getByText('CPU high')).toHaveCount(0);

  await metrics.click();
  await expect(page.getByText('CPU high')).toBeVisible();
});
