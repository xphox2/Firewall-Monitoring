import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';

test('creates an event rule from the drawer', async ({ page }) => {
  const created: unknown[] = [];

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/alert-config/overview',
      body: { global: {}, overrides: [] },
    },
    { match: (url) => url.pathname === '/admin/api/settings', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-policies', body: [] },
    { match: (url) => url.pathname === '/admin/api/event-rule-profiles', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-types', body: [] },
    {
      match: (url) => url.pathname === '/admin/api/event-rules',
      method: 'GET',
      body: [],
    },
    {
      match: (url) => url.pathname === '/admin/api/event-rules',
      method: 'POST',
      onRequest: (request) => {
        created.push(request.postDataJSON());
        return { id: 9 };
      },
    },
    { match: (url) => url.pathname === '/admin/api/devices', body: [] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
  ]);

  await page.goto('/admin/v2/configuration/alerting?tab=event-rules');
  await page.getByRole('button', { name: 'New Rule' }).click();
  await expect(page.getByRole('heading', { name: 'Create Event Rule' })).toBeVisible();

  await page
    .getByPlaceholder('Suppress FortiGate admin login failures')
    .fill('E2E suppress rule');

  // A rule with no conditions matches every event: the save is refused.
  await page.getByRole('button', { name: 'Create rule' }).click();
  await expect(
    page
      .getByRole('alert')
      .filter({ hasText: 'a rule with no conditions matches everything' })
      .first(),
  ).toBeVisible();
  expect(created).toHaveLength(0);

  await page.getByRole('tab', { name: /Conditions/ }).click();
  await page.getByLabel('Condition 1 field').fill('action');
  await page.getByLabel('Condition 1 value').fill('deny');
  await page.getByRole('button', { name: 'Create rule' }).click();

  await expect.poll(() => created.length).toBe(1);
  expect(created[0]).toMatchObject({
    name: 'E2E suppress rule',
    source: 'syslog',
    action: 'alert',
    enabled: true,
    match_json: JSON.stringify({ op: 'contains', field: 'action', value: 'deny' }),
  });
});
