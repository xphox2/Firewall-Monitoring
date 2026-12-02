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

test('opens the editor on a rule handed over from the Alerts page', async ({ page }) => {
  const created: unknown[] = [];
  const acked: string[] = [];

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/alert-config/overview',
      body: { global: {}, overrides: [] },
    },
    { match: (url) => url.pathname === '/admin/api/settings', body: [] },
    { match: (url) => url.pathname === '/admin/api/alert-policies', body: [] },
    {
      match: (url) => url.pathname === '/admin/api/event-rule-profiles',
      body: [{ id: 1, name: 'Default', is_default: true }],
    },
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
        return { id: 10 };
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/42/acknowledge',
      method: 'POST',
      onRequest: (request) => {
        acked.push(request.url());
        return {};
      },
    },
    { match: (url) => url.pathname === '/admin/api/devices', body: [] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
  ]);

  // The stash the Alerts page leaves, in the legacy console's shape.
  await page.addInitScript(() => {
    if (window.sessionStorage.getItem('e2e_prefill_done')) return;
    window.sessionStorage.setItem('e2e_prefill_done', '1');
    window.sessionStorage.setItem(
      'fwmon_rule_prefill',
      JSON.stringify({
        action: 'suppress',
        scope_warning: 'A Default-layer rule can be out-ranked by a profile rule.',
        rule: {
          source: 'flow_security',
          action: 'suppress',
          match_json: JSON.stringify({ op: 'eq', field: 'source_ip', value: '198.51.100.9' }),
          suggested_name: 'Suppress 198.51.100.9',
          expires_hours: 24,
          ack_alert_id: 42,
        },
      }),
    );
  });

  await page.goto('/admin/v2/configuration/alerting?tab=event-rules');
  await expect(
    page.getByRole('heading', { name: 'New Event Rule (review before saving)' }),
  ).toBeVisible();
  await expect(page.getByPlaceholder('Suppress FortiGate admin login failures')).toHaveValue(
    'Suppress 198.51.100.9',
  );
  await expect(page.getByText('A Default-layer rule can be out-ranked')).toBeVisible();
  // Nothing is saved by opening the editor.
  expect(created).toHaveLength(0);

  await page.getByRole('button', { name: 'Create rule' }).click();
  await page.getByRole('button', { name: 'Create suppress rule' }).click();

  await expect.poll(() => created.length).toBe(1);
  expect(created[0]).toMatchObject({
    name: 'Suppress 198.51.100.9',
    source: 'flow_security',
    action: 'suppress',
    profile_id: 1,
    match_json: JSON.stringify({ op: 'eq', field: 'source_ip', value: '198.51.100.9' }),
  });
  await expect.poll(() => acked.length).toBe(1);
});
