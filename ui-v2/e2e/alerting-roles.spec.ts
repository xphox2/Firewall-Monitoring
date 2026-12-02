import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';

// The routes behind this page that cmd/api/main.go's RequireRole map makes
// admin-only. A viewer must never be sent into them: each would be a 403.
function adminOnly(url: URL): boolean {
  const path = url.pathname;
  return (
    path === '/admin/api/settings' ||
    path.startsWith('/admin/api/event-rules') ||
    path.startsWith('/admin/api/event-rule-profiles') ||
    path === '/admin/api/event-config/effective'
  );
}

// The navigation offers Configuration -> Alerting to every role, so a viewer
// has to be able to open it: every tab loads without a 403, and every write
// control is disabled with a title naming the role it needs.
test('a viewer can open the alerting page and sees disabled write controls', async ({ page }) => {
  const refused: string[] = [];

  await installApiMocks(
    page,
    [
      {
        match: adminOnly,
        status: 403,
        onRequest: (request) => {
          refused.push(new URL(request.url()).pathname);
          return { error: 'Insufficient role for this action' };
        },
      },
      {
        match: (url) => url.pathname === '/admin/api/alert-config/overview',
        body: { global: {}, overrides: [] },
      },
      {
        match: (url) => url.pathname === '/admin/api/alert-policies',
        method: 'GET',
        body: [
          { id: 1, name: 'Default', is_default: true, cooldown_minutes: 5, rules: [] },
          { id: 2, name: 'Pager', is_default: false, cooldown_minutes: 5, rules: [] },
        ],
      },
      { match: (url) => url.pathname === '/admin/api/alert-types', body: [] },
      { match: (url) => url.pathname === '/admin/api/devices', body: [] },
    ],
    { me: { role: 'viewer' } },
  );

  // The default tab: thresholds are read-only, each field says why.
  await page.goto('/admin/v2/configuration/alerting');
  await expect(page.getByTestId('thresholds-read-only')).toBeVisible();
  const threshold = page.locator('input[id^="g-"]').first();
  await expect(threshold).toBeDisabled();
  await expect(threshold).toHaveAttribute('title', 'Requires the admin role');

  // Notification profiles are readable; changing them needs an operator.
  await page.getByRole('tab', { name: /Notification Profiles/ }).click();
  await expect(page.getByText('Pager', { exact: true })).toBeVisible();
  const create = page.getByTestId('new-notification-profile-btn');
  await expect(create).toBeDisabled();
  await expect(create).toHaveAttribute('title', 'Requires the operator role');
  const edit = page.getByTestId('edit-policy-2');
  await expect(edit).toBeDisabled();
  await expect(edit).toHaveAttribute('title', 'Requires the operator role');
  await expect(page.getByRole('button', { name: 'Clone Pager' })).toBeDisabled();
  const remove = page.getByRole('button', { name: 'Delete Pager' });
  await expect(remove).toBeDisabled();
  await expect(remove).toHaveAttribute('title', 'Requires the operator role');

  // Event rules are admin-only: the tab says so instead of failing.
  await page.getByRole('tab', { name: /Event Profiles & Rules/ }).click();
  await expect(page.getByText(/Requires the admin role: event rules/)).toBeVisible();

  // The simulator reads viewer-level routes only.
  await page.getByRole('tab', { name: /Effective Policy Simulator/ }).click();
  await expect(page.getByText('Effective Alert Policy Simulator')).toBeVisible();

  expect(refused).toEqual([]);
});
