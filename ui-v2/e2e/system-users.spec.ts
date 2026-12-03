import { expect, test, type Page } from '@playwright/test';
import { DASHBOARD_SUMMARY, installApiMocks } from './mocks';
import { dataRowByName } from './helpers';

test('disables another user but blocks disabling yourself', async ({ page }) => {
  const putBodies: unknown[] = [];

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/users',
      body: [
        {
          id: 1,
          username: 'e2e-admin',
          role: 'admin',
          totp_enabled: false,
          disabled: false,
          created_at: '2026-01-01T00:00:00Z',
        },
        {
          id: 2,
          username: 'operator',
          role: 'operator',
          totp_enabled: false,
          disabled: false,
          created_at: '2026-02-01T00:00:00Z',
        },
      ],
    },
    {
      match: (url) => url.pathname === '/admin/api/users/2',
      method: 'PUT',
      onRequest: (request) => {
        putBodies.push(request.postDataJSON());
        return { ok: true };
      },
    },
  ]);

  await page.goto('/admin/v2/configuration/system');
  // The card carries the username AND the role badge, and both read
  // "operator", so the row is located by the ROLE and the button by its
  // name.
  const operatorRow = dataRowByName(page, 'operator');
  await expect(operatorRow).toBeVisible();

  const selfRow = dataRowByName(page, 'e2e-admin');
  await expect(selfRow.getByRole('button', { name: 'Disable' })).toBeDisabled();

  await operatorRow.getByRole('button', { name: 'Disable' }).click();

  await expect(page.getByText('User disabled')).toBeVisible();
  expect(putBodies).toEqual([{ disabled: true }]);
});

/*
 * Removing your own passkey bumps your token version: the server signs out
 * every session and re-issues this one in the same response. A background
 * poll answered between the two gets a 401, and the console must not send
 * the tab to the sign-in page for it.
 *
 * `revoked` marks that window: the shell's vitals poll answered inside it
 * gets the 401 a real one would.
 */
async function mockReissueWindow(page: Page, deletePath: string, deleteBody: unknown) {
  const state = { revoked: false, refusedPolls: 0, deletes: 0 };
  await page.route('**/api/auth/passkey/config', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'application/json',
      body: JSON.stringify({ success: true, data: { enabled: true } }),
    }),
  );
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/users',
      method: 'GET',
      body: [SELF_USER],
    },
    {
      match: (url) => url.pathname === '/admin/api/passkeys',
      method: 'GET',
      body: {
        passkeys: [{ id: 7, name: 'Laptop', created_at: '2026-01-01T00:00:00Z', last_used_at: null }],
        notices: [],
        max: 10,
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/dashboard/summary',
      method: 'GET',
      raw: () => {
        if (!state.revoked) {
          return { contentType: 'application/json', body: JSON.stringify({ success: true, data: DASHBOARD_SUMMARY }) };
        }
        state.refusedPolls++;
        return {
          status: 401,
          contentType: 'application/json',
          body: JSON.stringify({ success: false, error: 'unauthorized' }),
        };
      },
    },
    {
      match: (url) => url.pathname === deletePath,
      method: 'DELETE',
      onRequest: async () => {
        state.deletes++;
        state.revoked = true;
        // The vitals poll lands while the change is in flight: a tab that
        // comes back into view refreshes them at once.
        const refused = page.waitForResponse(
          (res) => res.url().endsWith('/admin/api/dashboard/summary') && res.status() === 401,
        );
        await page.evaluate(() => window.dispatchEvent(new Event('visibilitychange')));
        await refused;
        // Let the page handle the refusal before the re-issue arrives.
        await page.waitForTimeout(300);
        state.revoked = false;
        return deleteBody;
      },
    },
  ]);
  return state;
}

const SELF_USER = {
  id: 1,
  username: 'e2e-admin',
  role: 'admin',
  totp_enabled: false,
  disabled: false,
  created_at: '2026-01-01T00:00:00Z',
};

test('removing your own passkey keeps you signed in through the session re-issue', async ({ page }) => {
  const state = await mockReissueWindow(page, '/admin/api/passkeys/7', {
    message: 'Passkey removed',
    csrf_token: 'e2e-csrf-token-2',
  });

  await page.goto('/admin/v2/configuration/system?tab=profile');
  await page.getByRole('button', { name: 'Remove Laptop' }).click();
  await page.locator('input[type="password"][autocomplete="current-password"]').last().fill('secret');
  await page.getByRole('button', { name: 'Remove passkey', exact: true }).click();

  await expect(page.getByText('Your other sessions were signed out.')).toBeVisible();
  expect(state.deletes).toBe(1);
  expect(state.refusedPolls).toBeGreaterThan(0);
  await expect(page).toHaveURL(/\/admin\/v2\/configuration\/system\?tab=profile$/);
});

test('your own row on the Users page sends you to My Profile for your passkeys', async ({ page }) => {
  await mockReissueWindow(page, '/admin/api/users/1/passkeys', { user_id: 1, removed: 1 });

  await page.goto('/admin/v2/configuration/system');
  const selfRow = dataRowByName(page, 'e2e-admin');
  await expect(selfRow.getByText('Your own account — use My Profile')).toBeVisible();
  await expect(selfRow.getByRole('button', { name: 'Remove passkeys' })).toHaveCount(0);
});
