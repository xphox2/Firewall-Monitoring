import { expect, test, type Page } from '@playwright/test';
import { installApiMocks } from './mocks';

/*
 * The browser's Back button while a one-time secret is on screen.
 *
 * A new API token, 2FA recovery codes, a collector registration key and a
 * temporary password are shown once. The shell's links and the command
 * palette already refuse to leave while one is on screen; Back used to go
 * straight through and throw the value away. It now stops at a dialog:
 * "Stay" keeps the page and the value, "Leave" finishes the Back.
 *
 * Back has to stay INSIDE the console for the router to see it (a traversal
 * to another document is the browser's own beforeunload prompt), so every
 * spec walks to the page through the console's navigation first.
 */

const TOKEN = 'fwm_e2e_one_time_token_value';
const CODES = ['aaaa-1111', 'bbbb-2222', 'cccc-3333'];

const TAB_LABEL: Record<string, string> = { tokens: 'API Tokens', profile: 'My Profile & 2FA' };

/**
 * Overview first, then System through the console's own navigation link, and
 * the tab through its button (a replace, so Back from the tab is Back to
 * Overview, within the same document).
 */
async function openSystemInsideTheConsole(page: Page, tab: 'tokens' | 'profile') {
  await page.goto('/admin/v2/overview');
  await expect(page.locator('#main-content')).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) < 1024) {
    await page.getByLabel('Open navigation menu').click();
  }
  await page.getByRole('link', { name: 'System, Users & Access', exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/v2\/configuration\/system/);
  await page.getByRole('button', { name: TAB_LABEL[tab], exact: true }).click();
  await expect(page).toHaveURL(new RegExp(`/admin/v2/configuration/system\\?tab=${tab}$`));
}

async function mintToken(page: Page) {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/tokens',
      method: 'POST',
      body: { token: TOKEN, token_meta: { id: 9, name: 'Grafana Reader', scope: 'read' } },
    },
  ]);
  await openSystemInsideTheConsole(page, 'tokens');
  await page.getByLabel('Token name (at least 3 characters)').fill('Grafana Reader');
  await page.getByRole('button', { name: 'Generate Token' }).click();
  await expect(page.getByText(TOKEN)).toBeVisible();
}

test('Back while a new API token is on screen asks first, and Stay keeps the token', async ({ page }) => {
  await mintToken(page);

  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await expect(page.getByText(/API token is shown only once/)).toBeVisible();

  await page.getByRole('button', { name: 'Stay' }).click();
  await expect(page.getByText('Leave this page?')).toHaveCount(0);
  await expect(page).toHaveURL(/\/admin\/v2\/configuration\/system\?tab=tokens$/);
  await expect(page.getByText(TOKEN)).toBeVisible();

  // Asked again on the next Back, and Leave goes back.
  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await page.getByRole('button', { name: 'Leave', exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/v2\/overview/);
  await expect(page.getByText(TOKEN)).toHaveCount(0);
});

test('Back is not stopped once the token is dismissed', async ({ page }) => {
  await mintToken(page);
  await page.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByText(TOKEN)).toHaveCount(0);

  await page.goBack();
  await expect(page).toHaveURL(/\/admin\/v2\/overview/);
  await expect(page.getByText('Leave this page?')).toHaveCount(0);
});

test('Back is not stopped on a page with no secret', async ({ page }) => {
  await installApiMocks(page);
  await openSystemInsideTheConsole(page, 'tokens');
  await page.goBack();
  await expect(page).toHaveURL(/\/admin\/v2\/overview/);
  await expect(page.getByText('Leave this page?')).toHaveCount(0);
});

test('Back while 2FA recovery codes are on screen asks first; Stay keeps them, Leave goes back', async ({
  page,
}) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/2fa/setup',
      method: 'POST',
      body: {
        secret: 'JBSWY3DPEHPK3PXP',
        otpauth_url: 'otpauth://totp/fwmon:e2e-admin?secret=JBSWY3DPEHPK3PXP',
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/2fa/verify',
      method: 'POST',
      body: { recovery_codes: CODES },
    },
  ]);
  await openSystemInsideTheConsole(page, 'profile');

  await page.getByRole('button', { name: 'Set up authenticator' }).click();
  const wizard = page.getByRole('dialog');
  await wizard.getByRole('button', { name: 'Set up two-factor' }).click();
  await wizard.getByLabel('Current password').fill('secret');
  await wizard.getByRole('button', { name: 'Continue' }).click();
  await wizard.getByPlaceholder('123456').fill('123456');
  await wizard.getByRole('button', { name: 'Verify and enable' }).click();
  await expect(page.getByText(CODES[0])).toBeVisible();

  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await expect(page.getByText(/recovery codes are shown only once/)).toBeVisible();
  await page.getByRole('button', { name: 'Stay' }).click();
  await expect(page.getByText('Leave this page?')).toHaveCount(0);
  await expect(page).toHaveURL(/\/admin\/v2\/configuration\/system\?tab=profile$/);
  await expect(page.getByText(CODES[0])).toBeVisible();

  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await page.getByRole('button', { name: 'Leave', exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/v2\/overview/);
  await expect(page.getByText(CODES[0])).toHaveCount(0);
});
