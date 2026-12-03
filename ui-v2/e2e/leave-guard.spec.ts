import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow, dataRowByName } from './helpers';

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

const TAB_LABEL: Record<string, string> = {
  users: 'Users & RBAC',
  tokens: 'API Tokens',
  profile: 'My Profile & 2FA',
};

/** Overview first, then a workspace through the console's own navigation link. */
async function walkInsideTheConsole(page: Page, linkName: string, landsOn: RegExp) {
  await page.goto('/admin/v2/overview');
  await expect(page.locator('#main-content')).toBeVisible();
  if ((page.viewportSize()?.width ?? 0) < 1024) {
    await page.getByLabel('Open navigation menu').click();
  }
  await page.getByRole('link', { name: linkName, exact: true }).click();
  await expect(page).toHaveURL(landsOn);
}

/**
 * Overview first, then System through the console's own navigation link, and
 * the tab through its button (a replace, so Back from the tab is Back to
 * Overview, within the same document).
 */
async function openSystemInsideTheConsole(page: Page, tab: 'users' | 'tokens' | 'profile') {
  await walkInsideTheConsole(page, 'System, Users & Access', /\/admin\/v2\/configuration\/system/);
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

/**
 * Back, then Stay, then Back, then Leave, around a one-time secret.
 *
 * Stay keeps the page and the value on screen; Leave finishes the Back to
 * the Overview the spec walked in from, and the value is gone with the page.
 */
async function stayThenLeave(page: Page, secret: string, reason: RegExp, stayOn: RegExp) {
  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await expect(page.getByText(reason)).toBeVisible();
  await page.getByRole('button', { name: 'Stay' }).click();
  await expect(page.getByText('Leave this page?')).toHaveCount(0);
  await expect(page).toHaveURL(stayOn);
  await expect(page.getByText(secret).first()).toBeVisible();

  await page.goBack();
  await expect(page.getByText('Leave this page?')).toBeVisible();
  await page.getByRole('button', { name: 'Leave', exact: true }).click();
  await expect(page).toHaveURL(/\/admin\/v2\/overview/);
  await expect(page.getByText(secret)).toHaveCount(0);
}

const REGISTRATION_KEY = 'fwm-e2e-the-only-registration-key';

test('Back while a new collector registration key is on screen asks first; Stay keeps it, Leave goes back', async ({
  page,
}) => {
  const collectorMocks: ApiHandler[] = [
    {
      match: (url) => url.pathname === '/admin/api/probes',
      method: 'GET',
      body: [
        {
          id: 5,
          name: 'edge-probe',
          status: 'online',
          approval_status: 'approved',
          last_seen: '2026-10-04T07:00:00Z',
        },
      ],
    },
    {
      match: (url) => url.pathname === '/admin/api/probes/5/regenerate-key',
      method: 'POST',
      body: { registration_key: REGISTRATION_KEY },
    },
  ];
  await installApiMocks(page, collectorMocks);
  await walkInsideTheConsole(page, 'Collectors & Sites', /\/admin\/v2\/collectors/);

  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Rotate Key' }).click();
  await page.getByRole('button', { name: 'Regenerate key' }).click();
  await expect(page.getByText(REGISTRATION_KEY).first()).toBeVisible();

  await stayThenLeave(
    page,
    REGISTRATION_KEY,
    /collector registration key is being issued or is still on screen/,
    /\/admin\/v2\/collectors/,
  );
});

const TEMP_PASSWORD = 'Tmp-e2e-only-once-7Q';

const USERS = [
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
    username: 'jdoe',
    role: 'operator',
    totp_enabled: false,
    disabled: false,
    created_at: '2026-02-01T00:00:00Z',
  },
];

test("Back while a new user's temporary password is on screen asks first; Stay keeps it, Leave goes back", async ({
  page,
}) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/users',
      method: 'GET',
      body: USERS,
    },
    {
      match: (url) => url.pathname === '/admin/api/users',
      method: 'POST',
      body: { user: { username: 'newbie' }, temp_password: TEMP_PASSWORD },
    },
  ]);
  await openSystemInsideTheConsole(page, 'users');

  await page.getByRole('button', { name: 'Create User' }).click();
  const drawer = page.getByTestId('slide-over-drawer');
  await drawer.getByPlaceholder('jdoe').fill('newbie');
  await drawer.getByRole('button', { name: 'Create User' }).click();
  await expect(page.getByText(TEMP_PASSWORD)).toBeVisible();

  await stayThenLeave(
    page,
    TEMP_PASSWORD,
    /temporary password is shown only once/,
    /\/admin\/v2\/configuration\/system\?tab=users$/,
  );
});

test('Back while a reset temporary password is on screen asks first; Stay keeps it, Leave goes back', async ({
  page,
}) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/users',
      method: 'GET',
      body: USERS,
    },
    {
      match: (url) => url.pathname === '/admin/api/users/2/reset-password',
      method: 'POST',
      body: { temp_password: TEMP_PASSWORD },
    },
  ]);
  await openSystemInsideTheConsole(page, 'users');

  await dataRowByName(page, 'jdoe').getByRole('button', { name: 'Reset password' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Reset password' }).click();
  await expect(page.getByText(TEMP_PASSWORD)).toBeVisible();

  await stayThenLeave(
    page,
    TEMP_PASSWORD,
    /temporary password is shown only once/,
    /\/admin\/v2\/configuration\/system\?tab=users$/,
  );
});
