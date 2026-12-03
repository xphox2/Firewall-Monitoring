import { expect, test } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { createDeferred } from './flows-fixtures';
import { dataRows } from './helpers';

/*
 * Behaviour the classic console shared across pages, ported to the V2
 * console once (shared hooks and components) and applied everywhere.
 */

const SYSLOG_ROW = {
  id: 7,
  timestamp: '2026-03-01T10:00:00Z',
  hostname: 'fw-edge-01',
  source_ip: '192.0.2.10',
  severity: 6,
  message: 'previous-results-marker',
};

function syslogHandlers(held: Promise<unknown>): ApiHandler[] {
  return [
    {
      match: (url) => url.pathname === '/admin/api/syslog',
      onRequest: async (request) => {
        const url = new URL(request.url());
        // A severity filter is the slow load the operator cancels.
        if (url.searchParams.get('severity')) await held;
        return { messages: [SYSLOG_ROW], total: 1 };
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/syslog/stats',
      body: { total: 1, by_severity: [], over_time: [] },
    },
  ];
}

test('a cancelled filter load keeps the previous rows and puts the filter back', async ({ page }) => {
  const held = createDeferred<unknown>();
  await installApiMocks(page, syslogHandlers(held.promise));
  await page.goto('/admin/v2/syslog');
  await expect(dataRows(page, 'previous-results-marker')).toBeVisible();

  const severity = page.getByLabel('Filter by syslog severity (this level and more severe)');
  await severity.selectOption('3');
  const overlay = page.getByTestId('loading-overlay');
  await expect(overlay).toBeVisible();
  await overlay.getByRole('button', { name: 'Cancel' }).click();

  const notice = page.getByTestId('load-notice');
  await expect(notice).toContainText('Cancelled — showing the previous results');
  await expect(dataRows(page, 'previous-results-marker')).toBeVisible();
  // The controls are the shown query's again.
  await expect(severity).toHaveValue('');
  await expect(page).not.toHaveURL(/severity=3/);
  held.resolve(null);
});

test('active filters are chips, each removable on its own', async ({ page }) => {
  await installApiMocks(page, syslogHandlers(Promise.resolve()));
  await page.goto('/admin/v2/syslog?search=boom');
  const chip = page.getByRole('button', { name: 'Remove filter Search: boom' });
  await expect(chip).toBeVisible();
  await chip.click();
  await expect(page).not.toHaveURL(/search=boom/);
  await expect(chip).toHaveCount(0);
});

test('a viewer sees write controls disabled with the role named', async ({ page }) => {
  await installApiMocks(
    page,
    [
      {
        match: (url) => url.pathname === '/admin/api/threat-intel/feeds',
        body: { feeds_enabled: true, status: [] },
      },
      {
        match: (url) => url.pathname === '/admin/api/threat-intel/search',
        body: { entries: [], total: 0 },
      },
    ],
    { me: { role: 'viewer' } },
  );
  await page.goto('/admin/v2/threat-intel?tab=feeds');
  const add = page.getByRole('button', { name: 'Add indicator' });
  await expect(add).toBeDisabled();
  await expect(add).toHaveAttribute('title', 'Requires the operator role');
  const master = page.getByRole('button', { name: /Disable all feeds|Enable feeds/ });
  await expect(master).toBeDisabled();
  await expect(master).toHaveAttribute('title', 'Requires the admin role');
});

test('a page for a higher role says which role it needs', async ({ page }) => {
  await installApiMocks(page, [], { me: { role: 'viewer' } });
  await page.goto('/admin/v2/configuration/integrations');
  await expect(page.getByTestId('role-route-refused')).toContainText('Requires the operator role');
});

test('a device in the list is a real link', async ({ page }) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/devices',
      body: [{ id: 4, name: 'fw-branch-04', ip_address: '192.0.2.4', status: 'online' }],
    },
  ]);
  await page.goto('/admin/v2/devices');
  const width = page.viewportSize()?.width ?? 0;
  test.skip(width < 768, 'the name link is in the desktop table');
  const link = page.getByRole('link', { name: 'fw-branch-04' }).first();
  await expect(link).toHaveAttribute('href', '/admin/v2/devices/4');
});

test('the 2FA wizard opens on its explanation, with progress and a way out', async ({ page }) => {
  await installApiMocks(page);
  await page.goto('/admin/v2/configuration/system?tab=profile');
  await page.getByRole('button', { name: 'Set up authenticator' }).click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText('Add a second lock to your account')).toBeVisible();
  const steps = drawer.getByTestId('mfa-wizard-steps');
  await expect(steps.locator('[aria-current="step"]')).toContainText('Why 2FA');
  await drawer.getByRole('button', { name: 'Set up two-factor' }).click();
  await expect(drawer.getByLabel('Current password')).toBeVisible();
  await expect(steps.locator('[aria-current="step"]')).toContainText('Password');
  await drawer.getByRole('button', { name: 'Not now' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
});

test('a flows link may name any window the server accepts', async ({ page }) => {
  const asked: string[] = [];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname.startsWith('/admin/api/flows/stats'),
      onRequest: (request) => {
        asked.push(new URL(request.url()).searchParams.get('hours') ?? '');
        return {};
      },
    },
  ]);
  await page.goto('/admin/v2/flows?hours=4320');
  await expect.poll(() => asked).toContain('4320');
});
