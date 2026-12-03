import { expect, test, type Request } from '@playwright/test';
import { installApiMocks } from './mocks';
import { createDeferred } from './flows-fixtures';
import { dataRows } from './helpers';

/*
 * System, storage, detection and report behaviour of the classic console,
 * as the V2 console carries it.
 */

const AUDIT_ROW = {
  id: 1,
  actor: 'admin',
  method: 'POST',
  action: '/admin/api/devices',
  target: 'fw-edge-01',
  status: 200,
  ip_address: '192.0.2.10',
  user_agent: 'e2e',
  created_at: '2026-03-01T10:00:00Z',
};

test('a cancelled audit filter load keeps the rows and puts the filter back', async ({ page }) => {
  const held = createDeferred<unknown>();
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/audit',
      onRequest: async (request: Request) => {
        const url = new URL(request.url());
        // The 7-day range is the slow load the operator cancels.
        if (url.searchParams.get('hours') === '168') await held.promise;
        return { audit_logs: [AUDIT_ROW], total: 1 };
      },
    },
  ]);
  await page.goto('/admin/v2/configuration/system?tab=audit');
  await expect(dataRows(page, 'fw-edge-01')).toBeVisible();

  const range = page.getByRole('group', { name: 'Audit time range' });
  await range.getByRole('button', { name: '7d' }).click();
  const overlay = page.getByTestId('loading-overlay');
  await expect(overlay).toBeVisible();
  await overlay.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByTestId('load-notice')).toContainText('Cancelled — showing the previous results');
  await expect(dataRows(page, 'fw-edge-01')).toBeVisible();
  // The controls name the rows on screen again, not the cancelled range.
  await expect(range.getByRole('button', { name: '24h' })).toHaveAttribute('aria-pressed', 'true');
  await expect(page).not.toHaveURL(/hours=168/);
  held.resolve(null);
});

test('a viewer reads the retention windows on Storage without the admin-only requests', async ({ page }) => {
  const requested: string[] = [];
  page.on('request', (request) => requested.push(new URL(request.url()).pathname));
  await installApiMocks(
    page,
    [
      {
        match: (url) => url.pathname === '/admin/api/settings/retention',
        body: {
          fields: [
            {
              key: 'retention_trap_days',
              env_key: 'RETENTION_TRAP_DAYS',
              label: 'SNMP traps',
              hint: '0 = inherit RETENTION_DEFAULT_DAYS.',
              unit: 'days',
              min: 0,
              max: 3650,
              stored: '45',
              value: '45',
              env_value: '90',
              source: 'ui',
            },
          ],
        },
      },
      {
        match: (url) => url.pathname === '/admin/api/settings/syslog-retention',
        body: {
          default_set: false,
          stats_available: true,
          severities: [{ severity: 6, name: 'Informational', days: 30, inherited: true }],
        },
      },
    ],
    { me: { role: 'viewer' } },
  );
  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  // The archive tab is admin-only: the page falls back to the retention view.
  await expect(page.getByText('The raw archive requires the admin role')).toBeVisible();
  await expect(page.getByTestId('storage-read-only')).toBeVisible();
  await expect(page.getByRole('tab', { name: /Archive Health/ })).toHaveCount(0);
  const knob = page.getByLabel('SNMP traps').first();
  await expect(knob).toHaveValue('45');
  await expect(knob).toBeDisabled();
  await expect(knob).toHaveAttribute('title', 'Requires the admin role');
  await expect(page.getByRole('button', { name: 'Save Retention Policy' })).toHaveCount(0);

  expect(requested).not.toContain('/admin/api/settings');
  expect(requested.some((p) => p.startsWith('/admin/api/archive/'))).toBe(false);
});

test('a detector switch can go back to its default (blank)', async ({ page }) => {
  let saved: unknown = null;
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/settings',
      method: 'GET',
      body: [{ key: 'detect_deny_storm_enabled', value: '0', category: 'detection' }],
    },
    {
      match: (url) => url.pathname === '/admin/api/settings',
      method: 'POST',
      onRequest: (request: Request) => {
        saved = request.postDataJSON();
        return { ok: true };
      },
    },
  ]);
  await page.goto('/admin/v2/configuration/alerting?tab=thresholds');
  await expect(page.getByText('Changes apply within ~5 minutes — no restart.')).toBeVisible();

  const toggle = page.getByLabel('Enable Source Deny-Storm Detector');
  await expect(toggle).toHaveValue('off');
  await toggle.selectOption('default');
  await page.getByRole('button', { name: 'Save Thresholds & Detectors' }).click();
  await expect.poll(() => saved).not.toBeNull();
  expect(saved).toEqual([
    expect.objectContaining({ key: 'detect_deny_storm_enabled', value: '' }),
  ]);
});

test('the report preview is inline, rebuilds on a change and can be cancelled', async ({ page }) => {
  const held = createDeferred<unknown>();
  const periods: string[] = [];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/reports/preview',
      onRequest: async (request: Request) => {
        const period = new URL(request.url()).searchParams.get('period') ?? '';
        periods.push(period);
        if (period === 'weekly') await held.promise;
        return { subject: 'Report', html: `<html><body><h1>report-${period}</h1></body></html>` };
      },
    },
  ]);
  await page.goto('/admin/v2/configuration/system?tab=reports');

  const preview = page.getByTestId('report-preview');
  await expect(preview.frameLocator('iframe').getByText('report-daily')).toBeVisible();

  // A change rebuilds on its own (after the pause) — no "Preview" click.
  const period = page.getByLabel('Report period');
  await period.selectOption('weekly');
  const overlay = page.getByTestId('loading-overlay');
  await expect(overlay).toBeVisible();
  await overlay.getByRole('button', { name: 'Cancel' }).click();

  await expect(page.getByTestId('load-notice')).toContainText('Cancelled');
  await expect(preview.frameLocator('iframe').getByText('report-daily')).toBeVisible();
  await expect(period).toHaveValue('daily');
  expect(periods).toEqual(['daily', 'weekly']);
  held.resolve(null);
});
