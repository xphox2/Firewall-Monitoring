import { expect, test } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

// The bulk clean-up of IPSec tunnels whose far end is retired or deleted.
// The confirmation lists the tunnels it will act on before anything is sent,
// and the report says per tunnel what the server did.

const DEVICES = [
  { id: 1, name: 'fw-hq', vendor: 'opnsense' },
  { id: 2, name: 'fw-branch', vendor: 'fortigate', retired_at: '2026-11-30T00:00:00Z' },
  { id: 3, name: 'fw-lab', vendor: 'fortigate' },
];

const TUNNELS = [
  { id: 10, name: 'hq-branch', status: 'up', a_device_id: 1, b_device_id: 2, a_vendor: 'opnsense', b_vendor: 'fortigate' },
  { id: 11, name: 'hq-lab', status: 'up', a_device_id: 1, b_device_id: 3, a_vendor: 'opnsense', b_vendor: 'fortigate' },
  // Device 9 was purged: its row is gone.
  { id: 12, name: 'hq-purged', status: 'draft', a_device_id: 9, b_device_id: 1, a_vendor: 'fortigate', b_vendor: 'opnsense' },
];

const REPORT = {
  tunnels: [
    {
      tunnel_id: 10,
      name: 'hq-branch',
      status: 'rolling_back',
      action: 'rolling_back',
      skipped_ends: [{ end: 1, device_id: 2, skipped: true, skip_reason: 'device retired' }],
      commands: ['cmd-1'],
    },
    {
      tunnel_id: 12,
      name: 'hq-purged',
      status: 'draft',
      action: 'needs_manual_cleanup',
      skipped_ends: null,
      commands: null,
      error: 'no deploy record — the removal snapshot is gone, so the objects on the live end must be removed manually',
    },
  ],
  summary: { orphans: 2, rolling_back: 1, needs_manual_cleanup: 1, discovering: 0 },
};

function handlers(posts: string[]): ApiHandler[] {
  return [
    { match: (url) => url.pathname === '/admin/api/devices', method: 'GET', body: DEVICES },
    { match: (url) => url.pathname === '/admin/api/ipsec/tunnels', method: 'GET', body: TUNNELS },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/rollback-orphaned',
      method: 'POST',
      onRequest: () => {
        posts.push('rollback-orphaned');
        return REPORT;
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/tunnels/10/deploy',
      method: 'GET',
      body: { status: 'rolling_back', tunnel_id: 10 },
    },
  ];
}

test('the clean-up lists the orphaned tunnels first, then reports per tunnel', async ({ page }) => {
  const posts: string[] = [];
  await installApiMocks(page, handlers(posts));
  await page.goto('/admin/v2/topology?tab=ipsec');
  const banner = page.getByTestId('orphan-banner');
  await expect(banner).toContainText('2 tunnels have an end on a retired or deleted device');
  await banner.getByRole('button', { name: 'Roll back orphaned tunnels' }).click();

  const dialog = page.getByRole('dialog');
  const list = dialog.getByTestId('orphan-confirm-list');
  await expect(list).toContainText('hq-branch');
  await expect(list).toContainText('end B (fw-branch, retired)');
  await expect(list).toContainText('end A (device #9, deleted)');
  await expect(list).not.toContainText('hq-lab');
  expect(posts).toEqual([]);

  await dialog.getByRole('button', { name: 'Roll back orphaned tunnels' }).click();
  await expect.poll(() => posts).toEqual(['rollback-orphaned']);

  const report = page.getByTestId('orphan-report');
  await expect(report).toContainText('2 orphaned · 1 rolling back');
  await expect(report).toContainText('Clean by hand');
  await expect(report).toContainText('no deploy record');
  await expect(report).toContainText('Skipped: end B (device #2, device retired)');
  // A tunnel rolling back is followed in the usual progress panel.
  await report.getByRole('button', { name: 'View progress' }).click();
  await expect(page.getByTestId('ipsec-op-panel')).toBeVisible();
});

test('an operator is not offered the clean-up', async ({ page }) => {
  await installApiMocks(page, handlers([]), { me: { role: 'operator' } });
  await page.goto('/admin/v2/topology?tab=ipsec');
  await expect(page.getByText(/IPSec provisioning is admin-only/)).toBeVisible();
  await expect(page.getByTestId('orphan-banner')).toHaveCount(0);
});
