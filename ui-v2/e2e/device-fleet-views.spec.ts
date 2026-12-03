import { expect, test } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow } from './helpers';

// The device list's two views of fleet data no screen showed before: the
// Capabilities tab (which devices can report a log-derived feature) and the
// record counts behind a "No data" cell.

const DEVICES = [
  { id: 1, name: 'fw-hq', ip_address: '192.0.2.1', vendor: 'fortigate', status: 'online', enabled: true, probe_id: 5 },
  { id: 2, name: 'fw-branch', ip_address: '198.51.100.2', vendor: 'opnsense', status: 'offline', enabled: true, probe_id: null },
];

function handlers(seen: string[]): ApiHandler[] {
  const record = (body: unknown) => (request: { url: () => string }) => {
    const url = new URL(request.url());
    seen.push(`${url.pathname}${url.search}`);
    return body;
  };
  return [
    { match: (url) => url.pathname === '/admin/api/devices', method: 'GET', body: DEVICES },
    {
      match: (url) => url.pathname === '/admin/api/dashboard',
      method: 'GET',
      body: {
        enrichments: {
          '1': { device_id: 1, has_status: true, status_rows: 40, cpu_usage: 12, memory_usage: 30, session_count: 9 },
          '2': { device_id: 2, has_status: false, status_rows: 0 },
        },
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/dashboard/diag',
      method: 'GET',
      onRequest: record([
        { device_id: 1, name: 'fw-hq', ip_address: '192.0.2.1', status: 'online', probe_id: 5, status_rows: 40, latest_cpu: 12, latest_mem: 30, latest_time: new Date().toISOString() },
        { device_id: 2, name: 'fw-branch', ip_address: '198.51.100.2', status: 'offline', last_polled: '0001-01-01T00:00:00Z', probe_id: null, status_rows: 0, latest_cpu: 0, latest_mem: 0 },
      ]),
    },
    {
      match: (url) => url.pathname === '/admin/api/capabilities' && !url.searchParams.has('feature'),
      method: 'GET',
      onRequest: record({
        features: { deny_analytics: ['action', 'src_ip', 'dst_ip'], dns_visibility: ['dns_qname'] },
        window_hours: 24,
      }),
    },
    {
      match: (url) => url.pathname === '/admin/api/capabilities' && url.searchParams.has('feature'),
      method: 'GET',
      onRequest: (request) => {
        const url = new URL(request.url());
        seen.push(`${url.pathname}${url.search}`);
        const feature = url.searchParams.get('feature');
        return {
          feature,
          fields: feature === 'dns_visibility' ? ['dns_qname'] : ['action', 'src_ip', 'dst_ip'],
          window_hours: 24,
          devices:
            feature === 'dns_visibility'
              ? [
                  { device_id: 1, name: 'fw-hq', vendor: 'fortigate', state: 'inactive', fields: ['dns_qname'] },
                  { device_id: 2, name: 'fw-branch', vendor: 'opnsense', state: 'unsupported', fields: ['dns_qname'] },
                ]
              : [
                  { device_id: 1, name: 'fw-hq', vendor: 'fortigate', state: 'supported' },
                  { device_id: 2, name: 'fw-branch', vendor: 'opnsense', state: 'supported' },
                ],
        };
      },
    },
  ];
}

test('the Capabilities tab lists each device\'s verdict for the feature picked', async ({ page }) => {
  const seen: string[] = [];
  await installApiMocks(page, handlers(seen));
  await page.goto('/admin/v2/devices');
  await page.getByRole('tab', { name: 'Capabilities' }).click();
  await expect(page).toHaveURL(/view=capabilities/);
  const view = page.getByTestId('fleet-capabilities');
  await expect(view.getByText('2 supported')).toBeVisible();
  await view.getByRole('combobox', { name: 'Feature' }).selectOption('dns_visibility');
  await expect.poll(() => seen).toContain('/admin/api/capabilities?feature=dns_visibility');
  await expect(dataRow(page, 'fw-branch')).toContainText('The vendor cannot send dns_qname.');
  await expect(dataRow(page, 'fw-hq')).toContainText(/none arrived in the last 24 h/);
});

test('the verdict counts wait for the verdicts instead of showing zeros', async ({ page }) => {
  const seen: string[] = [];
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/capabilities' && url.searchParams.has('feature'),
      method: 'GET',
      onRequest: async () => {
        await held;
        return {
          feature: 'deny_analytics',
          fields: ['action'],
          window_hours: 24,
          devices: [{ device_id: 1, name: 'fw-hq', vendor: 'fortigate', state: 'supported' }],
        };
      },
    },
    ...handlers(seen),
  ]);
  await page.goto('/admin/v2/devices?view=capabilities');
  const view = page.getByTestId('fleet-capabilities');
  await expect(view.getByRole('combobox', { name: 'Feature' })).toBeEnabled();
  await expect(view.getByTestId('verdict-counts')).toHaveCount(0);
  await expect(view.getByText(/^0 supported$/)).toHaveCount(0);
  release();
  await expect(view.getByText('1 supported')).toBeVisible();
});

test('the diagnostics drawer reports an unavailable server, not an inactive device', async ({ page }) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/dashboard/diag',
      method: 'GET',
      status: 503,
      body: { error: 'Database not available' },
    },
    ...handlers([]),
  ]);
  await page.goto('/admin/v2/devices');
  await dataRow(page, 'fw-branch').getByRole('button', { name: 'No data' }).first().click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText(/Could not load the diagnostics/)).toBeVisible({ timeout: 10_000 });
  await expect(drawer.getByText(/not among them/)).toHaveCount(0);
});

test('an operator is told the capability view is admin-only and nothing is asked', async ({ page }) => {
  const seen: string[] = [];
  await installApiMocks(page, handlers(seen), { me: { role: 'operator' } });
  await page.goto('/admin/v2/devices?view=capabilities');
  await expect(page.getByText(/shown to administrators only/)).toBeVisible();
  expect(seen.filter((s) => s.startsWith('/admin/api/capabilities'))).toEqual([]);
});

test('a "No data" cell opens the device\'s record counts', async ({ page }) => {
  const seen: string[] = [];
  await installApiMocks(page, handlers(seen));
  await page.goto('/admin/v2/devices');
  await dataRow(page, 'fw-branch').getByRole('button', { name: 'No data' }).first().click();
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText('Data diagnostics: fw-branch')).toBeVisible();
  await expect(drawer.getByText(/No collector is assigned to this device/)).toBeVisible();
  await expect(drawer.getByText('none assigned')).toBeVisible();
  // The cell opened the drawer; the row did not navigate to the device.
  await expect(page).toHaveURL(/\/admin\/v2\/devices$/);
  expect(seen).toContain('/admin/api/dashboard/diag');
});
