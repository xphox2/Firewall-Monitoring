import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow } from './helpers';

// The device list's row actions and purge state, the device page's empty
// panels and its "gone" state, the OPNsense key/secret pair, the WAN speed,
// the collectors' ping counts and the config diff's folds, word marks and
// groups.

const MASK = '********';
const HOUR = 3_600_000;

function fleet() {
  return [
    { id: 1, name: 'fw-active', ip_address: '192.0.2.1', vendor: 'fortigate', status: 'online', enabled: true, public_visible: true },
    { id: 2, name: 'fw-retired', ip_address: '192.0.2.2', vendor: 'fortigate', status: 'offline', retired_at: new Date().toISOString() },
    { id: 3, name: 'fw-purging', ip_address: '192.0.2.3', vendor: 'fortigate', status: 'offline', retired_at: new Date().toISOString() },
  ];
}

const purgeJobs = [
  { id: 7, device_id: 2, device_name: 'fw-retired', status: 'failed', rows_deleted: 1200, tables_done: 3, tables_total: 12, error: 'disk full', requested_by: 'admin' },
  { id: 8, device_id: 3, device_name: 'fw-purging', status: 'running', rows_deleted: 5000, tables_done: 4, tables_total: 12, requested_by: 'admin' },
];

async function openFleet(page: Page, extra: ApiHandler[] = []) {
  await installApiMocks(page, [
    ...extra,
    { match: (url) => url.pathname === '/admin/api/devices', method: 'GET', body: fleet() },
    { match: (url) => url.pathname === '/admin/api/purge-jobs', method: 'GET', body: purgeJobs },
  ]);
  await page.goto('/admin/v2/devices');
  await page.getByRole('button', { name: 'all', exact: true }).click();
}

test('retired rows carry their purge state and the actions V1 had on the list', async ({ page }) => {
  await openFleet(page);

  const failed = dataRow(page, 'fw-retired');
  await expect(failed.getByText('Purge failed')).toBeVisible();
  await expect(failed.getByRole('button', { name: 'Restore fw-retired' })).toBeEnabled();
  await expect(failed.getByRole('button', { name: 'Delete fw-retired permanently' })).toBeEnabled();

  const running = dataRow(page, 'fw-purging');
  await expect(running.getByText(/Purging · 5,000 rows/)).toBeVisible();
  // While a purge runs only its Cancel is offered.
  await expect(running.getByRole('button', { name: 'Cancel the purge of fw-purging' })).toBeVisible();
  await expect(running.getByRole('button', { name: /Restore/ })).toHaveCount(0);
});

test('Retire on an active row asks first, then posts the retire', async ({ page }) => {
  const posts: string[] = [];
  await openFleet(page, [
    {
      match: (url) => /\/admin\/api\/devices\/\d+\/retire$/.test(url.pathname),
      method: 'POST',
      onRequest: (request) => {
        posts.push(new URL(request.url()).pathname);
        return { ok: true };
      },
    },
  ]);
  await dataRow(page, 'fw-active').getByRole('button', { name: 'Retire fw-active' }).click();
  await expect(page.getByText('Polling stops within a few minutes.', { exact: false })).toBeVisible();
  expect(posts).toEqual([]);
  await page.getByRole('button', { name: 'Retire', exact: true }).click();
  await expect.poll(() => posts).toEqual(['/admin/api/devices/1/retire']);
});

test('the Public switch saves only that field and goes back when refused', async ({ page }) => {
  const bodies: unknown[] = [];
  await openFleet(page, [
    {
      match: (url) => url.pathname === '/admin/api/devices/1',
      method: 'PUT',
      status: 500,
      onRequest: (request) => {
        bodies.push(request.postDataJSON());
        return { error: 'refused' };
      },
    },
  ]);
  const toggle = dataRow(page, 'fw-active').getByRole('switch', { name: 'Show fw-active on the public dashboard' });
  await expect(toggle).toHaveAttribute('aria-checked', 'true');
  await toggle.click();
  await expect.poll(() => bodies).toEqual([{ public_visible: false }]);
  await expect(page.getByText('Failed to update public visibility')).toBeVisible();
  await expect(toggle).toHaveAttribute('aria-checked', 'true');
});

test('a viewer sees the row actions disabled with the role named', async ({ page }) => {
  await installApiMocks(
    page,
    [
      { match: (url) => url.pathname === '/admin/api/devices', method: 'GET', body: fleet() },
    ],
    { me: { role: 'viewer' } },
  );
  await page.goto('/admin/v2/devices');
  const retire = dataRow(page, 'fw-active').getByRole('button', { name: 'Retire fw-active' });
  await expect(retire).toBeDisabled();
  await expect(retire).toHaveAttribute('title', /operator/);
  await expect(
    dataRow(page, 'fw-active').getByRole('switch', { name: 'Show fw-active on the public dashboard' }),
  ).toBeDisabled();
});

test('a purge that races an existing job closes the dialog and shows that job', async ({ page }) => {
  await openFleet(page, [
    {
      match: (url) => url.pathname === '/admin/api/devices/2/purge/estimate',
      method: 'GET',
      body: { tables: [{ table: 'alerts', rows: 10 }], total: 10 },
    },
    {
      match: (url) => url.pathname === '/admin/api/devices/2/purge',
      method: 'POST',
      // The server's own shape: the job id sits beside the error, not in data.
      raw: {
        status: 409,
        contentType: 'application/json',
        body: JSON.stringify({ success: false, error: 'a purge job is already running for this device', job_id: 9 }),
      },
    },
  ]);
  await dataRow(page, 'fw-retired').getByRole('button', { name: 'Delete fw-retired permanently' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByPlaceholder('fw-retired').fill('fw-retired');
  await dialog.getByLabel('Confirm Your Admin Password').fill('example-password');
  await dialog.getByRole('button', { name: 'Permanently Purge' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await expect(page.getByText('A purge is already under way for this device')).toBeVisible();
});

test('a device page whose device is gone says so instead of showing stale telemetry', async ({ page }) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/devices/4/detail',
      method: 'GET',
      status: 404,
      body: { error: 'Device not found' },
    },
  ]);
  await page.goto('/admin/v2/devices/4');
  await expect(page.getByRole('heading', { name: 'This device no longer exists' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Back to the device list' })).toBeVisible();
});

function detail() {
  return {
    device: { id: 1, name: 'fw-example-01', ip_address: '192.0.2.1', vendor: 'fortigate', status: 'online' },
    system_status: { cpu_usage: 10, memory_usage: 20 },
    interfaces: [],
    vpn_status: [],
    hardware_sensors: null,
    processor_stats: null,
    disk_usage: null,
    load_average: null,
    recent_alerts: null,
    ping_stats: null,
    ha_status: null,
    security_stats: null,
    sdwan_health: null,
    license_info: null,
  };
}

test('empty device panels say what they are waiting for', async ({ page }) => {
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices/1/detail', method: 'GET', body: detail() },
    // The server's answer for a device that was never queued for a purge.
    {
      match: (url) => url.pathname === '/admin/api/devices/1/purge',
      method: 'GET',
      status: 404,
      body: { error: 'No purge job for this device' },
    },
  ]);
  await page.goto('/admin/v2/devices/1');
  await expect(page.getByText(/Enable SSH polling to collect sensor info/)).toBeVisible();
  await page.getByRole('button', { name: /Security, HA & SD-WAN/ }).click();
  await expect(page.getByText(/require FortiGate REST API integration/)).toBeVisible();
  await page.getByRole('button', { name: /Diagnostics & Ping/ }).click();
  await expect(page.getByText('Standalone mode or awaiting HA data.')).toBeVisible();
  await page.getByRole('button', { name: /Alerts & Lifecycle/ }).click();
  await expect(page.getByText('No recent alerts — device is healthy.')).toBeVisible();
});

test('a telemetry legend entry isolates its series', async ({ page }) => {
  const now = Date.now();
  const buckets = Array.from({ length: 12 }, (_, i) => ({
    bucket_ms: now - (12 - i) * HOUR,
    cpu_usage: 20,
    memory_usage: 40,
    disk_usage: 30,
  }));
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices/1/detail', method: 'GET', body: detail() },
    { match: (url) => url.pathname === '/admin/api/devices/1/status-history', method: 'GET', body: { buckets } },
  ]);
  await page.goto('/admin/v2/devices/1');
  // The System Overview chart's own header (title and legend).
  const header = page.getByText('System Overview', { exact: true }).locator('..');
  const memory = header.getByRole('button', { name: /^Memory/ });
  const cpu = header.getByRole('button', { name: /^CPU/ });
  await memory.click();
  await expect(memory).toHaveAttribute('aria-pressed', 'true');
  await expect(cpu).toHaveAttribute('aria-pressed', 'false');
  await memory.click();
  await expect(cpu).toHaveAttribute('aria-pressed', 'true');
});

test('OPNsense takes a key and a secret, both or neither, saved as key:secret', async ({ page }) => {
  const puts: Array<Record<string, unknown>> = [];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/devices',
      method: 'GET',
      body: [{ id: 5, name: 'opn-a', ip_address: '192.0.2.5', vendor: 'opnsense', api_token: MASK, enabled: true, wan_speed_mbps: 500 }],
    },
    {
      match: (url) => url.pathname === '/admin/api/devices/5',
      method: 'PUT',
      onRequest: (request) => {
        const body = request.postDataJSON();
        puts.push(body);
        return body;
      },
    },
  ]);
  await page.goto('/admin/v2/devices');
  await dataRow(page, 'opn-a').getByRole('button', { name: 'Edit device' }).first().click();
  // The stored WAN speed is shown, not reset to the default.
  await expect(page.getByLabel('WAN Speed')).toHaveValue('500');

  await page.getByRole('tab', { name: 'SSH & API Keys' }).click();
  await expect(page.getByText(/System → Access → Users/)).toBeVisible();
  // Exact: the tab panel is labelled by its tab, "SSH & API Keys".
  await page.getByLabel('API Key', { exact: true }).fill('example-key');
  await expect(page.getByText(/needs BOTH the key and the secret/).first()).toBeVisible();
  await page.getByRole('button', { name: 'Save Device' }).click();
  expect(puts).toHaveLength(0);

  await page.getByLabel('API Secret').fill('example-secret');
  await page.getByRole('button', { name: 'Save Device' }).click();
  await expect.poll(() => puts.length).toBe(1);
  expect(puts[0]!.api_token).toBe('example-key:example-secret');
  expect(puts[0]!.wan_speed_mbps).toBe(500);
});

test('the collector list shows pings, and the phone card shows the counts', async ({ page }) => {
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/probes',
      method: 'GET',
      body: [{ id: 5, name: 'edge-probe', status: 'online', approval_status: 'approved' }],
    },
    {
      match: (url) => url.pathname === '/admin/api/probes/stats',
      method: 'GET',
      body: [{ probe_id: 5, syslog: 900, traps: 8, flows: 2, pings: 4321 }],
    },
  ]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('/admin/v2/collectors');
  await expect(dataRow(page, 'edge-probe').getByText(/4,321/)).toBeVisible();
  await expect(dataRow(page, 'edge-probe').getByText(/pings/)).toBeVisible();
});

test('the line diff folds unchanged lines, chips volatile runs and marks changed words', async ({ page }) => {
  const now = Date.now();
  const revisions = [
    { id: 12, timestamp: new Date(now - HOUR).toISOString(), normalized_checksum: 'n2' },
    { id: 9, timestamp: new Date(now - 30 * HOUR).toISOString(), normalized_checksum: 'n1' },
  ];
  const equal = Array.from({ length: 10 }, (_, i) => ({ op: 'equal', text: `set line ${i}`, a: i + 1, b: i + 1 }));
  const rows = [
    ...equal,
    { op: 'delete', text: 'set action deny', a: 11, b: 0 },
    { op: 'insert', text: 'set action accept', a: 0, b: 11 },
    { op: 'volatile', text: 'set iv 1', a: 0, b: 12, vname: 'iv' },
    { op: 'volatile', text: 'set iv 2', a: 0, b: 13, vname: 'iv' },
    { op: 'insert', text: 'set comment "example"', a: 0, b: 14 },
  ];
  const diff = {
    from: revisions[1],
    to: revisions[0],
    vendor: 'fortigate',
    volatile_patterns: [{ name: 'iv' }],
    object_changes: [],
    summary: { added: 0, removed: 0, modified: 0, max_severity: 'info' },
    line_diff: { rows, added: 2, removed: 1 },
  };
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices/1/detail', method: 'GET', body: detail() },
    { match: (url) => url.pathname === '/admin/api/devices/1/config-history/diff', method: 'GET', body: diff },
    { match: (url) => url.pathname === '/admin/api/devices/1/config-history', method: 'GET', body: { revisions, total_all: 2 } },
  ]);
  await page.goto('/admin/v2/devices/1');
  await page.getByRole('button', { name: /Config History/ }).click();
  await page.getByRole('button', { name: 'Compare revisions' }).click();
  const drawer = page.getByRole('dialog');

  // No object changes: the Objects tab is disabled and the line diff shown.
  await expect(drawer.getByRole('tab', { name: /Objects/ })).toBeDisabled();
  await expect(drawer.getByRole('tab', { name: /Line diff/ })).toHaveAttribute('aria-selected', 'true');

  // Eight unchanged lines fold; two stay as context before the change.
  const fold = drawer.getByRole('button', { name: /8 unchanged lines/ });
  await expect(fold).toBeVisible();
  await expect(drawer.getByText('set line 8')).toBeVisible();
  await expect(drawer.getByText('set line 3')).toHaveCount(0);
  await fold.click();
  await expect(drawer.getByText('set line 3')).toBeVisible();

  // The two volatile lines are one chip.
  await expect(drawer.getByRole('button', { name: /2 volatile lines suppressed \(iv\)/ })).toBeVisible();

  // Only the changed word is marked.
  await expect(drawer.locator('mark', { hasText: 'accept' })).toBeVisible();
  await expect(drawer.locator('mark', { hasText: 'action' })).toHaveCount(0);
});
