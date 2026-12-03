import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

// The device page's history panels: availability (with the admin-only reset),
// process snapshots, interface error counters, the security counters over
// time and the raw samples of one interface. Each route carried data no
// screen showed; these specs drive the screens that now show it.

const MIN = 60_000;

function fixture() {
  const now = Date.now();
  const iso = (msAgo: number) => new Date(now - msAgo).toISOString();
  return {
    detail: {
      device: { id: 1, name: 'fw-example-01', ip_address: '192.0.2.1', vendor: 'fortigate', status: 'online', enabled: true },
      system_status: { cpu_usage: 10, memory_usage: 20, session_count: 5, uptime: 8_640_000 },
      interfaces: [
        { index: 1, name: 'port1', type_name: 'ethernet', status: 'up', admin_status: 'up' },
        { index: 2, name: 'port2', type_name: 'ethernet', status: 'up', admin_status: 'up' },
      ],
      vpn_status: null,
      security_stats: { timestamp: iso(MIN), ips_detected: 15 },
    },
    uptime: {
      device_id: 1,
      stats: {
        uptime_percent: 99.95,
        total_downtime_seconds: 43,
        downtime_events: 1,
        current_uptime: 8_640_000,
        start_time: iso(2 * 24 * 60 * MIN),
        observed_seconds: 172_800,
        sample_count: 2880,
      },
      five_nines: '0.00 seconds of downtime budget remaining for 99.999% over the observed window',
      // The reset deletes every stored snapshot; the route returns only the
      // newest page of them.
      history_total: 2400,
      history: [
        { id: 2, timestamp: iso(60 * MIN), device_id: 1, uptime_percent: 99.95, total_downtime_seconds: 43, downtime_events: 1 },
        { id: 1, timestamp: iso(120 * MIN), device_id: 1, uptime_percent: 100, total_downtime_seconds: 0, downtime_events: 0 },
      ],
    },
    processes: {
      process_stats: [
        {
          id: 20,
          timestamp: iso(5 * MIN),
          device_id: 1,
          processes: [
            { name: 'httpsd', pid: 101, cpu: 1.5, mem: 2.1, command: '/bin/httpsd' },
            { name: 'ipsengine', pid: 202, cpu: 41.2, mem: 9.4, command: '/bin/ipsengine' },
          ],
        },
        { id: 19, timestamp: iso(20 * MIN), device_id: 1, processes: [{ name: 'oldproc', pid: 9, cpu: 3, mem: 1, command: '' }] },
      ],
    },
    errors: {
      interface_errors: [
        { id: 3, timestamp: iso(MIN), interface: 'port1', in_errors: 17, in_discards: 4, out_errors: 0, out_discards: 0 },
        { id: 1, timestamp: iso(6 * MIN), interface: 'port1', in_errors: 10, in_discards: 4, out_errors: 0, out_discards: 0 },
      ],
    },
    security: {
      latest: null,
      history: [
        { timestamp: iso(3 * MIN), ips_detected: 10 },
        { timestamp: iso(2 * MIN), ips_detected: 12 },
        { timestamp: iso(MIN), ips_detected: 15 },
      ],
    },
    samples: [
      { id: 1, timestamp: iso(3 * MIN), index: 1, name: 'port1', status: 'up', admin_status: 'up', in_discards: 100, out_discards: 0 },
      { id: 2, timestamp: iso(2 * MIN), index: 1, name: 'port1', status: 'down', admin_status: 'up', in_discards: 130, out_discards: 0 },
      { id: 3, timestamp: iso(MIN), index: 1, name: 'port1', status: 'down', admin_status: 'up', in_discards: 131, out_discards: 0 },
    ],
  };
}

function handlers(fx: ReturnType<typeof fixture>, seen: string[]): ApiHandler[] {
  const record = (body: unknown) => (request: { url: () => string; method: () => string }) => {
    const url = new URL(request.url());
    seen.push(`${request.method()} ${url.pathname}${url.search}`);
    return body;
  };
  return [
    { match: (url) => url.pathname === '/admin/api/devices/1/detail', method: 'GET', body: fx.detail },
    { match: (url) => url.pathname === '/admin/api/devices/1/status-history', method: 'GET', body: { buckets: [] } },
    { match: (url) => url.pathname === '/admin/api/uptime', method: 'GET', onRequest: record(fx.uptime) },
    { match: (url) => url.pathname === '/admin/api/uptime/reset', method: 'POST', onRequest: record({ ok: true }) },
    { match: (url) => url.pathname === '/admin/api/devices/1/process-history', method: 'GET', onRequest: record(fx.processes) },
    { match: (url) => url.pathname === '/admin/api/devices/1/interface-errors', method: 'GET', onRequest: record(fx.errors) },
    { match: (url) => url.pathname === '/admin/api/devices/1/security-stats', method: 'GET', onRequest: record(fx.security) },
    { match: (url) => url.pathname === '/admin/api/devices/1/interfaces/1/history', method: 'GET', onRequest: record(fx.samples) },
  ];
}

async function openDevice(page: Page, role: 'admin' | 'operator' = 'admin') {
  const fx = fixture();
  const seen: string[] = [];
  await installApiMocks(page, handlers(fx, seen), { me: { role } });
  await page.goto('/admin/v2/devices/1');
  await expect(page.getByRole('heading', { name: 'fw-example-01' })).toBeVisible();
  return seen;
}

test('availability shows the figure and an admin resets the stored history after confirming', async ({ page }) => {
  const seen = await openDevice(page);
  await page.getByRole('button', { name: /Diagnostics & Ping/ }).click();
  const panel = page.getByTestId('availability-panel');
  await expect(panel.getByTestId('availability-percent')).toHaveText('99.950%');
  await expect(panel.getByText(/downtime budget remaining/)).toBeVisible();
  expect(seen).toContain('GET /admin/api/uptime?device_id=1');

  await panel.getByRole('button', { name: 'Reset history' }).click();
  const dialog = page.getByRole('dialog');
  await expect(panel.getByText('Newest 2 of 2,400 stored availability snapshots')).toBeVisible();
  await expect(
    dialog.getByText(/deletes all 2,400 stored availability snapshots of this device \(the newest 2 are charted\)/),
  ).toBeVisible();
  await dialog.getByRole('button', { name: 'Reset history' }).click();
  await expect.poll(() => seen).toContain('POST /admin/api/uptime/reset?device_id=1');
});

test('an operator sees the availability but cannot reset it', async ({ page }) => {
  await openDevice(page, 'operator');
  await page.getByRole('button', { name: /Diagnostics & Ping/ }).click();
  const reset = page.getByTestId('availability-panel').getByRole('button', { name: 'Reset history' });
  await expect(reset).toBeDisabled();
  await expect(reset).toHaveAttribute('title', 'Requires the admin role');
});

test('interface errors filter by interface and show what rose', async ({ page }) => {
  const seen = await openDevice(page);
  await page.getByRole('button', { name: /Diagnostics & Ping/ }).click();
  const panel = page.getByTestId('interface-errors-panel');
  await expect(panel.getByText('+7').filter({ visible: true }).first()).toBeVisible();
  await panel.getByRole('combobox', { name: 'Interface' }).selectOption('port1');
  await expect.poll(() => seen).toContain('GET /admin/api/devices/1/interface-errors?limit=500&interface=port1');
});

test('the process panel shows the latest snapshot, busiest first, and picks an older one', async ({ page }) => {
  const seen = await openDevice(page);
  await page.getByRole('button', { name: /CPU, Filesystems/ }).click();
  const panel = page.getByTestId('process-panel');
  await expect(panel.getByText('ipsengine').filter({ visible: true }).first()).toBeVisible();
  expect(seen).toContain('GET /admin/api/devices/1/process-history?limit=100');
  const picker = panel.getByRole('combobox', { name: 'Process snapshot' });
  const older = await picker.locator('option').nth(1).getAttribute('value');
  await picker.selectOption(older!);
  await expect(panel.getByText('oldproc').filter({ visible: true }).first()).toBeVisible();
  // Fewer than a full page: there is nothing older to load.
  await expect(panel.getByRole('button', { name: 'Older snapshots' })).toBeDisabled();
});

test('an empty older page of processes says the history ran out, not that the device has none', async ({ page }) => {
  const now = Date.now();
  // A full newest page, so "Older snapshots" is enabled; the page before it is empty.
  const newest = Array.from({ length: 100 }, (_, i) => ({
    id: 1000 - i,
    timestamp: new Date(now - (i + 1) * 5 * MIN).toISOString(),
    device_id: 1,
    processes: [{ name: `proc${i}`, pid: i + 1, cpu: 1, mem: 1, command: '' }],
  }));
  const fx = fixture();
  const seen: string[] = [];
  await installApiMocks(
    page,
    [
      {
        match: (url) => url.pathname === '/admin/api/devices/1/process-history',
        method: 'GET',
        onRequest: (request) => {
          const url = new URL(request.url());
          seen.push(`${request.method()} ${url.pathname}${url.search}`);
          return { process_stats: url.searchParams.has('to') ? [] : newest };
        },
      },
      ...handlers(fx, []),
    ],
    { me: { role: 'admin' } },
  );
  await page.goto('/admin/v2/devices/1');
  await page.getByRole('button', { name: /CPU, Filesystems/ }).click();
  const panel = page.getByTestId('process-panel');
  await expect(panel.getByText('proc0').filter({ visible: true }).first()).toBeVisible();
  await panel.getByRole('button', { name: 'Older snapshots' }).click();
  await expect.poll(() => seen.some((s) => s.includes('to='))).toBe(true);
  await expect(panel.getByText('No older snapshots.').filter({ visible: true }).first()).toBeVisible();
  await expect(panel.getByText('No process snapshots for this device.')).toHaveCount(0);
  await expect(panel.getByText(/SSH polling enabled/)).toHaveCount(0);
});

test('the security history charts the window the pills ask for', async ({ page }) => {
  const seen = await openDevice(page);
  await page.getByRole('button', { name: /Security, HA/ }).click();
  const panel = page.getByTestId('security-history-panel');
  await expect(panel.getByText('3 samples', { exact: false })).toBeVisible();
  await panel.getByRole('button', { name: '30d' }).click();
  await expect.poll(() => seen).toContain('GET /admin/api/devices/1/security-stats?hours=720');
  await expect(panel.getByRole('button', { name: '30d' })).toHaveAttribute('aria-pressed', 'true');
});

test('the interface drill-down lists the raw samples with discards and status changes', async ({ page }) => {
  const seen = await openDevice(page);
  await page.getByRole('button', { name: 'port1', exact: true }).filter({ visible: true }).first().click();
  const table = page.getByTestId('interface-samples');
  await expect(table.getByText('+30').filter({ visible: true }).first()).toBeVisible();
  await expect(table.getByText(/1 status change\b/)).toBeVisible();
  expect(seen).toContain('GET /admin/api/devices/1/interfaces/1/history?hours=1');
  await table.getByRole('button', { name: '6h' }).click();
  await expect.poll(() => seen).toContain('GET /admin/api/devices/1/interfaces/1/history?hours=6');
});
