import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

// The device page, driven the way an operator uses it: the header pivots, the
// tab badges, the chart zoom that re-queries the server, the tunnel rows that
// have no name, and the config diff the server withheld.

const HOUR = 3_600_000;

function fixture() {
  const now = Date.now();
  const at = (i: number) => now - (24 - i) * HOUR;
  const device = {
    id: 1,
    name: 'fw-example-01',
    ip_address: '192.0.2.1',
    vendor: 'fortigate',
    status: 'online',
    enabled: true,
    uuid: '11111111-2222-3333-4444-555555555555',
    snmp_port: 161,
    ssh_username: 'backup',
    ssh_port: 2222,
    probe: { id: 2, name: 'collector-a' },
    site: { id: 3, name: 'HQ' },
  };
  return {
    now,
    firstBucket: at(0),
    detail: {
      device,
      system_status: { cpu_usage: 22, memory_usage: 41, session_count: 1200, uptime: 8_640_000 },
      interfaces: [
        { index: 1, name: 'port1', type_name: 'ethernet', status: 'up', admin_status: 'up', mtu: 1500 },
      ],
      vpn_status: [
        {
          tunnel_name: 'to-branch',
          tunnel_group: 'to-branch',
          tunnel_type: 'ipsec',
          status: 'up',
          state: 'active',
          bytes_in: 10,
          remote_ip: '198.51.100.7',
          remote_device_id: 9,
        },
        // No tunnel name: only the logical group identifies the row.
        { tunnel_name: '', tunnel_group: 'dialup-hq', tunnel_type: 'ipsec-dialup', status: 'up', state: 'active', remote_ip: '203.0.113.9' },
        // Nothing identifies the row but its remote address.
        { tunnel_name: '', tunnel_type: 'ipsec', status: 'down', remote_ip: '203.0.113.10' },
      ],
      hardware_sensors: null,
      processor_stats: [{ index: 0, usage: 10 }, { index: 1, usage: 30 }],
      disk_usage: null,
      load_average: null,
      recent_alerts: [{ id: 1, severity: 'critical', alert_type: 'CPU_HIGH', message: 'cpu', timestamp: new Date(now).toISOString() }],
      ping_stats: null,
      ha_status: [{ member_serial: 'A', master_serial: 'A', sync_status: 'unsynchronized' }],
      security_stats: null,
      sdwan_health: null,
      license_info: [{ description: 'UTM', status: 'expired', expiry_date: '2020-01-01' }],
    },
    statusBuckets: Array.from({ length: 25 }, (_, i) => ({
      bucket_ms: at(i),
      cpu_usage: 20 + i,
      memory_usage: 40,
      network_in_kbps: 1000,
      network_out_kbps: 500,
    })),
    tunnelRows: Array.from({ length: 25 }, (_, i) => ({ bucket_ms: at(i), in_bytes: 1_000_000, out_bytes: 400_000 })),
  };
}

function handlers(fx: ReturnType<typeof fixture>, seen: string[], extra: ApiHandler[] = []): ApiHandler[] {
  return [
    ...extra,
    {
      match: (url) => url.pathname === '/admin/api/devices/1/detail',
      method: 'GET',
      body: fx.detail,
    },
    {
      match: (url) => url.pathname === '/admin/api/devices/1/status-history',
      method: 'GET',
      onRequest: (request) => {
        seen.push(new URL(request.url()).search);
        return { buckets: fx.statusBuckets };
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/devices/1/vpn-group-chart',
      method: 'GET',
      onRequest: (request) => {
        seen.push(new URL(request.url()).search);
        return fx.tunnelRows;
      },
    },
  ];
}

async function openDevice(page: Page) {
  await page.goto('/admin/v2/devices/1');
  await expect(page.getByRole('heading', { name: 'fw-example-01' })).toBeVisible();
}

test('the header carries the SSH launch, the UUID and where the device belongs', async ({ page }) => {
  const fx = fixture();
  await installApiMocks(page, handlers(fx, []));
  await openDevice(page);

  // user@host, with the port because it is not 22.
  await expect(page.getByRole('link', { name: /Launch SSH/ })).toHaveAttribute(
    'href',
    'ssh://backup@192.0.2.1:2222',
  );
  await expect(page.getByText('11111111-2222-3333-4444-555555555555')).toBeVisible();
  await expect(page.getByText('Probe: collector-a')).toBeVisible();
  await expect(page.getByText('Site: HQ')).toBeVisible();
});

test('the tab strip signals trouble without opening the tab', async ({ page }) => {
  const fx = fixture();
  await installApiMocks(page, handlers(fx, []));
  await openDevice(page);

  await expect(page.getByRole('button', { name: /VPN Tunnels/ })).toContainText('1/2');
  await expect(page.getByRole('button', { name: /Security, HA/ })).toContainText('1 Exp');
  await expect(page.getByRole('button', { name: /Diagnostics/ })).toContainText('HA Warn');
  await expect(page.getByRole('button', { name: /CPU, Filesystems/ })).toContainText('2 Cores');
});

test('dragging across a telemetry chart re-queries that window, and Reset goes back', async ({ page }) => {
  const fx = fixture();
  const seen: string[] = [];
  await installApiMocks(page, handlers(fx, seen));
  await openDevice(page);

  const plot = page.locator('.u-over').first();
  await expect(plot).toBeVisible();
  // At the phone width the gauges stack above the charts and push them below
  // the fold; the mouse only reaches coordinates inside the viewport.
  await plot.scrollIntoViewIfNeeded();
  const box = await plot.boundingBox();
  if (!box) throw new Error('the chart has no plot area');
  const y = box.y + box.height / 2;
  await page.mouse.move(box.x + box.width * 0.25, y);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.75, y, { steps: 8 });
  await page.mouse.up();

  // The window is sent to the SERVER (finer buckets), not zoomed locally.
  await expect.poll(() => seen.some((q) => q.includes('from=') && q.includes('to='))).toBe(true);
  const query = new URLSearchParams(seen.find((q) => q.includes('from='))!);
  const span = 24 * HOUR;
  // The middle half of the chart, to within twenty minutes.
  expect(Math.abs(Number(query.get('from')) - (fx.firstBucket + 0.25 * span))).toBeLessThan(20 * 60_000);
  expect(Math.abs(Number(query.get('to')) - (fx.firstBucket + 0.75 * span))).toBeLessThan(20 * 60_000);

  // One chip for the three charts that share the window.
  await expect(page.getByText(/^Zoomed:/)).toHaveCount(1);
  await page.getByRole('button', { name: 'Reset zoom' }).click();
  await expect(page.getByText(/^Zoomed:/)).toHaveCount(0);
});

test('a tunnel with no name expands, charts by its group, and pivots to its peer', async ({ page }) => {
  const fx = fixture();
  const seen: string[] = [];
  await installApiMocks(page, handlers(fx, seen));
  await openDevice(page);
  await page.getByRole('button', { name: /VPN Tunnels/ }).click();

  // The resolved peer opens the peer device; an unknown one opens syslog.
  await expect(page.getByRole('link', { name: '198.51.100.7' })).toHaveAttribute('href', /\/devices\/9$/);
  await expect(page.getByRole('link', { name: '203.0.113.9' })).toHaveAttribute(
    'href',
    /\/syslog\?search=203\.0\.113\.9$/,
  );
  await expect(page.getByText('Online', { exact: true })).toBeVisible();

  await page.getByRole('button', { name: 'dialup-hq' }).click();
  await expect(page.getByRole('heading', { name: 'dialup-hq — detail' })).toBeVisible();
  await expect.poll(() => seen.some((q) => q.includes('group=dialup-hq'))).toBe(true);

  // A row with nothing to chart by says so instead of drawing an empty chart.
  await page.getByRole('button', { name: 'Unnamed tunnel (203.0.113.10)' }).click();
  await expect(page.getByRole('heading', { name: 'Unnamed tunnel (203.0.113.10) — detail' })).toBeVisible();
  await expect(page.getByText(/no traffic history to chart/)).toBeVisible();
});

test('a withheld line diff says it was withheld, never "no differences"', async ({ page }) => {
  const fx = fixture();
  const revisions = [
    { id: 12, timestamp: new Date(fx.now - HOUR).toISOString(), first_seen_at: new Date(fx.now - HOUR).toISOString(), last_verified_at: new Date(fx.now - 120_000).toISOString(), verify_count: 37, trigger_source: 'syslog', backup_quality: 'masked', checksum: 'aaaaaaaaaaaaaaaa', normalized_checksum: 'n2', length: 20480 },
    { id: 9, timestamp: new Date(fx.now - 30 * HOUR).toISOString(), first_seen_at: new Date(fx.now - 30 * HOUR).toISOString(), last_verified_at: new Date(fx.now - 2 * HOUR).toISOString(), verify_count: 500, trigger_source: 'poll', backup_quality: 'full', checksum: 'bbbbbbbbbbbbbbbb', normalized_checksum: 'n1', length: 20000 },
  ];
  const attrs = [1, 2, 3, 4, 5].map((i) => ({ key: `k${i}`, old: 'a', new: 'b' }));
  const diff = {
    from: revisions[1],
    to: revisions[0],
    vendor: 'fortigate',
    volatile_patterns: null,
    // The critical change is LAST in the server's order, behind thirty
    // cosmetic ones.
    object_changes: [
      ...Array.from({ length: 30 }, (_, i) => ({ path: `firewall address/${i}`, kind: 'address', name: `addr-${String(i).padStart(2, '0')}`, op: 'modified', attrs, risk: { severity: 'info' } })),
      { path: 'system admin/root', kind: 'admin', name: 'root', op: 'modified', attrs, risk: { severity: 'critical' } },
    ],
    summary: { added: 0, removed: 0, modified: 31, max_severity: 'critical' },
    line_diff: { rows: null, added: 0, removed: 0, truncated: true, note: 'Secret masking could not be verified for this revision, so the raw line diff is withheld.' },
  };
  await installApiMocks(
    page,
    handlers(fx, [], [
      { match: (url) => url.pathname === '/admin/api/devices/1/config-history/diff', method: 'GET', body: diff },
      { match: (url) => url.pathname === '/admin/api/devices/1/config-history', method: 'GET', body: { revisions, total_all: 2 } },
    ]),
  );
  await openDevice(page);
  await page.getByRole('button', { name: /Config History/ }).click();

  // The verification of each state, and the newest two preselected.
  await expect(page.locator('text=37× >> visible=true').first()).toBeVisible();
  await expect(page.getByText('Comparing rev #9 → rev #12')).toBeVisible();

  await page.getByRole('button', { name: 'Compare revisions' }).click();
  const drawer = page.getByRole('dialog');
  // The object diff is complete and is stated; the withheld line diff too.
  await expect(drawer.getByText('31 objects changed · line diff withheld')).toBeVisible();

  // Sorted by severity: the critical change is first, and open.
  const first = drawer.locator('details').first();
  await expect(first.locator('summary')).toContainText('root');
  await expect(first).toHaveAttribute('open', '');
  await drawer.getByRole('button', { name: 'Collapse all' }).click();
  await expect(drawer.locator('details[open]')).toHaveCount(0);
  await drawer.getByRole('button', { name: 'Expand all' }).click();
  await expect(drawer.locator('details[open]')).toHaveCount(31);

  await drawer.getByRole('tab', { name: /Line diff/ }).click();
  await expect(drawer.getByText('The line diff was withheld by the server.')).toBeVisible();
  await expect(drawer.getByText(/Secret masking could not be verified/).first()).toBeVisible();
  await expect(drawer.getByText('No line-level differences.')).toHaveCount(0);
});

test('a viewer cannot retire the device or open a config diff', async ({ page }) => {
  const fx = fixture();
  await installApiMocks(page, handlers(fx, []), { me: { role: 'viewer' } });
  await openDevice(page);

  await page.getByRole('button', { name: /Config History/ }).click();
  await expect(page.getByRole('button', { name: 'Compare revisions' })).toBeDisabled();

  await page.getByRole('button', { name: /Alerts & Lifecycle/ }).click();
  const retire = page.getByRole('button', { name: /Retire Device/ });
  await expect(retire).toBeDisabled();
  await expect(retire).toHaveAttribute('title', /operator/);
});
