import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';

test('loads the lazy topology map and exposes save/reset layout', async ({ page }) => {
  const pageErrors: string[] = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/connections/vpn-map',
      body: {},
    },
    {
      match: (url) => url.pathname === '/admin/api/devices',
      body: [
        { id: 1, name: 'FW-1', site_id: 1, status: 'up', ip_address: '10.0.0.1' },
        { id: 2, name: 'FW-2', site_id: 1, status: 'up', ip_address: '10.0.0.2' },
      ],
    },
    {
      match: (url) => url.pathname === '/admin/api/sites',
      body: [{ id: 1, name: 'HQ' }],
    },
    {
      match: (url) => url.pathname === '/admin/api/connections',
      body: [
        {
          id: 1,
          name: 'FW-1 to FW-2',
          source_device_id: 1,
          dest_device_id: 2,
          connection_type: 'ethernet',
          status: 'up',
          source_if_name: 'port1',
          dest_if_name: 'port1',
        },
      ],
    },
    {
      match: (url) => url.pathname === '/admin/api/connections/status-summary',
      body: { connections: [], devices: [] },
    },
  ]);

  await page.goto('/admin/v2/topology');
  await expect(page.getByRole('heading', { name: /Topology Map/ })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Save layout' })).toBeDisabled();
  await expect(page.getByRole('button', { name: 'Reset layout' })).toBeVisible();

  // The map chunk is lazy: a canvas means the hashed chunk loaded and Cytoscape
  // mounted (the version-skew failure mode this suite exists to catch).
  await expect(page.locator('canvas').first()).toBeVisible();

  await page.getByRole('button', { name: 'Reset layout' }).click();
  await expect(page.getByText('Reset the map layout?')).toBeVisible();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await expect(page.getByText('Reset the map layout?')).toHaveCount(0);

  expect(pageErrors.filter((message) => /export named|dynamically imported module/i.test(message))).toEqual([]);
});

const TOPOLOGY_FLEET = [
  { match: (url: URL) => url.pathname === '/admin/api/connections/vpn-map', body: {} },
  {
    match: (url: URL) => url.pathname === '/admin/api/devices',
    body: [
      { id: 1, name: 'FW-1', site_id: 1, status: 'up', ip_address: '192.0.2.1', vendor: 'fortigate' },
      { id: 2, name: 'FW-2', site_id: 1, status: 'up', ip_address: '192.0.2.2', vendor: 'opnsense' },
    ],
  },
  { match: (url: URL) => url.pathname === '/admin/api/sites', body: [{ id: 1, name: 'HQ' }] },
  {
    match: (url: URL) => url.pathname === '/admin/api/connections',
    body: [
      {
        id: 1,
        name: 'FW-1 to FW-2',
        source_device_id: 1,
        dest_device_id: 2,
        source_device: { id: 1, name: 'FW-1' },
        dest_device: { id: 2, name: 'FW-2' },
        connection_type: 'ethernet',
        status: 'stale',
        auto_detected: true,
        match_method: 'lldp_neighbor',
        tunnel_names: 'port1',
      },
      {
        id: 2,
        name: 'Declared link',
        source_device_id: 1,
        dest_device_id: 2,
        source_device: { id: 1, name: 'FW-1' },
        dest_device: { id: 2, name: 'FW-2' },
        connection_type: 'ipsec',
        status: 'up',
        auto_detected: false,
      },
    ],
  },
  {
    match: (url: URL) => url.pathname === '/admin/api/connections/status-summary',
    body: { connections: [], devices: [] },
  },
];

test('a focus link offers Clear focus, and clearing it drops the parameter', async ({ page }) => {
  await installApiMocks(page, TOPOLOGY_FLEET);

  await page.goto('/admin/v2/topology?focus=device:1');
  await expect(page.locator('canvas').first()).toBeVisible();
  const clear = page.getByRole('button', { name: 'Clear focus' });
  await expect(clear).toBeVisible();

  await clear.click();
  await expect(clear).toHaveCount(0);
  await expect(page).not.toHaveURL(/focus=/);
});

test('a focus the map does not understand shows the whole map and says so', async ({ page }) => {
  await installApiMocks(page, TOPOLOGY_FLEET);

  await page.goto('/admin/v2/topology?focus=rack:9');
  await expect(page.getByText(/not one the map understands/)).toBeVisible();
  await expect(page.getByRole('button', { name: 'Clear focus' })).toHaveCount(0);
});

test('an unknown connection id says the connection was not found', async ({ page }) => {
  await installApiMocks(page, [
    ...TOPOLOGY_FLEET,
    {
      match: (url: URL) => url.pathname === '/admin/api/connections/999/detail',
      status: 404,
      body: null,
    },
  ]);

  await page.goto('/admin/v2/topology?tab=connections&conn=999');
  await expect(page.getByRole('dialog').getByText('Connection not found').first()).toBeVisible();
  await expect(page.getByText(/There is no connection #999/)).toBeVisible();
  await expect(page.getByText('This workspace failed to render')).toHaveCount(0);
  await expect(page.getByText('Unexpected Application Error')).toHaveCount(0);
});

test('the connections list says how each link was discovered and protects auto-managed ones', async ({
  page,
}, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop', 'the column layout is the desktop table');
  await installApiMocks(page, TOPOLOGY_FLEET);

  await page.goto('/admin/v2/topology?tab=connections');
  const auto = page.getByRole('row', { name: /FW-1 to FW-2/ });
  await expect(auto.getByText('Auto', { exact: true })).toBeVisible();
  await expect(auto.getByText('Direct', { exact: true })).toBeVisible();
  await expect(auto.getByText('stale', { exact: true })).toBeVisible();
  // Detection owns the row: no Delete, an explanation instead.
  await expect(auto.getByRole('img', { name: 'Auto-managed connection' })).toBeVisible();
  await expect(auto.getByRole('button', { name: /Delete connection/ })).toHaveCount(0);

  const manual = page.getByRole('row', { name: /Declared link/ });
  await expect(manual.getByText('Manual', { exact: true })).toBeVisible();
  await expect(manual.getByRole('button', { name: /Delete connection/ })).toBeEnabled();
});

test('a viewer cannot create, edit or delete a connection', async ({ page }, testInfo) => {
  test.skip(testInfo.project.name !== 'desktop', 'the column layout is the desktop table');
  await installApiMocks(page, TOPOLOGY_FLEET, { me: { role: 'viewer' } });

  await page.goto('/admin/v2/topology?tab=connections');
  await expect(page.getByRole('button', { name: 'New connection' })).toBeDisabled();
  const manual = page.getByRole('row', { name: /Declared link/ });
  await expect(manual.getByRole('button', { name: 'Edit' })).toBeDisabled();
  await expect(manual.getByRole('button', { name: /Delete connection/ })).toBeDisabled();
  // Reading stays open to every role.
  await expect(manual.getByRole('button', { name: 'Inspect' })).toBeEnabled();
});

const OVERLAY_DETAIL = {
  connection: {
    id: 41,
    name: 'VXLAN between sites',
    connection_type: 'vxlan',
    status: 'up',
    source_device_id: 1,
    dest_device_id: 2,
    source_device: { id: 1, name: 'FW-1', vendor: 'fortigate' },
    dest_device: { id: 2, name: 'FW-2', vendor: 'fortigate' },
  },
  family: 'overlay',
  overlays: [
    { device_id: 1, device_name: 'FW-1', type: 'vxlan', name: 'vx100', vni: 100, carrier_iface: 'ipsec-a', dest_port: 4789, status: 'up' },
  ],
  source_tunnels: [{ tunnel_name: 'ipsec-a', tunnel_group: 'ipsec-a', status: 'up', remote_ip: '203.0.113.20' }],
  dest_tunnels: [{ tunnel_name: 'ipsec-b', tunnel_group: 'ipsec-b', status: 'up', remote_ip: '203.0.113.10' }],
  interfaces: [],
  evidence: [],
  phase2_matches: [],
};

test('an overlay shows its carrier tunnels on the same tab, under the overlays', async ({ page }) => {
  await installApiMocks(page, [
    ...TOPOLOGY_FLEET,
    { match: (url: URL) => url.pathname === '/admin/api/connections/41/detail', body: OVERLAY_DETAIL },
  ]);

  await page.goto('/admin/v2/topology?tab=connections&conn=41');
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByRole('tab', { name: /Source carrier/ })).toHaveCount(0);
  await drawer.getByRole('tab', { name: 'Overlay' }).click();
  await expect(drawer.getByText('vx100')).toBeVisible();
  const carrier = drawer.getByRole('region', { name: 'Carrier tunnel' });
  // Each tunnel is a group heading (its traffic toggle) over its selector
  // rows, so the name appears twice: the heading is the tunnel.
  await expect(carrier.getByRole('button', { name: 'ipsec-a' })).toBeVisible();
  await expect(carrier.getByRole('button', { name: 'ipsec-b' })).toBeVisible();
});

test('the connection traffic chart offers Throughput, Transfer and Combined', async ({ page }) => {
  await installApiMocks(page, [
    ...TOPOLOGY_FLEET,
    { match: (url: URL) => url.pathname === '/admin/api/connections/41/detail', body: OVERLAY_DETAIL },
    {
      match: (url: URL) => url.pathname === '/admin/api/connections/41/traffic',
      body: [
        { bucket: '2026-01-01T00:00:00Z', bucket_ms: 1767225600000, in_bytes: 1000, out_bytes: 2000, in_packets: 1, out_packets: 1 },
        { bucket: '2026-01-01T01:00:00Z', bucket_ms: 1767229200000, in_bytes: 3000, out_bytes: 1000, in_packets: 1, out_packets: 1 },
      ],
    },
  ]);

  await page.goto('/admin/v2/topology?tab=connections&conn=41');
  const drawer = page.getByRole('dialog');
  await drawer.getByRole('tab', { name: 'Traffic & Flows' }).click();
  const views = drawer.getByRole('group', { name: 'Chart reading' });
  await expect(views.getByRole('button', { name: 'Throughput' })).toHaveAttribute('aria-pressed', 'true');
  await views.getByRole('button', { name: 'Combined' }).click();
  await expect(views.getByRole('button', { name: 'Combined' })).toHaveAttribute('aria-pressed', 'true');
  await expect(drawer.getByText(/Connection throughput and transfer/)).toBeVisible();
});

test('a slow connection events load can be cancelled', async ({ page }) => {
  await installApiMocks(page, [
    ...TOPOLOGY_FLEET,
    {
      match: (url: URL) => url.pathname === '/admin/api/connections/41/detail',
      // A DOWN link opens on its events.
      body: { ...OVERLAY_DETAIL, connection: { ...OVERLAY_DETAIL.connection, status: 'down' } },
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/connections/41/events',
      // Held open: the load never lands on its own.
      onRequest: () => new Promise(() => undefined),
    },
  ]);

  await page.goto('/admin/v2/topology?tab=connections&conn=41');
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText('Loading events…').first()).toBeVisible();
  await drawer.getByRole('button', { name: 'Cancel' }).click();
  await expect(drawer.getByText('Load cancelled.')).toBeVisible();
  await expect(drawer.getByTestId('load-notice').getByRole('button', { name: 'Retry' })).toBeVisible();
});
