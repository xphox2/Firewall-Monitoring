import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';
import { dataRows, dataView } from './helpers';

const ALERTS = [
  {
    id: 1,
    device_id: 1,
    device_name: 'FW-1',
    alert_type: 'CPU_HIGH',
    severity: 'critical',
    message: 'CPU is above threshold',
    metric_name: 'cpu_usage',
    threshold: 80,
    current_value: 93,
    acknowledged: false,
    resolved_at: null,
    timestamp: '2026-10-22T12:00:00Z',
  },
  {
    id: 2,
    device_id: 1,
    device_name: 'FW-1',
    alert_type: 'MEMORY_HIGH',
    severity: 'warning',
    message: 'Memory is high',
    metric_name: 'memory_usage',
    threshold: 85,
    current_value: 88,
    acknowledged: false,
    resolved_at: null,
    timestamp: '2026-10-22T12:01:00Z',
  },
];

test('filters alerts and bulk-acknowledges a selection', async ({ page }) => {
  const listUrls: string[] = [];
  const ackBodies: unknown[] = [];

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/alerts',
      onRequest: (request) => {
        const url = new URL(request.url());
        listUrls.push(url.search);
        return { alerts: ALERTS, total: ALERTS.length };
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/stats',
      body: {
        total: 2,
        by_severity: [
          { key: 'critical', count: 1 },
          { key: 'warning', count: 1 },
        ],
        by_type: [{ key: 'CPU_HIGH', count: 1 }],
        over_time: [],
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/bulk-acknowledge',
      method: 'POST',
      onRequest: (request) => {
        ackBodies.push(request.postDataJSON());
        return { acknowledged: 1 };
      },
    },
    { match: (url) => url.pathname === '/admin/api/devices', body: [{ id: 1, name: 'FW-1' }] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
  ]);

  await page.goto('/admin/v2/alerts');
  await expect(dataRows(page, 'CPU is above threshold')).toBeVisible();

  // A filter change must reach the list endpoint, not just the local state.
  await page.getByLabel('Filter by severity').selectOption('critical');
  await expect.poll(() => listUrls.at(-1) ?? '').toContain('severity=critical');

  // The view for the CURRENT viewport: both views are in the DOM and one
  // of them is hidden, so a bare label locator matches two.
  await dataView(page).getByLabel('Select alert 1').check();
  await expect(page.getByText('1 selected')).toBeVisible();
  // The bulk acknowledge asks first: it names the count and takes notes.
  await page.getByRole('button', { name: 'Acknowledge', exact: true }).click();
  await page.getByRole('button', { name: 'Acknowledge 1', exact: true }).click();

  await expect(page.getByText('Acknowledged 1 alert(s)')).toBeVisible();
  expect(ackBodies).toEqual([{ ids: [1] }]);
});

// "Select all N matching" is scoped to the filter it was chosen under.
//
// The filter bar's Clear once kept the cross-page mode: the operator cleared
// the filters, ticked ONE row, and the bar read "Acknowledge all N" - one
// click acknowledged every open alert in the unfiltered set.
test('clearing the filters drops the cross-page selection', async ({ page }) => {
  const idAcks: unknown[] = [];
  const filterAcks: string[] = [];

  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/alerts',
      // More matching rows than fit on the page, so the cross-page offer shows.
      body: { alerts: ALERTS, total: 500 },
    },
    { match: (url) => url.pathname === '/admin/api/alerts/stats', body: { total: 500, by_severity: [], by_type: [], over_time: [] } },
    {
      match: (url) => url.pathname === '/admin/api/alerts/bulk-acknowledge',
      method: 'POST',
      onRequest: (request) => {
        idAcks.push(request.postDataJSON());
        return { acknowledged: 1 };
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/bulk-acknowledge-filter',
      method: 'POST',
      onRequest: (request) => {
        filterAcks.push(new URL(request.url()).search);
        return { acknowledged: 500 };
      },
    },
    { match: (url) => url.pathname === '/admin/api/devices', body: [{ id: 1, name: 'FW-1' }] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
  ]);

  await page.goto('/admin/v2/alerts');
  await expect(dataRows(page, 'CPU is above threshold')).toBeVisible();
  await page.getByLabel('Filter by severity').selectOption('critical');

  // Select the page, then every matching alert across pages.
  await dataView(page).getByLabel('Select alert 1').check();
  await dataView(page).getByLabel('Select alert 2').check();
  await page.getByRole('button', { name: /Select all 500 matching/ }).click();
  await expect(page.getByText('All 500 matching alerts are selected')).toBeVisible();

  // Clear the filters, then tick ONE row.
  await page.getByRole('button', { name: 'Clear', exact: true }).click();
  await dataView(page).getByLabel('Select alert 1').check();

  await expect(page.getByText('1 selected')).toBeVisible();
  await expect(page.getByText(/matching alerts are selected/)).toHaveCount(0);
  await page.getByRole('button', { name: 'Acknowledge', exact: true }).click();
  // The confirmation names the ONE selected alert, not the 500 matching.
  await page.getByRole('button', { name: 'Acknowledge 1', exact: true }).click();

  await expect.poll(() => idAcks.length).toBe(1);
  expect(idAcks).toEqual([{ ids: [1] }]);
  expect(filterAcks).toEqual([]);
});

// The addresses behind a security alert carry the same enrichment as every
// other address in the console: a country flag and the ASN.
test('the detection addresses in the alert detail show the country and ASN', async ({ page }) => {
  const geoRequests: string[] = [];
  const alert = {
    id: 9,
    device_id: 1,
    device_name: 'FW-1',
    alert_type: 'SFLOW_SECURITY',
    severity: 'critical',
    message: 'Port scan from 192.0.2.10',
    acknowledged: false,
    resolved_at: null,
    timestamp: '2026-10-22T12:00:00Z',
  };
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/alerts',
      body: { alerts: [alert], total: 1 },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/stats',
      body: { total: 1, by_severity: [], by_type: [], over_time: [] },
    },
    {
      match: (url) => url.pathname === '/admin/api/alerts/9',
      body: {
        alert,
        detections: [
          {
            id: 31,
            detector: 'port_scan',
            severity: 'critical',
            src_addr: '192.0.2.10',
            dst_addr: '198.51.100.25',
            dst_port: 22,
            detected_at: '2026-10-22T12:00:00Z',
          },
        ],
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/geo/lookup',
      onRequest: (request) => {
        geoRequests.push(new URL(request.url()).searchParams.get('ips') ?? '');
        return {
          '192.0.2.10': { country: 'US', asn: 64500, asn_org: 'Example Transit', asn_prefix: '192.0.2.0/24' },
          '198.51.100.25': { country: 'DE', asn: 64501, asn_org: 'Example Hosting', asn_prefix: '198.51.100.0/24' },
        };
      },
    },
    { match: (url) => url.pathname === '/admin/api/devices', body: [{ id: 1, name: 'FW-1' }] },
    { match: (url) => url.pathname === '/admin/api/sites', body: [] },
  ]);

  await page.goto('/admin/v2/alerts?alert=9');
  const drawer = page.getByRole('dialog');
  await expect(drawer.getByText('Flows & detectors behind this alert (1)')).toBeVisible();
  await expect(drawer.getByText('AS64500', { exact: true })).toBeVisible();
  await expect(drawer.getByText('AS64501', { exact: true })).toBeVisible();
  await expect(drawer.getByText('US', { exact: true })).toBeVisible();
  await expect(drawer.getByText('DE', { exact: true })).toBeVisible();
  expect(geoRequests.join(',')).toContain('192.0.2.10');
});
