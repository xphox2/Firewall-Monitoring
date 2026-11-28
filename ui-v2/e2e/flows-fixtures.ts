import type { Page } from '@playwright/test';
import { installApiMocks, type ApiHandler, type RawResponse } from './mocks';

export const DASHBOARD_SUMMARY_FIXTURE = {
  generated_at: '2026-11-28T12:00:00Z',
  device_counts: { total: 2, online: 2, offline: 0 },
  devices: [
    { id: 1, name: 'edge-fw-01', status: 'online' },
    { id: 2, name: 'core-sw-01', status: 'online' },
  ],
  probe_count_active: 1,
  probe_count_pending: 0,
  probe_count_stale: 0,
  syslog_24h: 120,
  trap_24h: 3,
};

export const DEVICES_FIXTURE = [
  { id: 1, name: 'edge-fw-01' },
  { id: 2, name: 'core-sw-01' },
];

export const SITES_FIXTURE = [{ id: 1, name: 'HQ-East' }];

export const PROBES_FIXTURE = [{ id: 1, name: 'collector-east-01' }];

export const GEO_LOOKUP_FIXTURE: Record<
  string,
  { country: string; asn: number; asn_org: string; asn_prefix: string }
> = {
  '192.0.2.10': {
    country: 'US',
    asn: 15169,
    asn_org: 'Google LLC',
    asn_prefix: '192.0.2.0/24',
  },
  '198.51.100.25': {
    country: 'DE',
    asn: 64512,
    asn_org: 'Example Global Telecommunications and Cloud Transit Provider Holdings LLC',
    asn_prefix: '198.51.100.0/24',
  },
  '203.0.113.42': {
    country: 'JP',
    asn: 64513,
    asn_org: 'Example Pacific Carrier Inc.',
    asn_prefix: '203.0.113.0/24',
  },
  '2001:db8::abcd:1234': {
    country: 'CA',
    asn: 64514,
    asn_org: 'Example International IPv6 Backbone and Routing Holdings Corporation',
    asn_prefix: '2001:db8::/32',
  },
  '198.51.100.77': {
    country: 'NL',
    asn: 64515,
    asn_org: 'Example European Cloud Interconnect and Content Delivery Network B.V.',
    asn_prefix: '198.51.100.0/24',
  },
  '2001:db8:85a3::8a2e:370:7334': {
    country: 'CA',
    asn: 64514,
    asn_org: 'Example International IPv6 Backbone and Routing Holdings Corporation',
    asn_prefix: '2001:db8::/32',
  },
  '2001:db8:9999::abcd:ef01:2345': {
    country: 'DE',
    asn: 64512,
    asn_org: 'Example Global Telecommunications and Cloud Transit Provider Holdings LLC',
    asn_prefix: '2001:db8::/32',
  },
  '8.8.8.8': {
    country: 'US',
    asn: 15169,
    asn_org: 'Google LLC',
    asn_prefix: '8.8.8.0/24',
  },
};

export const FLOW_STATS_FIXTURE = {
  total_flows: 14_250,
  total_bytes: 52_428_800,
  total_packets: 41_200,
  bits_per_second: 4_850_000,
  unique_sources: 48,
  unique_dests: 92,
  unique_approximate: true,
  protocol_count: 5,
  bucket_seconds: 3600,
  sampling_rate_min: 1,
  sampling_rate_max: 512,
  geo_enabled: true,
  geo_source: 'DB-IP Lite',
  local_traffic: { bytes: 8192, flows: 14, packets: 28 },
  mixed_source_devices: ['edge-fw-01'],
  partial_blocks: ['protocols', 'bytes_over_time'],
  partial_reasons: { protocols: 'reclassifying' },
  bytes_over_time: [
    { bucket: '2026-11-28 10:00', count: 12_000_000 },
    { bucket: '2026-11-28 11:00', count: 24_000_000 },
    { bucket: '2026-11-28 12:00', count: 16_428_800 },
  ],
  top_sources: [
    { key: '192.0.2.10', count: 20_971_520 },
    { key: '2001:db8::abcd:1234', count: 10_485_760 },
    { key: '10.0.0.5', count: 5_242_880 },
  ],
  top_destinations: [
    { key: '198.51.100.25', count: 25_165_824 },
    { key: '8.8.8.8', count: 8_388_608 },
    { key: '203.0.113.42', count: 4_194_304 },
  ],
  top_services: [
    { key: 'HTTPS', port: 443, count: 31_457_280 },
    { key: 'DNS', port: 53, count: 8_388_608 },
    { key: 'Unclassified', port: 0, count: 1_048_576 },
  ],
  by_protocol: [
    { key: 'TCP', count: 36_700_160, records: 9800 },
    { key: 'UDP', count: 12_582_912, records: 3900 },
    { key: 'ICMP', count: 3_145_728, records: 550 },
  ],
  by_category: [
    { key: 'Web', count: 31_457_280, records: 8100 },
    { key: 'File Share', count: 10_485_760, records: 1400 },
    { key: 'Remote Access', count: 5_242_880, records: 900 },
  ],
  by_direction: [
    { key: 'Outbound', count: 35_000_000, records: 9500 },
    { key: 'Inbound', count: 12_000_000, records: 3100 },
    { key: 'Internal', count: 5_428_800, records: 1650 },
  ],
  top_countries: [
    { key: 'US', count: 29_360_128 },
    { key: 'DE', count: 18_874_368 },
    { key: 'JP', count: 4_194_304 },
  ],
  top_asns: [
    { key: 'AS15169', count: 29_360_128 },
    { key: 'AS64512', count: 18_874_368 },
  ],
  top_conversations: [
    {
      src_addr: '10.0.0.5',
      dst_addr: '198.51.100.25',
      src_port: 52340,
      dst_port: 443,
      protocol: 'TCP',
      bytes: 20_971_520,
      packets: 15_200,
    },
    {
      src_addr: '2001:db8::abcd:1234',
      dst_addr: '198.51.100.77',
      src_port: 54111,
      dst_port: 8443,
      protocol: 'TCP',
      bytes: 39_321_600,
      packets: 128_450,
    },
    {
      src_addr: '192.0.2.10',
      dst_addr: '203.0.113.42',
      src_port: 0,
      dst_port: 0,
      protocol: 'ICMP',
      bytes: 1_048_576,
      packets: 800,
    },
  ],
};

export const FLOW_SAMPLES_FIXTURE = [
  {
    id: 1001,
    timestamp: '2026-11-28T12:00:05Z',
    device_id: 1,
    probe_id: 1,
    sampler_address: '10.0.0.1',
    src_addr: '10.0.0.5',
    src_port: 52340,
    dst_addr: '198.51.100.25',
    dst_port: 443,
    service_port: 443,
    protocol: 6,
    flow_source: 0,
    firewall_event: 0,
    bytes: 16_384,
    packets: 24,
    sampling_rate: 512,
    dst_country: 'DE',
    dst_asn: 64512,
    dst_asn_org: 'Example Global Telecommunications and Cloud Transit Provider Holdings LLC',
  },
  {
    id: 1002,
    timestamp: '2026-11-28T12:00:01Z',
    device_id: 1,
    probe_id: 1,
    sampler_address: '10.0.0.1',
    src_addr: '2001:db8:85a3::8a2e:370:7334',
    src_port: 54111,
    dst_addr: '2001:db8:9999::abcd:ef01:2345',
    dst_port: 8443,
    service_port: 8443,
    protocol: 6,
    flow_source: 2,
    firewall_event: 3,
    bytes: 39_321_600,
    packets: 128_450,
    sampling_rate: 1024,
    src_country: 'CA',
    src_asn: 64514,
    src_asn_org: 'Example International IPv6 Backbone and Routing Holdings Corporation',
    dst_country: 'DE',
    dst_asn: 64512,
    dst_asn_org: 'Example Global Telecommunications and Cloud Transit Provider Holdings LLC',
  },
];

export const FLOW_DETECTIONS_FIXTURE = [
  {
    id: 501,
    detected_at: '2026-11-28T11:58:00Z',
    detector: 'port_scan',
    category: 'security',
    severity: 'critical',
    device_id: 1,
    src_addr: '192.0.2.10',
    dst_addr: '10.0.0.5',
    dst_port: 445,
    protocol: 6,
    message: 'Sustained TCP port sweep across 64 destination ports',
    details: JSON.stringify({ distinct_ports: 64, window_seconds: 300 }),
    acknowledged: false,
  },
];

export function sseResult(
  stats: unknown,
  progress: Array<{ done: number; total: number; label: string }> = [
    { done: 0, total: 2, label: 'Reading hourly summaries' },
  ],
): RawResponse {
  const frames = progress.map(
    (p) => `event: progress\ndata: ${JSON.stringify(p)}\n\n`,
  );
  frames.push(`event: result\ndata: ${JSON.stringify({ success: true, data: stats })}\n\n`);
  return {
    status: 200,
    contentType: 'text/event-stream',
    body: frames.join(''),
  };
}

export function sseFail(message: string): RawResponse {
  return {
    status: 200,
    contentType: 'text/event-stream',
    body: `event: fail\ndata: ${JSON.stringify({ message })}\n\n`,
  };
}

export function makePageOfSamples(startId: number, count: number) {
  return Array.from({ length: count }, (_, i) => ({
    ...FLOW_SAMPLES_FIXTURE[i % FLOW_SAMPLES_FIXTURE.length]!,
    id: startId + i,
  }));
}

/**
 * Installs strict API mocks covering all 10 Flows endpoints plus the shell's
 * `/admin/api/dashboard/summary` so any unexpected GET immediately 404s.
 */
export async function installStrictFlowsMocks(
  page: Page,
  overrides: ApiHandler[] = [],
) {
  const defaults: ApiHandler[] = [
    {
      match: (u) => u.pathname === '/admin/api/dashboard/summary',
      body: DASHBOARD_SUMMARY_FIXTURE,
    },
    {
      match: (u) => u.pathname === '/admin/api/flows/stats/stream',
      raw: () => sseResult(FLOW_STATS_FIXTURE),
    },
    {
      match: (u) => u.pathname === '/admin/api/flows/stats',
      body: FLOW_STATS_FIXTURE,
    },
    {
      match: (u) => u.pathname === '/admin/api/flows',
      body: FLOW_SAMPLES_FIXTURE,
    },
    {
      match: (u) => u.pathname === '/admin/api/flows/detections',
      body: [],
    },
    {
      match: (u) => u.pathname === '/admin/api/flows/summary/status',
      body: { tiers: {} },
    },
    {
      match: (u) => u.pathname === '/admin/api/flows/reclassify/status',
      body: { phase: 'done', percent: 100 },
    },
    {
      match: (u) => u.pathname === '/admin/api/geo/lookup',
      onRequest: (req) => {
        const ips = (new URL(req.url()).searchParams.get('ips') || '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
        const out: Record<string, unknown> = {};
        for (const ip of ips) {
          if (GEO_LOOKUP_FIXTURE[ip]) out[ip] = GEO_LOOKUP_FIXTURE[ip];
        }
        return out;
      },
    },
    {
      match: (u) => u.pathname === '/admin/api/devices',
      body: DEVICES_FIXTURE,
    },
    {
      match: (u) => u.pathname === '/admin/api/sites',
      body: SITES_FIXTURE,
    },
    {
      match: (u) => u.pathname === '/admin/api/probes',
      body: PROBES_FIXTURE,
    },
  ];

  await installApiMocks(page, [...overrides, ...defaults], { strict: true });
}

export async function ensureFilterRowVisible(page: Page) {
  const width = page.viewportSize()?.width ?? 1440;
  if (width < 768) {
    const toggle = page.getByRole('button', { name: /^Filters/ });
    if ((await toggle.getAttribute('aria-expanded')) !== 'true') {
      await toggle.click();
    }
  }
}

export function createDeferred<T>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
