import { describe, expect, it } from 'vitest';
import {
  DEFAULT_HEALTH_LAYOUT,
  formatAgeSeconds,
  formatUptime,
  hasHealthSnapshot,
  moduleSeverity,
  moveHealthModule,
  parseHealthLayout,
  percentSeverity,
  poolSaturation,
  probeSeverity,
  reconcileHealthLayout,
  resolveHealthStatus,
  healthRefetchInterval,
  reorderHealthModule,
  sameHealthLayout,
  serializeHealthLayout,
  serviceSeverity,
  sparklinePoints,
  trendCounts,
  type DashboardHealth,
} from './dashboard-health';

const HEALTHY: DashboardHealth = {
  platform: {
    db: { reachable: true, pool: { in_use: 2, max_open: 25, idle: 3, wait_count: 0 } },
    host: { cpu_percent: 12, mem_percent: 40, disk_percent: 30, data_disk_percent: 41 },
  },
  fleet: { total: 4, online: 4, offline: 0 },
  ingestion: { freshness_seconds: 30 },
  collectors: { online: 2, offline: 0, pending: 0, probes: [] },
  alerts: { open_total: 0, open_by_severity: {} },
  data_quality: { stale: [], noisy: [] },
  services: [
    { name: 'API', status: 'up' },
    { name: 'Poller', status: 'up' },
  ],
};

describe('hasHealthSnapshot', () => {
  it('refuses the computing sentinel, null and junk', () => {
    expect(hasHealthSnapshot({ status: 'computing' })).toBe(false);
    expect(hasHealthSnapshot(null)).toBe(false);
    expect(hasHealthSnapshot(undefined)).toBe(false);
    expect(hasHealthSnapshot('x')).toBe(false);
    expect(hasHealthSnapshot({})).toBe(false);
  });

  it('accepts a snapshot', () => {
    expect(hasHealthSnapshot(HEALTHY)).toBe(true);
  });
});

describe('severity', () => {
  it('uses 60 / 80 percent', () => {
    expect(percentSeverity(59.9)).toBe('ok');
    expect(percentSeverity(60)).toBe('warn');
    expect(percentSeverity(80)).toBe('crit');
    expect(percentSeverity(undefined)).toBeNull();
    expect(percentSeverity(Number.NaN)).toBeNull();
  });

  it('is ok across the board on a healthy snapshot', () => {
    for (const id of DEFAULT_HEALTH_LAYOUT.map((e) => e.id)) {
      expect(moduleSeverity(id, HEALTHY)).toBe('ok');
    }
  });

  it('flags a filling database volume on the platform module', () => {
    const d = { ...HEALTHY, platform: { ...HEALTHY.platform, host: { data_disk_percent: 91 } } };
    expect(moduleSeverity('platform', d)).toBe('crit');
    expect(moduleSeverity('resources', d)).toBe('crit');
  });

  it('treats a missing database block as unreachable, never as healthy', () => {
    expect(moduleSeverity('database', { fleet: {} })).toBe('crit');
    expect(
      moduleSeverity('database', {
        platform: { db: { reachable: true, pool: { in_use: 20, max_open: 25 } } },
      }),
    ).toBe('warn');
  });

  it('warns when the last poll is older than 30 minutes', () => {
    expect(moduleSeverity('ingestion', { ingestion: { freshness_seconds: 1801 } })).toBe('warn');
    expect(moduleSeverity('ingestion', { ingestion: {} })).toBe('ok');
  });

  it('rates collectors, fleet, alerts, data quality and services', () => {
    expect(moduleSeverity('collectors', { collectors: { offline: 1, pending: 3 } })).toBe('crit');
    expect(moduleSeverity('collectors', { collectors: { pending: 1 } })).toBe('warn');
    expect(moduleSeverity('fleet', { fleet: { offline: 2 } })).toBe('crit');
    expect(moduleSeverity('alerts', { alerts: { open_by_severity: { critical: 1 } } })).toBe('crit');
    expect(moduleSeverity('alerts', { alerts: { open_by_severity: { warning: 1 } } })).toBe('warn');
    expect(moduleSeverity('alerts', { alerts: { open_by_severity: null } })).toBe('ok');
    expect(
      moduleSeverity('dataquality', { data_quality: { stale: [{ id: 1, name: 'fw' }] } }),
    ).toBe('warn');
    expect(moduleSeverity('dataquality', { data_quality: { stale: null } })).toBe('ok');
    expect(moduleSeverity('services', { services: [{ name: 'Database', status: 'down' }] })).toBe(
      'crit',
    );
    expect(moduleSeverity('services', { services: null })).toBe('ok');
  });

  it('rates a service and a probe row', () => {
    expect(serviceSeverity('up')).toBe('ok');
    expect(serviceSeverity('configured')).toBe('ok');
    expect(serviceSeverity('idle')).toBe('warn');
    expect(serviceSeverity('off')).toBe('warn');
    expect(serviceSeverity('down')).toBe('crit');
    expect(probeSeverity({ status: 'online' })).toBe('ok');
    expect(probeSeverity({ status: 'offline', approval_status: 'pending' })).toBe('warn');
    expect(probeSeverity({ status: 'offline', approval_status: 'approved' })).toBe('crit');
  });
});

describe('poolSaturation', () => {
  it('shows in-use over max and warns at 80 percent', () => {
    expect(poolSaturation({ in_use: 5, max_open: 25 })).toEqual({ text: '5 / 25', severity: null });
    expect(poolSaturation({ in_use: 20, max_open: 25 })).toEqual({ text: '20 / 25', severity: 'warn' });
  });

  it('falls back to open when there is no cap, and to n/a when redacted', () => {
    expect(poolSaturation({ in_use: 3, max_open: 0, open: 4 })).toEqual({ text: '3 / 4', severity: null });
    expect(poolSaturation(undefined)).toEqual({ text: 'n/a', severity: null });
    expect(poolSaturation({})).toEqual({ text: 'n/a', severity: null });
  });
});

describe('formatting', () => {
  it('formats uptime', () => {
    expect(formatUptime(59)).toBe('0m');
    expect(formatUptime(3 * 3600 + 120)).toBe('3h 2m');
    expect(formatUptime(2 * 86400 + 5 * 3600)).toBe('2d 5h');
    expect(formatUptime(undefined)).toBe('n/a');
  });

  it('formats an age in seconds', () => {
    expect(formatAgeSeconds(45)).toBe('45s ago');
    expect(formatAgeSeconds(600)).toBe('10m ago');
    expect(formatAgeSeconds(7200)).toBe('2h ago');
    expect(formatAgeSeconds(3 * 86400)).toBe('3d ago');
    expect(formatAgeSeconds(null)).toBe('n/a');
  });

  it('reads the trend and draws a sparkline', () => {
    expect(trendCounts([{ count: 2 }, 3, {}])).toEqual([2, 3, 0]);
    expect(trendCounts(null)).toEqual([]);
    expect(sparklinePoints([1])).toBe('');
    expect(sparklinePoints([0, 4], 100, 28)).toBe('0.0,27.0 100.0,2.0');
  });
});

describe('layout', () => {
  it('defaults to every module, visible', () => {
    expect(parseHealthLayout(null)).toEqual(DEFAULT_HEALTH_LAYOUT);
    expect(parseHealthLayout({ prefs: '' })).toEqual(DEFAULT_HEALTH_LAYOUT);
    expect(parseHealthLayout({ prefs: '{not json' })).toEqual(DEFAULT_HEALTH_LAYOUT);
    expect(parseHealthLayout({ prefs: '{"modules":"x"}' })).toEqual(DEFAULT_HEALTH_LAYOUT);
  });

  it('keeps a saved order and visibility, drops junk, appends new modules', () => {
    const prefs = JSON.stringify({
      modules: [
        { id: 'services', visible: false },
        { id: 'nope', visible: true },
        { id: 'fleet' },
        { id: 'services', visible: true },
        null,
      ],
    });
    const layout = parseHealthLayout({ prefs });
    expect(layout.slice(0, 2)).toEqual([
      { id: 'services', visible: false },
      { id: 'fleet', visible: true },
    ]);
    expect(layout).toHaveLength(DEFAULT_HEALTH_LAYOUT.length);
    expect(new Set(layout.map((e) => e.id)).size).toBe(layout.length);
  });

  it('round-trips through the stored string', () => {
    const layout = reconcileHealthLayout([{ id: 'alerts', visible: false }]);
    expect(parseHealthLayout({ prefs: serializeHealthLayout(layout) })).toEqual(layout);
  });

  it('moves and reorders modules', () => {
    const base = DEFAULT_HEALTH_LAYOUT;
    expect(moveHealthModule(base, 'platform', -1)).toBe(base);
    expect(moveHealthModule(base, 'services', 1)).toBe(base);
    expect(moveHealthModule(base, 'resources', -1).map((e) => e.id).slice(0, 2)).toEqual([
      'resources',
      'platform',
    ]);
    expect(reorderHealthModule(base, 'services', 'platform')[0]!.id).toBe('services');
    expect(reorderHealthModule(base, 'platform', 'platform')).toBe(base);
  });

  it('compares layouts', () => {
    expect(sameHealthLayout(DEFAULT_HEALTH_LAYOUT, reconcileHealthLayout([]))).toBe(true);
    expect(
      sameHealthLayout(DEFAULT_HEALTH_LAYOUT, moveHealthModule(DEFAULT_HEALTH_LAYOUT, 'fleet', 1)),
    ).toBe(false);
  });
});

describe('resolveHealthStatus', () => {
  it('is loading until something answers', () => {
    expect(resolveHealthStatus({ shown: null, latest: undefined, isError: false })).toBe('loading');
  });

  it('reports the computing sentinel, and polls it faster', () => {
    const latest = { status: 'computing' };
    expect(resolveHealthStatus({ shown: null, latest, isError: false })).toBe('computing');
    expect(healthRefetchInterval(latest)).toBe(5000);
    expect(healthRefetchInterval(HEALTHY)).toBe(30000);
  });

  it('keeps a snapshot on screen through a failed poll and a later sentinel', () => {
    expect(resolveHealthStatus({ shown: HEALTHY, latest: HEALTHY, isError: true })).toBe('stale');
    expect(
      resolveHealthStatus({ shown: HEALTHY, latest: { status: 'computing' }, isError: false }),
    ).toBe('ready');
  });

  it('is an error when the first load fails or answers with no snapshot', () => {
    expect(resolveHealthStatus({ shown: null, latest: undefined, isError: true })).toBe('error');
    expect(resolveHealthStatus({ shown: null, latest: null, isError: false })).toBe('error');
    expect(resolveHealthStatus({ shown: null, latest: [], isError: false })).toBe('error');
  });
});
