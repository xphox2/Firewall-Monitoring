import { describe, expect, it } from 'vitest';
import {
  availabilityTone,
  formatAvailability,
  interfaceErrorNames,
  interfaceErrorsQuery,
  interfaceErrorsRose,
  interfaceHistoryTotals,
  normaliseInterfaceErrors,
  normaliseInterfaceHistory,
  normaliseProcessHistory,
  normaliseSecurityHistory,
  normaliseUptime,
  processHistoryQuery,
  securityHistorySeries,
  uptimeHistorySeries,
  uptimeResetScope,
} from './device-history';

describe('normaliseUptime', () => {
  const wire = {
    device_id: 7,
    stats: {
      uptime_percent: 99.95,
      total_downtime_seconds: 120,
      downtime_events: 1,
      current_uptime: 360000,
      start_time: '2026-12-01T00:00:00Z',
      observed_seconds: 86400,
      sample_count: 1440,
    },
    five_nines: '0.00 seconds of downtime budget remaining',
    history: [
      { id: 1, timestamp: '2026-12-01T01:00:00Z', uptime_percent: 100, total_downtime_seconds: 0, downtime_events: 0 },
      { id: 2, timestamp: '2026-12-02T01:00:00Z', uptime_percent: 99.95, total_downtime_seconds: 120, downtime_events: 1 },
    ],
  };

  it('reads the stats and sorts the history newest first', () => {
    const u = normaliseUptime(wire);
    expect(u.hasData).toBe(true);
    expect(u.stats.uptimePercent).toBe(99.95);
    expect(u.stats.observedSince).toBe('2026-12-01T00:00:00Z');
    expect(u.history.map((h) => h.id)).toEqual([2, 1]);
    expect(u.fiveNines).toContain('budget');
    // No history_total on the wire: the returned page is the floor.
    expect(u.historyTotal).toBe(2);
  });

  it('reads history_total, the count a reset deletes, beyond the charted page', () => {
    expect(normaliseUptime({ ...wire, history_total: 2400 }).historyTotal).toBe(2400);
    // A total below the page it came with is not believable.
    expect(normaliseUptime({ ...wire, history_total: 1 }).historyTotal).toBe(2);
  });

  it('treats the zero state as no data, never 0% available', () => {
    const u = normaliseUptime({
      stats: { uptime_percent: 0, sample_count: 0, observed_seconds: 0, start_time: '0001-01-01T00:00:00Z' },
      history: null,
    });
    expect(u.hasData).toBe(false);
    expect(u.stats.observedSince).toBeNull();
    expect(u.history).toEqual([]);
    expect(formatAvailability(u.stats.uptimePercent, u.hasData)).toBe('—');
    expect(availabilityTone(0, false)).toBe('muted');
  });

  it('survives a non-object answer', () => {
    expect(normaliseUptime([]).hasData).toBe(false);
    expect(normaliseUptime(null).history).toEqual([]);
  });

  it('draws the history oldest first', () => {
    const chart = uptimeHistorySeries(normaliseUptime(wire).history);
    expect(chart.timestamps).toEqual([Date.parse('2026-12-01T01:00:00Z'), Date.parse('2026-12-02T01:00:00Z')]);
    expect(chart.series[0]!.values).toEqual([100, 99.95]);
  });

  it('states the full count a reset deletes, not only the charted page', () => {
    expect(uptimeResetScope(2400, 100)).toBe(
      'This deletes all 2,400 stored availability snapshots of this device (the newest 100 are charted).',
    );
    expect(uptimeResetScope(1, 1)).toBe('This deletes the one stored availability snapshot of this device.');
    expect(uptimeResetScope(40, 40)).toBe('This deletes all 40 stored availability snapshots of this device.');
  });

  it('colours the nines', () => {
    expect(availabilityTone(99.99, true)).toBe('ok');
    expect(availabilityTone(99.5, true)).toBe('warn');
    expect(availabilityTone(97, true)).toBe('crit');
    expect(formatAvailability(99.9876, true)).toBe('99.988%');
  });
});

describe('normaliseProcessHistory', () => {
  it('normalises null lists and orders snapshots newest first, processes busiest first', () => {
    const snaps = normaliseProcessHistory({
      process_stats: [
        { id: 1, timestamp: '2026-12-01T00:00:00Z', processes: null },
        {
          id: 2,
          timestamp: '2026-12-02T00:00:00Z',
          processes: [
            { name: 'httpsd', pid: 10, cpu: 1.5, mem: 2, command: '' },
            { name: 'ipsengine', pid: 20, cpu: 40, mem: 9.5, command: '/bin/ipsengine' },
          ],
        },
      ],
    });
    expect(snaps.map((s) => s.id)).toEqual([2, 1]);
    expect(snaps[0]!.processes.map((p) => p.name)).toEqual(['ipsengine', 'httpsd']);
    expect(snaps[1]!.processes).toEqual([]);
  });

  it('answers [] for a null list or a wrong shape', () => {
    expect(normaliseProcessHistory({ process_stats: null })).toEqual([]);
    expect(normaliseProcessHistory([])).toEqual([]);
  });

  it('pages back from just before the oldest snapshot shown', () => {
    expect(processHistoryQuery(null)).toBe('limit=100');
    const q = new URLSearchParams(processHistoryQuery('2026-12-02T00:00:00Z'));
    expect(q.get('to')).toBe('2026-12-01T23:59:59.999Z');
    expect(q.get('limit')).toBe('100');
  });
});

describe('normaliseInterfaceErrors', () => {
  const wire = {
    interface_errors: [
      { id: 3, timestamp: '2026-12-01T00:10:00Z', interface: 'port1', in_errors: 15, in_discards: 2, out_errors: 0, out_discards: 1 },
      { id: 2, timestamp: '2026-12-01T00:05:00Z', interface: 'port2', in_errors: 0, in_discards: 0, out_errors: 0, out_discards: 0 },
      { id: 1, timestamp: '2026-12-01T00:00:00Z', interface: 'port1', in_errors: 10, in_discards: 5, out_errors: 0, out_discards: 1 },
    ],
  };

  it('computes the rise per interface, newest first', () => {
    const rows = normaliseInterfaceErrors(wire);
    expect(rows.map((r) => r.id)).toEqual([3, 2, 1]);
    // port1 rose by 5 errors; its discards went backwards (a reset) → null.
    expect(rows[0]!.delta).toEqual({ inErrors: 5, inDiscards: null, outErrors: 0, outDiscards: 0 });
    // The oldest sample of each interface has no predecessor.
    expect(rows[1]!.delta.inErrors).toBeNull();
    expect(rows[2]!.delta.inErrors).toBeNull();
    expect(interfaceErrorsRose(rows[0]!)).toBe(true);
    expect(interfaceErrorsRose(rows[1]!)).toBe(false);
  });

  it('answers [] for a null list', () => {
    expect(normaliseInterfaceErrors({ interface_errors: null })).toEqual([]);
  });

  it('offers every interface name once, naturally sorted', () => {
    const rows = normaliseInterfaceErrors(wire);
    expect(interfaceErrorNames(rows, ['port10', 'port2', ''])).toEqual(['port1', 'port2', 'port10']);
  });

  it('builds the query', () => {
    expect(interfaceErrorsQuery('')).toBe('limit=500');
    expect(new URLSearchParams(interfaceErrorsQuery('wan 1')).get('interface')).toBe('wan 1');
  });
});

describe('security history', () => {
  it('charts the rise of the cumulative counters, not the counters', () => {
    const samples = normaliseSecurityHistory({
      latest: null,
      history: [
        { timestamp: '2026-12-01T00:01:00Z', ips_detected: 15, wf_http_blocked: 1, wf_https_blocked: 2, wf_url_blocked: 0 },
        { timestamp: '2026-12-01T00:00:00Z', ips_detected: 10, wf_http_blocked: 0, wf_https_blocked: 0, wf_url_blocked: 0 },
        { timestamp: '2026-12-01T00:02:00Z', ips_detected: 3 },
      ],
    });
    expect(samples.map((s) => s.ipsDetected)).toEqual([10, 15, 3]);
    const chart = securityHistorySeries(samples);
    const ips = chart.series.find((s) => s.label === 'IPS detected')!;
    // The first sample has no predecessor; a reboot clamps to 0.
    expect(ips.values).toEqual([null, 5, 0]);
    const web = chart.series.find((s) => s.label === 'Web filter blocked')!;
    expect(web.values).toEqual([null, 3, 0]);
  });

  it('answers [] for a null history', () => {
    expect(normaliseSecurityHistory({ history: null })).toEqual([]);
    expect(securityHistorySeries([]).timestamps).toEqual([]);
  });
});

describe('normaliseInterfaceHistory', () => {
  it('marks status changes and discard rises, newest first', () => {
    const samples = normaliseInterfaceHistory([
      { id: 1, timestamp: '2026-12-01T00:00:00Z', status: 'up', admin_status: 'up', in_discards: 100, out_discards: 4 },
      { id: 2, timestamp: '2026-12-01T00:01:00Z', status: 'down', admin_status: 'up', in_discards: 130, out_discards: 4 },
      { id: 3, timestamp: '2026-12-01T00:02:00Z', status: 'down', admin_status: 'up', in_discards: 5, out_discards: 6 },
    ]);
    expect(samples.map((s) => s.id)).toEqual([3, 2, 1]);
    expect(samples[1]!.statusChanged).toBe(true);
    expect(samples[0]!.statusChanged).toBe(false);
    expect(samples[1]!.delta.inDiscards).toBe(30);
    expect(samples[0]!.delta.inDiscards).toBeNull();
    expect(samples[2]!.delta.inDiscards).toBeNull();
    expect(interfaceHistoryTotals(samples)).toEqual({
      inDiscards: 30,
      outDiscards: 2,
      inErrors: 0,
      outErrors: 0,
      statusChanges: 1,
    });
  });

  it('answers [] for null', () => {
    expect(normaliseInterfaceHistory(null)).toEqual([]);
  });
});
