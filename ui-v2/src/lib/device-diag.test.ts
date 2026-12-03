import { describe, expect, it } from 'vitest';
import { DIAG_STALE_MS, diagForDevice, diagVerdict, diagVerdictText, normaliseDeviceDiag } from './device-diag';

const NOW = Date.parse('2026-12-03T12:00:00Z');

describe('normaliseDeviceDiag', () => {
  it('reads the rows and turns Go zero times into null', () => {
    const rows = normaliseDeviceDiag([
      {
        device_id: 4,
        name: 'fw-example',
        ip_address: '192.0.2.4',
        status: 'online',
        last_polled: '0001-01-01T00:00:00Z',
        probe_id: null,
        status_rows: 0,
        latest_cpu: 0,
        latest_mem: 0,
      },
    ]);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.lastPolled).toBeNull();
    expect(rows[0]!.probeId).toBeNull();
    expect(rows[0]!.latestTime).toBeNull();
    expect(diagForDevice(rows, 4)?.name).toBe('fw-example');
    expect(diagForDevice(rows, 5)).toBeNull();
  });

  it('answers [] for null (no database)', () => {
    expect(normaliseDeviceDiag(null)).toEqual([]);
  });
});

describe('diagVerdict', () => {
  const base = normaliseDeviceDiag([{ device_id: 1, status_rows: 0, probe_id: 2 }])[0]!;

  it('tells no collector from never reported', () => {
    expect(diagVerdict({ ...base, probeId: null }, NOW)).toBe('no-collector');
    expect(diagVerdict(base, NOW)).toBe('never-reported');
  });

  it('tells stale from reporting', () => {
    const old = new Date(NOW - DIAG_STALE_MS - 1000).toISOString();
    const fresh = new Date(NOW - 60_000).toISOString();
    expect(diagVerdict({ ...base, statusRows: 9, latestTime: old }, NOW)).toBe('stale');
    expect(diagVerdict({ ...base, statusRows: 9, latestTime: fresh }, NOW)).toBe('reporting');
    expect(diagVerdictText('stale')).toContain('stopped answering');
  });
});
