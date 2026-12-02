import { describe, expect, it } from 'vitest';
import {
  fleetCaption,
  hasSnapshot,
  isComputingSnapshot,
  resolveSummaryStatus,
  summaryRefetchInterval,
  summaryVitals,
} from './dashboard-summary';

const SNAPSHOT = {
  generated_at: '2026-12-01T10:00:00Z',
  device_counts: { total: 4, online: 3, offline: 1 },
  devices: [],
  probe_count_active: 2,
  probe_count_pending: 1,
  probe_count_stale: 0,
  syslog_24h: 1200,
  trap_24h: 7,
};

describe('the dashboard summary', () => {
  it('recognises the computing sentinel', () => {
    // The server publishes the snapshot from a background hub. Until the
    // first one exists it answers {"status":"computing"} - a TRUTHY object
    // with none of the fields, which every reader would default to zero.
    expect(isComputingSnapshot({ status: 'computing' })).toBe(true);
    expect(isComputingSnapshot(SNAPSHOT)).toBe(false);
    expect(isComputingSnapshot(null)).toBe(false);
    expect(isComputingSnapshot(undefined)).toBe(false);
  });

  it('knows a real snapshot from the sentinel', () => {
    expect(hasSnapshot(SNAPSHOT)).toBe(true);
    expect(hasSnapshot({ status: 'computing' })).toBe(false);
    expect(hasSnapshot({})).toBe(false);
    expect(hasSnapshot(null)).toBe(false);
  });

  it('reads the counts out of a real snapshot', () => {
    expect(summaryVitals(SNAPSHOT)).toEqual({
      online: 3,
      total: 4,
      offline: 1,
      probesActive: 2,
      probesPending: 1,
      probesStale: 0,
      syslog24h: 1200,
      traps24h: 7,
    });
  });

  it('has NO counts when there is no snapshot', () => {
    // Null is the honest answer for the computing sentinel: the numbers are
    // not zero, they are unknown.
    expect(summaryVitals({ status: 'computing' })).toBeNull();
    expect(summaryVitals(null)).toBeNull();
  });

  it('never claims a healthy fleet without a snapshot', () => {
    expect(fleetCaption(summaryVitals({ status: 'computing' }))).toBeNull();
    expect(fleetCaption(null)).toBeNull();
    expect(fleetCaption(summaryVitals(SNAPSHOT))).toBe('1 offline');
    expect(
      fleetCaption(summaryVitals({ ...SNAPSHOT, device_counts: { total: 4, online: 4, offline: 0 } })),
    ).toBe('All monitored firewalls reachable');
    expect(
      fleetCaption(summaryVitals({ ...SNAPSHOT, device_counts: { total: 0, online: 0, offline: 0 } })),
    ).toBe('No firewalls monitored');
  });

  it('resolves the state the UI has to show', () => {
    // The first load is in flight.
    expect(resolveSummaryStatus({ isLoading: true, isError: false, data: undefined })).toBe(
      'loading',
    );
    // The server has no snapshot yet and is building one.
    expect(
      resolveSummaryStatus({ isLoading: false, isError: false, data: { status: 'computing' } }),
    ).toBe('computing');
    // The first load failed and there is nothing on screen.
    expect(resolveSummaryStatus({ isLoading: false, isError: true, data: undefined })).toBe('error');
    // A real snapshot is on screen.
    expect(resolveSummaryStatus({ isLoading: false, isError: false, data: SNAPSHOT })).toBe('ready');
    // A later poll failed but the earlier data is still there: stale, not lost.
    expect(resolveSummaryStatus({ isLoading: false, isError: true, data: SNAPSHOT })).toBe('stale');
    // The server said "computing" and a later poll failed: the snapshot has
    // still not been published, so "computing" is still the truth.
    expect(
      resolveSummaryStatus({
        isLoading: false,
        isError: true,
        data: { status: 'computing' },
      }),
    ).toBe('computing');
    // A 200 without a snapshot (the server answers null when it has no
    // snapshot hub) is never "ready".
    expect(resolveSummaryStatus({ isLoading: false, isError: false, data: null })).toBe('error');
    expect(resolveSummaryStatus({ isLoading: false, isError: false, data: {} })).toBe('error');
    // A paused first fetch: not loading, not failed, nothing answered yet.
    expect(resolveSummaryStatus({ isLoading: false, isError: false, data: undefined })).toBe(
      'loading',
    );
  });

  it('polls faster while the server is still computing', () => {
    expect(summaryRefetchInterval({ status: 'computing' })).toBe(5_000);
    expect(summaryRefetchInterval(SNAPSHOT)).toBe(30_000);
    expect(summaryRefetchInterval(undefined)).toBe(30_000);
  });
});

describe('the fleet verdict', () => {
  const vitals = {
    online: 4,
    total: 4,
    offline: 0,
    probesActive: 2,
    probesPending: 0,
    probesStale: 0,
    syslog24h: 0,
    traps24h: 0,
  };

  it('has no verdict without a snapshot', async () => {
    const { fleetVerdict, collectorCaption } = await import('./dashboard-summary');
    expect(fleetVerdict(null)).toBeNull();
    expect(collectorCaption(null)).toBeNull();
  });

  it('ranks offline firewalls, then stale collectors, then pending ones', async () => {
    const { fleetVerdict } = await import('./dashboard-summary');
    expect(fleetVerdict(vitals)).toMatchObject({ severity: 'ok', label: 'NOMINAL' });
    expect(fleetVerdict({ ...vitals, probesPending: 3 })).toMatchObject({
      severity: 'warn',
      label: '3 PENDING',
    });
    expect(fleetVerdict({ ...vitals, probesStale: 1, probesPending: 3 })).toMatchObject({
      severity: 'crit',
      label: '1 PROBE DOWN',
    });
    expect(fleetVerdict({ ...vitals, probesStale: 2 })!.label).toBe('2 PROBES DOWN');
    expect(fleetVerdict({ ...vitals, offline: 2, probesStale: 1 })).toMatchObject({
      severity: 'crit',
      label: '2 DOWN',
    });
  });

  it('never calls a partial snapshot nominal, but lets a real outage win', async () => {
    const { fleetVerdict } = await import('./dashboard-summary');
    expect(fleetVerdict(vitals, true)).toMatchObject({ severity: 'warn', label: 'PARTIAL DATA' });
    expect(fleetVerdict({ ...vitals, offline: 1 }, true)!.label).toBe('1 DOWN');
  });

  it('does not call the collectors healthy while one is offline', async () => {
    const { collectorCaption } = await import('./dashboard-summary');
    expect(collectorCaption(vitals)).toEqual({ text: 'Every collector is reporting', severity: 'ok' });
    expect(collectorCaption({ ...vitals, probesStale: 1, probesPending: 2 })).toEqual({
      text: '1 offline · 2 awaiting approval',
      severity: 'crit',
    });
    expect(collectorCaption({ ...vitals, probesPending: 2 })!.severity).toBe('warn');
    expect(collectorCaption({ ...vitals, probesActive: 0 })!.text).toBe('No collectors registered');
  });
});
