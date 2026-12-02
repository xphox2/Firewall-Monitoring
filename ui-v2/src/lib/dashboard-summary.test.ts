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
