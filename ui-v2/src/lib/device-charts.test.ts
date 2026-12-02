import { describe, expect, it } from 'vitest';
import {
  MIN_ZOOM_SPAN_MS,
  bandwidthSeries,
  chartWindowQuery,
  counterDeltas,
  interfaceBandwidth,
  tunnelBandwidth,
  zoomFromSelection,
} from './device-charts';

describe('chartWindowQuery', () => {
  it('sends the range preset when there is no zoom', () => {
    expect(chartWindowQuery('24h', null)).toBe('range=24h');
  });

  it('sends the zoom window as whole epoch milliseconds', () => {
    expect(chartWindowQuery('24h', { from: 1000.7, to: 5000.2 })).toBe('from=1000&to=5000');
  });

  it('falls back to the range for a window that is not one', () => {
    expect(chartWindowQuery('7d', { from: 5000, to: 5000 })).toBe('range=7d');
    expect(chartWindowQuery('7d', { from: 0, to: 5000 })).toBe('range=7d');
  });
});

describe('zoomFromSelection', () => {
  const hour = 3_600_000;
  const timestamps = [0, 1, 2, 3, 4].map((i) => 1_000_000_000_000 + i * hour);
  const later = timestamps[4]! + hour;

  it('maps the two ends of the drag onto the first and last bucket', () => {
    expect(zoomFromSelection(timestamps, 0.25, 0.75, later)).toEqual({
      from: timestamps[1],
      to: timestamps[3],
    });
  });

  it('accepts a drag made right to left', () => {
    expect(zoomFromSelection(timestamps, 0.75, 0.25, later)).toEqual(
      zoomFromSelection(timestamps, 0.25, 0.75, later),
    );
  });

  it('clamps a drag that left the plot', () => {
    expect(zoomFromSelection(timestamps, -0.5, 1.5, later)).toEqual({
      from: timestamps[0],
      to: timestamps[4],
    });
  });

  it('never ends in the future: the server refuses such a window', () => {
    const now = timestamps[2]!;
    expect(zoomFromSelection(timestamps, 0, 1, now)?.to).toBe(now);
  });

  it('is null for a selection too short to be a zoom', () => {
    const tiny = (MIN_ZOOM_SPAN_MS / 2) / (4 * hour);
    expect(zoomFromSelection(timestamps, 0.5, 0.5 + tiny, later)).toBeNull();
  });

  it('is null when the chart has fewer than two buckets', () => {
    expect(zoomFromSelection([], 0, 1)).toBeNull();
    expect(zoomFromSelection([1000], 0, 1)).toBeNull();
  });
});

describe('counterDeltas', () => {
  it('turns cumulative counters into the bytes of each bucket', () => {
    expect(counterDeltas([100, 150, 400])).toEqual([null, 50, 250]);
  });

  it('clamps a counter that went backwards (a reboot or a wrap)', () => {
    expect(counterDeltas([500, 20, 70])).toEqual([null, 0, 50]);
  });

  it('has no value next to a gap', () => {
    expect(counterDeltas([100, null, 300])).toEqual([null, null, null]);
  });
});

describe('interfaceBandwidth', () => {
  it('derives the rate and the bytes from cumulative counters', () => {
    const rows = [
      { bucket_ms: 0, in_bytes: 0, out_bytes: 0 },
      { bucket_ms: 10_000, in_bytes: 1000, out_bytes: 500 },
    ];
    const data = interfaceBandwidth(rows);
    expect(data.timestamps).toEqual([0, 10_000]);
    expect(data.inBytes).toEqual([null, 1000]);
    // 1000 bytes in 10 s = 800 bit/s.
    expect(data.inRate).toEqual([null, 800]);
    expect(data.outRate).toEqual([null, 400]);
  });
});

describe('tunnelBandwidth', () => {
  it('reads the rows as per-bucket bytes, not as counters', () => {
    const rows = [
      { bucket_ms: 0, in_bytes: 1000, out_bytes: 0 },
      { bucket_ms: 10_000, in_bytes: 2000, out_bytes: 500 },
    ];
    const data = tunnelBandwidth(rows);
    expect(data.inBytes).toEqual([1000, 2000]);
    expect(data.inRate).toEqual([800, 1600]);
    expect(data.outRate).toEqual([0, 400]);
  });

  it('survives an empty answer', () => {
    expect(tunnelBandwidth([]).timestamps).toEqual([]);
  });
});

describe('bandwidthSeries', () => {
  const data = {
    timestamps: [0, 10_000],
    inRate: [null, 800],
    outRate: [null, 400],
    inBytes: [null, 1000],
    outBytes: [null, 500],
  };

  it('draws the rate as lines in the Throughput view', () => {
    const got = bandwidthSeries(data, 'rate');
    expect(got.kind).toBe('bps');
    expect(got.series.map((s) => s.draw ?? 'line')).toEqual(['line', 'line']);
    expect(got.series[0]!.values).toBe(data.inRate);
  });

  it('draws the bytes per bucket as bars in the Transfer view', () => {
    const got = bandwidthSeries(data, 'total');
    expect(got.kind).toBe('bytes');
    expect(got.series.map((s) => s.draw)).toEqual(['bars', 'bars']);
    expect(got.series[1]!.values).toBe(data.outBytes);
  });

  it('puts the bytes on their own scale in the Combined view', () => {
    const got = bandwidthSeries(data, 'mix');
    expect(got.kind).toBe('bps');
    expect(got.series).toHaveLength(4);
    const bars = got.series.filter((s) => s.draw === 'bars');
    expect(bars).toHaveLength(2);
    for (const bar of bars) {
      expect(bar.kind).toBe('bytes');
      expect(bar.scale).toBe('bytes');
    }
    // The chart keys its legend by label: every series needs its own.
    expect(new Set(got.series.map((s) => s.label)).size).toBe(4);
  });
});
