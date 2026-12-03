import { describe, expect, it } from 'vitest';
import {
  bucketSeconds,
  colorWithAlpha,
  counterDeltasToBps,
  formatAxisValue,
  formatBitsPerSecond,
  formatValue,
  legendClick,
  numOrNull,
  percentRange,
  seriesKind,
  toBitsPerSecond,
  zeroAnchoredRange,
} from './chart';

describe('bucketSeconds', () => {
  it('uses the median gap and ignores a short series', () => {
    expect(bucketSeconds([0])).toBe(0);
    expect(bucketSeconds([0, 60_000, 120_000])).toBe(60);
    // One long gap must not skew the bucket size.
    expect(bucketSeconds([0, 60_000, 120_000, 3_600_000])).toBe(60);
  });
});

describe('toBitsPerSecond', () => {
  it('converts per-bucket bytes to a rate and keeps gaps', () => {
    expect(toBitsPerSecond([750, 0, null], 60)).toEqual([100, 0, null]);
  });

  it('returns nulls rather than Infinity when the span is unknown', () => {
    expect(toBitsPerSecond([100], 0)).toEqual([null]);
  });
});

describe('counterDeltasToBps', () => {
  it('diffs cumulative counters over the actual interval', () => {
    // 100 bytes in 60s = (100*8)/60 bps; the first point has no predecessor.
    const out = counterDeltasToBps([1000, 1100, 1200], [0, 60_000, 120_000]);
    expect(out[0]).toBeNull();
    expect(out[1]).toBeCloseTo(13.333, 2);
    expect(out[2]).toBeCloseTo(13.333, 2);
  });

  it('clamps a counter reset to zero instead of a negative spike', () => {
    const out = counterDeltasToBps([5000, 10], [0, 60_000]);
    expect(out[1]).toBe(0);
  });

  it('keeps gaps as null and ignores non-positive intervals', () => {
    expect(counterDeltasToBps([1, null, 3], [0, 60_000, 120_000])).toEqual([null, null, null]);
    expect(counterDeltasToBps([1, 2], [0, 0])).toEqual([null, null]);
  });
});

describe('formatters', () => {
  it('scales bit rates', () => {
    expect(formatBitsPerSecond(999)).toBe('999 bps');
    expect(formatBitsPerSecond(1500)).toBe('1.5 Kbps');
    expect(formatBitsPerSecond(2_500_000)).toBe('2.5 Mbps');
    expect(formatBitsPerSecond(10_000_000_000)).toBe('10.0 Gbps');
  });

  it('formats axis ticks per chart kind', () => {
    expect(formatAxisValue(42.4, 'percent')).toBe('42%');
    expect(formatAxisValue(1_500_000, 'bps')).toBe('2M');
    expect(formatAxisValue(1_500_000, 'bytes')).toBe('2MB');
  });

  it('formats the legend value per series kind and anchors bar ranges at zero', () => {
    expect(formatValue(null, 'percent')).toBe('—');
    expect(formatValue(12.34, 'percent')).toBe('12.3%');
    expect(formatValue(2048, 'bytes')).toBe('2KB');
    expect(seriesKind({ kind: 'bytes' }, 'bps')).toBe('bytes');
    expect(seriesKind({}, 'bps')).toBe('bps');
    expect(zeroAnchoredRange(100)).toEqual([0, 110]);
    expect(zeroAnchoredRange(0)).toEqual([0, 1]);
    expect(colorWithAlpha('#36c98a', 0.3)).toBe('rgba(54, 201, 138, 0.3)');
  });
});

describe('percentRange', () => {
  it('floors at zero and snaps the top to a round number', () => {
    expect(percentRange(0)).toEqual([0, 5]);
    expect(percentRange(3)).toEqual([0, 5]);
    expect(percentRange(12)).toEqual([0, 15]);
    expect(percentRange(40)).toEqual([0, 50]);
    expect(percentRange(70)).toEqual([0, 90]);
  });

  it('shows a full axis near saturation and with no visible series', () => {
    expect(percentRange(86)).toEqual([0, 100]);
    expect(percentRange(100)).toEqual([0, 100]);
    expect(percentRange(-Infinity)).toEqual([0, 100]);
    expect(percentRange(null)).toEqual([0, 100]);
  });

  it('does not clip a value above 100', () => {
    expect(percentRange(143)).toEqual([0, 150]);
  });
});

describe('legendClick', () => {
  it('isolates the clicked series, and a second click brings all back', () => {
    const all = [true, true, true];
    const isolated = legendClick(all, 1, false);
    expect(isolated).toEqual([false, true, false]);
    expect(legendClick(isolated, 1, false)).toEqual([true, true, true]);
    // Clicking another series while one is isolated isolates that one.
    expect(legendClick(isolated, 2, false)).toEqual([false, false, true]);
  });

  it('toggles one series with the modifier but never hides the last one', () => {
    expect(legendClick([true, true], 0, true)).toEqual([false, true]);
    expect(legendClick([false, true], 0, true)).toEqual([true, true]);
    expect(legendClick([false, true], 1, true)).toEqual([false, true]);
    expect(legendClick([true], 5, true)).toEqual([true]);
  });
});

describe('numOrNull', () => {
  it('coerces numbers and strings but not blanks', () => {
    expect(numOrNull(3)).toBe(3);
    expect(numOrNull('3.5')).toBe(3.5);
    expect(numOrNull(null)).toBeNull();
    expect(numOrNull('')).toBeNull();
    expect(numOrNull('nope')).toBeNull();
  });
});
