import { describe, expect, it } from 'vitest';
import {
  activityLabel,
  actionTone,
  eventBytesInOutSeries,
  secColumnsForClass,
  secDayCountSeries,
} from './events';

describe('secDayCountSeries', () => {
  it('parses the day as UTC midnight', () => {
    const out = secDayCountSeries([{ day: '2026-10-26', count: 7 }]);
    expect(out.timestamps).toHaveLength(1);
    // Milliseconds: the chart converts to seconds itself.
    expect(out.timestamps[0]).toBe(Date.parse('2026-10-26T00:00:00Z'));
    expect(out.values).toEqual([7]);
  });

  it('sorts the points oldest-first', () => {
    const out = secDayCountSeries([
      { day: '2026-10-27', count: 2 },
      { day: '2026-10-25', count: 1 },
      { day: '2026-10-26', count: 3 },
    ]);
    expect(out.values).toEqual([1, 3, 2]);
  });

  it('skips a row with an unparseable day', () => {
    const out = secDayCountSeries([
      { day: 'not-a-day', count: 1 },
      { day: '2026-10-26', count: 5 },
    ]);
    expect(out.timestamps).toHaveLength(1);
    expect(out.values).toEqual([5]);
  });

  it('handles no rows', () => {
    expect(secDayCountSeries(undefined)).toEqual({ timestamps: [], values: [] });
  });
});

describe('eventBytesInOutSeries', () => {
  it('keeps the two directions apart, in bytes, oldest first', () => {
    const out = eventBytesInOutSeries([
      { day: '2026-10-27', bytes_in: 30, bytes_out: 3 },
      { day: '2026-10-26', bytes_in: 10, bytes_out: 1 },
    ]);
    expect(out.bytesIn).toEqual([10, 30]);
    expect(out.bytesOut).toEqual([1, 3]);
    expect(out.timestamps).toHaveLength(2);
  });

  it('handles no rows and skips an unparseable bucket', () => {
    expect(eventBytesInOutSeries(undefined)).toEqual({ timestamps: [], bytesIn: [], bytesOut: [] });
    expect(eventBytesInOutSeries([{ day: 'nope', bytes_in: 1 }]).timestamps).toEqual([]);
  });
});

describe('actionTone', () => {
  it('paints only an allow as an allow', () => {
    expect(actionTone(1)).toBe('allow');
    expect(actionTone(2)).toBe('deny');
    expect(actionTone(3)).toBe('reject');
    expect(actionTone(4)).toBe('timeout');
    expect(actionTone(99)).toBe('neutral');
    expect(actionTone(0)).toBe('neutral');
    expect(actionTone(null)).toBe('neutral');
  });
});

describe('secColumnsForClass', () => {
  it('shows the fields the class carries', () => {
    expect(secColumnsForClass('2004').map(([key]) => key)).toEqual([
      'sig_name',
      'threat_cat',
      'file_hash',
    ]);
    expect(secColumnsForClass(5001).map(([key]) => key)).toEqual([
      'wan_name',
      'metric_name',
      'metric_value',
    ]);
  });

  it('falls back to the generic set with no class or an unknown one', () => {
    const generic = ['activity', 'action', 'message'];
    expect(secColumnsForClass('').map(([key]) => key)).toEqual(generic);
    expect(secColumnsForClass('4001').map(([key]) => key)).toEqual(generic);
    expect(secColumnsForClass(undefined).map(([key]) => key)).toEqual(generic);
  });
});

describe('activityLabel', () => {
  it('renders the model\'s unknown activity (0) as Unknown, not "0"', () => {
    expect(activityLabel(0)).toBe('Unknown');
  });

  it('keeps a dash for a missing activity and the number for an unmapped one', () => {
    expect(activityLabel(null)).toBe('—');
    expect(activityLabel(9999)).toBe('9999');
    expect(activityLabel(40)).toBe('Tunnel up');
  });
});
