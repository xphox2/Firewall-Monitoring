import { describe, expect, it } from 'vitest';
import { hoursRangeLabel, syslogStatsBasis } from './syslog-stats';

const fmt = (iso: string) => `<${iso}>`;

describe('hoursRangeLabel', () => {
  it('reads whole days as days and the rest as hours', () => {
    expect(hoursRangeLabel(1)).toBe('1h');
    expect(hoursRangeLabel(12)).toBe('12h');
    expect(hoursRangeLabel(24)).toBe('1d');
    expect(hoursRangeLabel(168)).toBe('7d');
    expect(hoursRangeLabel(36)).toBe('36h');
  });
});

describe('syslogStatsBasis', () => {
  it('says "stored" when the answer is not from the ingest meter', () => {
    expect(syslogStatsBasis({}, 24, fmt)).toBe('Stored, last 1d');
    expect(syslogStatsBasis(null, 6, fmt)).toBe('Stored, last 6h');
  });

  it('says "received since" for a meter answer', () => {
    expect(syslogStatsBasis({ window_from: '2026-10-20T00:00:00Z' }, 168, fmt)).toBe(
      'Received since <2026-10-20T00:00:00Z>, whole hours',
    );
  });

  it('names the coverage start when the meter is partial', () => {
    expect(
      syslogStatsBasis(
        { window_from: '2026-10-01T00:00:00Z', partial: true, coverage_from: '2026-10-15T08:00:00Z' },
        720,
        fmt,
      ),
    ).toBe('Received since <2026-10-15T08:00:00Z> (earliest counts held), whole hours');
  });

  it('does not print an unparseable start', () => {
    expect(syslogStatsBasis({ window_from: 'nonsense' }, 24, fmt)).toBe('Received, whole hours');
  });
});
