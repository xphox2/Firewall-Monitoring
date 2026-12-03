import { afterEach, describe, expect, it } from 'vitest';
import { deviceOptionLabel, deviceInitials } from './device-label';
import { setDisplayTimezone } from './utils';

describe('deviceOptionLabel', () => {
  afterEach(() => setDisplayTimezone('UTC'));

  it('is the plain name for an active device', () => {
    expect(deviceOptionLabel({ name: 'fw-01', retired_at: null })).toBe('fw-01');
  });

  it('names the retirement day for a retired one', () => {
    setDisplayTimezone('UTC');
    expect(deviceOptionLabel({ name: 'fw-01', retired_at: '2026-03-04T10:00:00Z' })).toBe(
      'fw-01 (retired 2026-03-04)',
    );
  });

  it('takes the day in the display timezone', () => {
    setDisplayTimezone('America/New_York');
    expect(deviceOptionLabel({ name: 'fw-01', retired_at: '2026-03-04T02:00:00Z' })).toBe(
      'fw-01 (retired 2026-03-03)',
    );
  });

  it('still says retired when the date cannot be read', () => {
    expect(deviceOptionLabel({ name: 'fw-01', retired_at: 'not a date' })).toBe('fw-01 (retired)');
  });

  it('is empty for nothing', () => {
    expect(deviceOptionLabel(null)).toBe('');
  });
});

describe('deviceInitials', () => {
  it('takes the first two characters, upper-cased', () => {
    expect(deviceInitials('fw-edge-01')).toBe('FW');
    expect(deviceInitials('  hq ')).toBe('HQ');
    expect(deviceInitials('x')).toBe('X');
    expect(deviceInitials('')).toBe('?');
    expect(deviceInitials(null)).toBe('?');
  });
});
