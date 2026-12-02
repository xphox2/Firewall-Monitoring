import { describe, expect, it } from 'vitest';
import {
  DEFAULT_DISPLAY_TIMEZONE,
  DISPLAY_SETTINGS_QUERY_KEY,
  DISPLAY_TIMEZONE_STORAGE_KEY,
  isSupportedTimezone,
  normalizeTimezone,
  readDisplayTimezone,
  resolveDisplayTimezone,
} from './display-timezone';

describe('the display timezone', () => {
  it('reads the zone out of the display-settings payload', () => {
    expect(readDisplayTimezone({ display_timezone: 'Europe/Berlin' })).toBe('Europe/Berlin');
    expect(readDisplayTimezone({ display_timezone: '  UTC  ' })).toBe('UTC');
  });

  it('falls back to nothing when the payload carries no usable zone', () => {
    // A missing field, a blank value, a non-string and a non-object all
    // mean "the server did not tell us" - the caller keeps what it had.
    expect(readDisplayTimezone({})).toBeNull();
    expect(readDisplayTimezone({ display_timezone: '' })).toBeNull();
    expect(readDisplayTimezone({ display_timezone: 42 })).toBeNull();
    expect(readDisplayTimezone(null)).toBeNull();
    expect(readDisplayTimezone('America/New_York')).toBeNull();
    expect(readDisplayTimezone(undefined)).toBeNull();
  });

  it('refuses a zone the runtime cannot format in', () => {
    // A misconfigured setting must not throw on every timestamp in the
    // console; it falls back to the browser's own zone.
    expect(readDisplayTimezone({ display_timezone: 'Not/AZone' })).toBeNull();
    expect(isSupportedTimezone('Not/AZone')).toBe(false);
    expect(isSupportedTimezone('America/New_York')).toBe(true);
  });

  it('accepts "local" as the browser zone', () => {
    expect(readDisplayTimezone({ display_timezone: 'local' })).toBe('local');
  });

  it('normalizes a value to a trimmed string or null', () => {
    expect(normalizeTimezone('  UTC ')).toBe('UTC');
    expect(normalizeTimezone('   ')).toBeNull();
    expect(normalizeTimezone(undefined)).toBeNull();
    expect(normalizeTimezone(7)).toBeNull();
  });

  it('resolves an unusable value to the server default, not the browser zone', () => {
    // The console renders every timestamp in the CONFIGURED zone, and the
    // server's own "nothing configured" value is America/New_York.
    expect(resolveDisplayTimezone('Europe/Berlin')).toBe('Europe/Berlin');
    expect(resolveDisplayTimezone('  UTC  ')).toBe('UTC');
    expect(resolveDisplayTimezone('local')).toBe('local');
    expect(resolveDisplayTimezone('')).toBe(DEFAULT_DISPLAY_TIMEZONE);
    expect(resolveDisplayTimezone(undefined)).toBe(DEFAULT_DISPLAY_TIMEZONE);
    expect(resolveDisplayTimezone(null)).toBe(DEFAULT_DISPLAY_TIMEZONE);
    expect(resolveDisplayTimezone('Not/AZone')).toBe(DEFAULT_DISPLAY_TIMEZONE);
  });

  it('pins the server default and the storage keys', () => {
    // The classic console reads the SAME localStorage key, so the shell
    // keeps writing it - but it never reads it (a stale value left by the
    // classic console must not win over the server's).
    expect(DISPLAY_TIMEZONE_STORAGE_KEY).toBe('display_timezone');
    expect(DEFAULT_DISPLAY_TIMEZONE).toBe('America/New_York');
    expect(DISPLAY_SETTINGS_QUERY_KEY).toEqual(['display-settings', 'timezone']);
  });
});
