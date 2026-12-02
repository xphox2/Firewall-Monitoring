/**
 * The formatters follow the SERVER's display timezone.
 *
 * The classic console wrote the zone into `localStorage` and read it back on
 * every format, so a browser that last ran the classic console kept THAT
 * zone until an admin opened System -> Display. The V2 console reads the
 * server's answer instead and must never let the stored value win.
 *
 * These are the formatters' own tests: the pure helpers live in
 * display-timezone.ts, this file pins the behaviour they protect.
 */

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { formatDate, formatDateTime, setDisplayTimezone } from './utils';

const INSTANT = '2026-12-01T10:00:00Z';
const NEW_YORK = 'Dec 01, 2026, 05:00:00';
const TOKYO = 'Dec 01, 2026, 19:00:00';

const stored: Record<string, string> = {};

/**
 * A localStorage stub that holds a STALE zone - exactly what a browser that
 * last ran the classic console carries around.
 */
function installStaleStorage(zone: string) {
  stored.display_timezone = zone;
  (globalThis as unknown as { localStorage: unknown }).localStorage = {
    getItem: (key: string) => (key in stored ? stored[key] : null),
    setItem: (key: string, value: string) => {
      stored[key] = value;
    },
    removeItem: (key: string) => {
      delete stored[key];
    },
  };
}

describe('the timestamp formatters', () => {
  beforeEach(() => {
    installStaleStorage('Asia/Tokyo');
  });

  afterEach(() => {
    delete (globalThis as unknown as { localStorage?: unknown }).localStorage;
    // Put the shared in-memory zone back to the server default so the next
    // test in this file starts from a known state.
    setDisplayTimezone('America/New_York');
  });

  it('ignores a stale zone left in localStorage by the classic console', () => {
    // The stored value says Tokyo. The console has not been told a zone by
    // the server yet, so it uses the server's own default - never the
    // stored one.
    expect(formatDateTime(INSTANT)).toBe(NEW_YORK);
  });

  it('follows the zone the server answered with', () => {
    setDisplayTimezone('Asia/Tokyo');
    expect(formatDateTime(INSTANT)).toBe(TOKYO);
  });

  it('writes the zone back so the classic console stays in step', () => {
    setDisplayTimezone('Asia/Tokyo');
    expect(stored.display_timezone).toBe('Asia/Tokyo');
  });

  it('formats the date-only variant in the same zone', () => {
    setDisplayTimezone('Asia/Tokyo');
    // 2026-12-01 19:00 in Tokyo is still the 1st, so the date-only variant
    // must not slip back to the default zone.
    expect(formatDate('2026-12-01T23:30:00Z')).toBe('Dec 02, 2026');
    setDisplayTimezone('America/New_York');
    expect(formatDate('2026-12-01T23:30:00Z')).toBe('Dec 01, 2026');
  });
});
