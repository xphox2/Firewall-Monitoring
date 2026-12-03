import { describe, expect, it } from 'vitest';
import {
  isMaintenanceActive,
  isMaintenanceUpcoming,
  maintenanceStatus,
  MAINTENANCE_STATUS_LABEL,
  MAINTENANCE_STATUS_HINT,
} from './maintenance-status';

function iso(value: string): string {
  return new Date(value).toISOString();
}

// The console's configured zone. Every case below states the zone it is
// computed in: the badge mirrors the server's rule in the DISPLAY timezone,
// not in the browser's own zone.
const NY = 'America/New_York';
// East of UTC: the zone's date runs AHEAD of the UTC date, the opposite of
// New York. A rule that only holds on one side of UTC is a bug on the other.
const TOKYO = 'Asia/Tokyo';
const BERLIN = 'Europe/Berlin';

describe('isMaintenanceActive', () => {
  it('uses the absolute window for a one-off', () => {
    const window = {
      start_time: iso('2026-12-01T10:00:00Z'),
      end_time: iso('2026-12-01T12:00:00Z'),
    };
    expect(isMaintenanceActive(window, new Date('2026-12-01T11:00:00Z'), NY)).toBe(true);
    expect(isMaintenanceActive(window, new Date('2026-12-01T09:00:00Z'), NY)).toBe(false);
    expect(isMaintenanceActive(window, new Date('2026-12-01T13:00:00Z'), NY)).toBe(false);
  });

  it('repeats a daily window at its start clock time', () => {
    const window = {
      start_time: iso('2026-12-01T10:00:00Z'),
      end_time: iso('2026-12-01T12:00:00Z'),
      recurring: true,
      recur_rule: 'daily',
    };
    // 10:00 UTC is 05:00 in New York, so the window is running there.
    expect(isMaintenanceActive(window, new Date('2026-12-02T11:00:00Z'), NY)).toBe(true);
    expect(isMaintenanceActive(window, new Date('2026-12-02T13:00:00Z'), NY)).toBe(false);
  });

  it('follows the zone’s daylight saving, like the server does', () => {
    // The window starts at 10:00 in New York (15:00 UTC in January, EST).
    // It repeats at 10:00 LOCAL time, so in July it runs 10:00-12:00 EDT
    // (14:00-16:00 UTC) — an hour earlier in UTC than it was in January.
    // The server builds every occurrence from the local clock time, so the
    // badge has to do the same.
    const window = {
      start_time: iso('2026-01-15T15:00:00Z'),
      end_time: iso('2026-01-15T17:00:00Z'),
      recurring: true,
      recur_rule: 'daily',
    };
    const now = new Date('2026-07-15T14:30:00Z');
    expect(isMaintenanceActive(window, now, NY)).toBe(true);
    // A zone without daylight saving keeps the UTC clock time, so the
    // window is not running yet at 14:30 UTC.
    expect(isMaintenanceActive(window, now, 'UTC')).toBe(false);
  });

  it('keeps an overnight window active after midnight', () => {
    const window = {
      start_time: iso('2026-12-01T22:00:00Z'),
      end_time: iso('2026-12-02T02:00:00Z'),
      recurring: true,
      recur_rule: 'daily',
    };
    expect(isMaintenanceActive(window, new Date('2026-12-02T01:00:00Z'), NY)).toBe(true);
  });

  it('honours the selected weekdays of a weekly window', () => {
    const window = {
      start_time: iso('2026-12-01T10:00:00Z'),
      end_time: iso('2026-12-01T12:00:00Z'),
      recurring: true,
      recur_rule: 'weekly',
      recur_days: 'wed',
    };
    // 2026-12-02 is a Wednesday.
    expect(isMaintenanceActive(window, new Date('2026-12-02T11:00:00Z'), NY)).toBe(true);
    // 2026-12-03 is a Thursday.
    expect(isMaintenanceActive(window, new Date('2026-12-03T11:00:00Z'), NY)).toBe(false);
  });

  it('picks the weekday in the zone, east of UTC', () => {
    // 23:00 UTC on Tuesday 2026-12-01 is 08:00 on WEDNESDAY in Tokyo.
    const window = {
      start_time: iso('2026-12-01T23:00:00Z'),
      end_time: iso('2026-12-02T01:00:00Z'),
      recurring: true,
      recur_rule: 'weekly',
      recur_days: 'wed',
    };
    // A week later: Tuesday 23:30 UTC, Wednesday 08:30 in Tokyo.
    const now = new Date('2026-12-08T23:30:00Z');
    expect(isMaintenanceActive(window, now, TOKYO)).toBe(true);
    // In UTC the same instant is a Tuesday, which the rule does not name.
    expect(isMaintenanceActive(window, now, 'UTC')).toBe(false);
  });

  it('picks the weekday in the zone, west of UTC', () => {
    // 03:00 UTC on Wednesday 2026-12-02 is 22:00 on TUESDAY in New York.
    const window = {
      start_time: iso('2026-12-02T03:00:00Z'),
      end_time: iso('2026-12-02T05:00:00Z'),
      recurring: true,
      recur_rule: 'weekly',
      recur_days: 'tue',
    };
    // A week later: Wednesday 03:30 UTC, Tuesday 22:30 in New York.
    const now = new Date('2026-12-09T03:30:00Z');
    expect(isMaintenanceActive(window, now, NY)).toBe(true);
    expect(isMaintenanceActive(window, now, 'UTC')).toBe(false);
  });

  it('follows daylight saving east of UTC too', () => {
    // 10:00 in Berlin: 09:00 UTC in January (CET), 08:00 UTC in July (CEST).
    const window = {
      start_time: iso('2026-01-15T09:00:00Z'),
      end_time: iso('2026-01-15T11:00:00Z'),
      recurring: true,
      recur_rule: 'daily',
    };
    const now = new Date('2026-07-15T08:30:00Z');
    expect(isMaintenanceActive(window, now, BERLIN)).toBe(true);
    expect(isMaintenanceActive(window, now, 'UTC')).toBe(false);
    // 10:30 UTC is 12:30 in Berlin in July: the window is over there, and
    // still running on the UTC clock.
    const later = new Date('2026-07-15T10:30:00Z');
    expect(isMaintenanceActive(window, later, BERLIN)).toBe(false);
    expect(isMaintenanceActive(window, later, 'UTC')).toBe(true);
  });

  it('keeps a weekly overnight window active into the next day', () => {
    // Friday 22:00 to Saturday 02:00 in Tokyo (13:00-17:00 UTC).
    const window = {
      start_time: iso('2026-12-04T13:00:00Z'),
      end_time: iso('2026-12-04T17:00:00Z'),
      recurring: true,
      recur_rule: 'weekly',
      recur_days: 'fri',
    };
    // Saturday 01:00 in Tokyo, a week later: Friday's occurrence still runs.
    expect(isMaintenanceActive(window, new Date('2026-12-11T16:00:00Z'), TOKYO)).toBe(true);
    // Sunday 01:00 in Tokyo: Saturday is not a selected day.
    expect(isMaintenanceActive(window, new Date('2026-12-12T16:00:00Z'), TOKYO)).toBe(false);
  });

  it('repeats a monthly window on the start day and skips short months', () => {
    const window = {
      start_time: iso('2026-01-31T10:00:00Z'),
      end_time: iso('2026-01-31T12:00:00Z'),
      recurring: true,
      recur_rule: 'monthly',
    };
    expect(isMaintenanceActive(window, new Date('2026-03-31T11:00:00Z'), 'UTC')).toBe(true);
    expect(isMaintenanceActive(window, new Date('2026-03-30T11:00:00Z'), 'UTC')).toBe(false);
    // February has no 31st: the month is skipped, not moved to the 28th.
    expect(isMaintenanceActive(window, new Date('2026-02-28T11:00:00Z'), 'UTC')).toBe(false);
  });

  it('takes the monthly day from the zone, not from UTC', () => {
    // 20:00 UTC on the 14th is 05:00 on the 15th in Tokyo.
    const window = {
      start_time: iso('2026-01-14T20:00:00Z'),
      end_time: iso('2026-01-14T22:00:00Z'),
      recurring: true,
      recur_rule: 'monthly',
    };
    // March: 14th 20:30 UTC is the 15th 05:30 in Tokyo.
    expect(isMaintenanceActive(window, new Date('2026-03-14T20:30:00Z'), TOKYO)).toBe(true);
    // 15th 20:30 UTC is the 16th in Tokyo.
    expect(isMaintenanceActive(window, new Date('2026-03-15T20:30:00Z'), TOKYO)).toBe(false);
  });

  it('never runs before the series start', () => {
    const window = {
      start_time: iso('2026-12-01T10:00:00.500Z'),
      end_time: iso('2026-12-01T12:00:00.500Z'),
      recurring: true,
      recur_rule: 'daily',
    };
    // The same clock time one day earlier.
    for (const zone of [NY, TOKYO, 'UTC']) {
      expect(isMaintenanceActive(window, new Date('2026-11-30T11:00:00Z'), zone)).toBe(false);
      expect(maintenanceStatus(window, new Date('2026-11-30T11:00:00Z'), zone)).toBe('scheduled');
      // The first occurrence itself counts, sub-second start included.
      expect(isMaintenanceActive(window, new Date('2026-12-01T10:00:00.500Z'), zone)).toBe(true);
      expect(isMaintenanceActive(window, new Date('2026-12-01T11:00:00Z'), zone)).toBe(true);
    }
  });

  it('never activates a window with an unusable recurrence rule', () => {
    const window = {
      start_time: iso('2026-12-01T10:00:00Z'),
      end_time: iso('2026-12-01T12:00:00Z'),
      recurring: true,
      recur_rule: 'yearly',
    };
    expect(isMaintenanceActive(window, new Date('2026-12-02T11:00:00Z'), NY)).toBe(false);
  });
});

describe('maintenanceStatus', () => {
  const window = {
    start_time: iso('2026-12-01T10:00:00Z'),
    end_time: iso('2026-12-01T12:00:00Z'),
  };

  it('reports active, scheduled and expired', () => {
    expect(maintenanceStatus(window, new Date('2026-12-01T11:00:00Z'), NY)).toBe('active');
    expect(maintenanceStatus(window, new Date('2026-12-01T09:00:00Z'), NY)).toBe('scheduled');
    expect(maintenanceStatus(window, new Date('2026-12-01T13:00:00Z'), NY)).toBe('expired');
  });

  it('reads a started recurring window between occurrences as recurring', () => {
    const recurring = { ...window, recurring: true, recur_rule: 'daily' };
    expect(maintenanceStatus(recurring, new Date('2026-12-03T13:00:00Z'), NY)).toBe('recurring');
    // Running again on a later day: active, as the server's ActiveAt says.
    expect(maintenanceStatus(recurring, new Date('2026-12-03T11:00:00Z'), NY)).toBe('active');
  });

  it('reads a recurring window whose first occurrence is ahead as scheduled', () => {
    const recurring = { ...window, recurring: true, recur_rule: 'weekly', recur_days: 'tue' };
    expect(maintenanceStatus(recurring, new Date('2026-11-30T09:00:00Z'), NY)).toBe('scheduled');
  });

  it('reads a recurring window with an unusable rule as recurring, never active', () => {
    // The server's ActiveAt never activates it; it is still labelled by its
    // recurring flag, so the operator can find and fix it.
    const broken = { ...window, recurring: true, recur_rule: 'yearly' };
    expect(maintenanceStatus(broken, new Date('2026-12-01T11:00:00Z'), NY)).toBe('recurring');
  });

  it('counts scheduled and recurring windows as upcoming, not active or expired ones', () => {
    expect(isMaintenanceUpcoming('scheduled')).toBe(true);
    expect(isMaintenanceUpcoming('recurring')).toBe(true);
    expect(isMaintenanceUpcoming('active')).toBe(false);
    expect(isMaintenanceUpcoming('expired')).toBe(false);
  });

  it('labels every status', () => {
    expect(MAINTENANCE_STATUS_LABEL).toEqual({
      active: 'Active',
      scheduled: 'Scheduled',
      recurring: 'Recurring',
      expired: 'Expired',
    });
  });

  it('says that the server decides the suppression', () => {
    expect(MAINTENANCE_STATUS_HINT).toMatch(/server/i);
    expect(MAINTENANCE_STATUS_HINT).toMatch(/timezone/i);
  });
});
