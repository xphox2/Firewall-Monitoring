/**
 * The per-window status of a maintenance window.
 *
 * The server is authoritative for suppression (models.MaintenanceWindow.ActiveAt),
 * but the table's badge is display only — this mirrors the server's rule so
 * the badge never disagrees with what actually suppresses.
 *
 * THE CLOCK BASIS
 *
 * The server evaluates a recurring window in the zone of the clock it is
 * handed: `ActiveAt` takes `now.Location()` (internal/models/maintenance.go)
 * and builds every occurrence at the series start's wall-clock time in that
 * zone. Its callers pass `time.Now()`, so that zone is the server PROCESS's
 * own (its TZ environment) — which is not the display-timezone setting and
 * which the console cannot see. The badge is therefore computed in the zone
 * the console does know, the configured display timezone (the zone the
 * window's times are shown and entered in), and its tooltip says that the
 * server decides suppression. The two agree whenever the process zone and
 * the display timezone share their daylight-saving rule and the window's
 * weekday; where they do not, the badge can be off around a clock change or
 * a date boundary.
 *
 * The one-off case needs no zone at all: it compares absolute instants.
 */

import { parseRecurDays } from '@/lib/maintenance';
import { getDisplayTimezone } from '@/lib/utils';

export type MaintenanceStatus = 'active' | 'scheduled' | 'recurring' | 'expired';

export interface MaintenanceWindowLike {
  start_time: string;
  end_time: string;
  recurring?: boolean;
  recur_rule?: string;
  recur_days?: string;
}

const DAY_INDEX: Record<string, number> = {
  sun: 0,
  mon: 1,
  tue: 2,
  wed: 3,
  thu: 4,
  fri: 5,
  sat: 6,
};

/** The server's ParseRecurDays: the stored weekday names as 0=Sunday. */
function recurDaySet(raw?: string): Set<number> {
  const out = new Set<number>();
  for (const day of parseRecurDays(raw)) {
    const index = DAY_INDEX[day];
    if (index !== undefined) out.add(index);
  }
  return out;
}

/** The wall-clock parts of an instant, in a zone. */
interface WallClock {
  year: number;
  /** 1-12. */
  month: number;
  day: number;
  hour: number;
  minute: number;
  second: number;
}

const formatterCache = new Map<string, Intl.DateTimeFormat>();

function zoneFormatter(timeZone: string): Intl.DateTimeFormat {
  let formatter = formatterCache.get(timeZone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat('en-US', {
      timeZone,
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
    });
    formatterCache.set(timeZone, formatter);
  }
  return formatter;
}

/** Whether a zone name is the browser's own zone ("local"). */
function isLocalZone(timeZone: string): boolean {
  return !timeZone || timeZone === 'local';
}

/** The wall-clock parts of an instant, in the given zone. */
function wallClock(ts: number, timeZone: string): WallClock {
  if (isLocalZone(timeZone)) {
    const d = new Date(ts);
    return {
      year: d.getFullYear(),
      month: d.getMonth() + 1,
      day: d.getDate(),
      hour: d.getHours(),
      minute: d.getMinutes(),
      second: d.getSeconds(),
    };
  }
  const parts = zoneFormatter(timeZone).formatToParts(new Date(ts));
  const get = (type: Intl.DateTimeFormatPartTypes): number =>
    Number(parts.find((p) => p.type === type)?.value ?? '0');
  return {
    year: get('year'),
    month: get('month'),
    day: get('day'),
    hour: get('hour'),
    minute: get('minute'),
    second: get('second'),
  };
}

/**
 * The zone's offset from UTC (in ms) at an instant.
 *
 * The offset is the difference between the zone's wall clock and UTC.
 */
function zoneOffsetMs(ts: number, timeZone: string): number {
  if (isLocalZone(timeZone)) {
    return -new Date(ts).getTimezoneOffset() * 60_000;
  }
  const p = wallClock(ts, timeZone);
  const asUTC = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
  return asUTC - Math.floor(ts / 1000) * 1000;
}

/**
 * The instant of a wall-clock time in a zone.
 *
 * The wall clock is read as if it were UTC and the zone's offset is taken
 * off it; the offset is read again at the first guess, because the offset
 * at the wall-clock instant and the offset at the real instant can differ
 * across a daylight-saving change.
 */
function zoneInstant(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
  timeZone: string,
): number {
  if (isLocalZone(timeZone)) {
    return new Date(year, month - 1, day, hour, minute, second, 0).getTime();
  }
  const civil = Date.UTC(year, month - 1, day, hour, minute, second);
  const guess = civil - zoneOffsetMs(civil, timeZone);
  return civil - zoneOffsetMs(guess, timeZone);
}

/** A calendar date, moved by whole days. */
interface CivilDate {
  year: number;
  /** 1-12. */
  month: number;
  day: number;
  /** 0 = Sunday. */
  weekday: number;
}

/** The calendar date `days` before the given one. */
function shiftCivilDate(year: number, month: number, day: number, days: number): CivilDate {
  const shifted = new Date(Date.UTC(year, month - 1, day) + days * 86_400_000);
  return {
    year: shifted.getUTCFullYear(),
    month: shifted.getUTCMonth() + 1,
    day: shifted.getUTCDate(),
    weekday: shifted.getUTCDay(),
  };
}

/**
 * Whether the window is active at `now`.
 *
 * One-off windows use their absolute start/end. A recurring window treats the
 * start as the FIRST occurrence and the end as the DURATION, repeating at
 * that clock time on the rule's days — so an overnight window is still active
 * after midnight. The clock time is read in `timeZone`, the zone the
 * console is configured to show.
 */
export function isMaintenanceActive(
  window: MaintenanceWindowLike,
  now: Date = new Date(),
  timeZone: string = getDisplayTimezone(),
): boolean {
  const start = new Date(window.start_time);
  const end = new Date(window.end_time);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return false;

  if (!window.recurring) {
    return now.getTime() >= start.getTime() && now.getTime() <= end.getTime();
  }

  const duration = end.getTime() - start.getTime();
  if (duration <= 0) return false;

  const rule = String(window.recur_rule ?? '').trim().toLowerCase();
  if (rule !== 'daily' && rule !== 'weekly' && rule !== 'monthly') return false;

  const days = recurDaySet(window.recur_days);
  const lookback = Math.floor(duration / 86_400_000) + 1;

  const nowMs = now.getTime();
  const nowClock = wallClock(nowMs, timeZone);
  // The clock time the window repeats at, in the same zone.
  const startClock = wallClock(start.getTime(), timeZone);

  const startMillis = ((start.getTime() % 1000) + 1000) % 1000;

  for (let back = 0; back <= lookback; back += 1) {
    const day = shiftCivilDate(nowClock.year, nowClock.month, nowClock.day, -back);
    const candidateSecond = zoneInstant(
      day.year,
      day.month,
      day.day,
      startClock.hour,
      startClock.minute,
      startClock.second,
      timeZone,
    );
    // The server's candidate carries the series start's sub-second part
    // too; without it the first occurrence would sort before its own start
    // and be skipped.
    const candidate = candidateSecond + startMillis;
    if (candidate < start.getTime()) continue;
    if (rule === 'weekly' && !days.has(day.weekday)) continue;
    if (rule === 'monthly' && day.day !== startClock.day) continue;
    const from = candidate;
    const to = from + duration;
    if (nowMs >= from && nowMs <= to) return true;
  }
  return false;
}

/**
 * The window's status, by the classic console's rule.
 *
 * `active` — it is suppressing right now. `scheduled` — its first occurrence
 * has not started yet (one-off or recurring). `recurring` — a repeating
 * window between occurrences: the series has started and will come back.
 * `expired` — a one-off that is over.
 */
export function maintenanceStatus(
  window: MaintenanceWindowLike,
  now: Date = new Date(),
  timeZone: string = getDisplayTimezone(),
): MaintenanceStatus {
  if (isMaintenanceActive(window, now, timeZone)) return 'active';
  const start = new Date(window.start_time);
  const startMs = Number.isNaN(start.getTime()) ? 0 : start.getTime();
  if (now.getTime() < startMs) return 'scheduled';
  if (window.recurring) return 'recurring';
  return 'expired';
}

/**
 * Whether the window counts on the "Scheduled" tile: it is not running now
 * but will run (a first occurrence still ahead, or a series that repeats).
 */
export function isMaintenanceUpcoming(status: MaintenanceStatus): boolean {
  return status === 'scheduled' || status === 'recurring';
}

export const MAINTENANCE_STATUS_LABEL: Record<MaintenanceStatus, string> = {
  active: 'Active',
  scheduled: 'Scheduled',
  recurring: 'Recurring',
  expired: 'Expired',
};

/**
 * The badge's tooltip.
 *
 * The badge mirrors the server's rule in the console's display timezone; the
 * server itself decides the suppression, in its own zone.
 */
export const MAINTENANCE_STATUS_HINT =
  'The server decides when this window suppresses alerts; the badge shows the window in the console’s display timezone.';
