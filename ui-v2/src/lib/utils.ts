import { type ClassValue, clsx } from 'clsx';
import { twMerge } from 'tailwind-merge';
import {
  DEFAULT_DISPLAY_TIMEZONE,
  DISPLAY_TIMEZONE_STORAGE_KEY,
  resolveDisplayTimezone,
} from './display-timezone';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number | null | undefined, decimals = 1): string {
  // A non-finite counter (NaN, ±Infinity) is unknown, not "Infinity PiB".
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  const i = Math.min(Math.floor(Math.log(Math.abs(bytes)) / Math.log(k)), sizes.length - 1);
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`;
}

export function formatBps(bps: number | null | undefined, decimals = 1): string {
  if (bps === null || bps === undefined || !Number.isFinite(bps)) return '—';
  if (bps === 0) return '0 bps';
  const k = 1000;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  const i = Math.min(Math.floor(Math.log(Math.abs(bps)) / Math.log(k)), sizes.length - 1);
  return `${parseFloat((bps / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`;
}

export function formatNumber(n: number | null | undefined): string {
  if (n === null || n === undefined || isNaN(n)) return '—';
  return new Intl.NumberFormat('en-US').format(n);
}

export function formatCompactNumber(n: number | null | undefined): string {
  if (n === null || n === undefined || isNaN(n)) return '—';
  if (Math.abs(n) < 1000) return String(n);
  return new Intl.NumberFormat('en-US', {
    notation: 'compact',
    maximumFractionDigits: 1,
  }).format(n);
}

export function formatRelativeTime(iso: string | null | undefined): string {
  if (!iso) return 'Never';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  const diffSec = Math.round((Date.now() - d.getTime()) / 1000);
  if (diffSec < 5) return 'just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ${diffMin % 60}m ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

// Display timezone: the SERVER's value, held in memory.
//
// The classic console wrote the zone into localStorage and read it back on
// EVERY format. That is why a stale value left behind by the classic console
// could win over the server's: the formatter read the STORAGE, not the
// server's answer, and only an admin who opened System -> Display ever
// refreshed it.
//
// The shell now fetches GET /admin/api/display-settings (every role may read
// it) and hands the value here; the formatters use THAT value and never read
// the stored one. The key is still WRITTEN - the classic console reads it,
// and this is how the two consoles stay in step - but it is never trusted.
//
// The value starts at the server's own default (America/New_York), which is
// what the classic console fell back to as well, so the first paint is never
// in the browser's own zone by accident.
let tzVersion = 0;
let currentTimezone: string | undefined = DEFAULT_DISPLAY_TIMEZONE;
const tzSubscribers = new Set<() => void>();

export function setDisplayTimezone(tz: string | null | undefined) {
  const next = resolveDisplayTimezone(tz);
  const changed = next !== currentTimezone;
  currentTimezone = next;
  try {
    localStorage.setItem(DISPLAY_TIMEZONE_STORAGE_KEY, next);
  } catch {
    // storage blocked: keep the in-memory version bump so the UI still follows
  }
  // The server confirming the zone already in use must not re-render the tree.
  if (!changed) return;
  tzVersion += 1;
  tzSubscribers.forEach((fn) => fn());
}

export function subscribeDisplayTimezone(fn: () => void): () => void {
  tzSubscribers.add(fn);
  return () => {
    tzSubscribers.delete(fn);
  };
}

export function getDisplayTimezoneVersion(): number {
  return tzVersion;
}

/**
 * The zone every formatter uses — the server's configured display timezone.
 *
 * It is the SERVER's value (the shell hydrates it from
 * `/admin/api/display-settings`), not the browser's. A calculation that
 * has to happen in the console's zone — the maintenance window's
 * recurrence, for instance — reads it here instead of the browser's own
 * offset.
 */
export function getDisplayTimezone(): string {
  return currentTimezone ?? DEFAULT_DISPLAY_TIMEZONE;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  const tz = currentTimezone;
  try {
    return new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      ...(tz && tz !== 'local' ? { timeZone: tz } : {}),
    }).format(d);
  } catch {
    return d.toLocaleString();
  }
}

/** Date-only variant of formatDateTime (same display timezone, no time). */
export function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  const tz = currentTimezone;
  try {
    return new Intl.DateTimeFormat('en-US', {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      ...(tz && tz !== 'local' ? { timeZone: tz } : {}),
    }).format(d);
  } catch {
    return d.toLocaleDateString();
  }
}

/**
 * The calendar day `YYYY-MM-DD` in the display timezone (V1's `formatDay`),
 * or '' when there is no valid date.
 */
export function formatDay(iso: string | null | undefined): string {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '';
  const tz = currentTimezone;
  try {
    return new Intl.DateTimeFormat('en-CA', {
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      ...(tz && tz !== 'local' ? { timeZone: tz } : {}),
    }).format(d);
  } catch {
    return d.toISOString().slice(0, 10);
  }
}

/**
 * Compact `MM/DD HH:MM:SS` timestamp in the console's display timezone,
 * matching v1's flow-sample table while honouring the operator's zone setting.
 */
export function formatShortDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '—';
  const tz = currentTimezone;
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hourCycle: 'h23',
      ...(tz && tz !== 'local' ? { timeZone: tz } : {}),
    }).formatToParts(d);
    const get = (type: Intl.DateTimeFormatPartTypes) =>
      parts.find((p) => p.type === type)?.value ?? '00';
    return `${get('month')}/${get('day')} ${get('hour')}:${get('minute')}:${get('second')}`;
  } catch {
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(
      d.getMinutes(),
    )}:${pad(d.getSeconds())}`;
  }
}

export function countryCodeToFlag(cc: string | null | undefined): string {
  if (!cc || cc.length !== 2) return '';
  const upper = cc.toUpperCase();
  const c0 = upper.charCodeAt(0);
  const c1 = upper.charCodeAt(1);
  if (c0 < 65 || c0 > 90 || c1 < 65 || c1 > 90) return '';
  return String.fromCodePoint(0x1f1e6 + (c0 - 65), 0x1f1e6 + (c1 - 65));
}
