/**
 * The syslog page's URL-backed filters.
 *
 * The legacy console kept the filter state in the query string: it read it
 * out of the URL on load (`stateFromURL`,
 * cmd/api/static/js/admin-controls.js:150-167) and wrote it back on every
 * change (`syncURL`, :169-185). A bookmarked or shared filtered view
 * survived a reload, and the Back button walked the filters.
 *
 * The V2 console kept the filters in component state, so a copied link
 * opened an unfiltered page and the Back button left the page instead of
 * undoing the last filter change.
 *
 * The keys are the ones the legacy console used
 * (cmd/api/static/js/admin-main.js:5060-5083):
 *
 *   hours, device_id, probe_id, severity, search
 *
 * `hours` is the window (a number of hours), the other four are the
 * server's own filters for `GET /admin/api/syslog`.
 *
 * Nothing else in the query string is touched: the page's own parameters and
 * every unknown key survive a filter change.
 */

/** The window the page opens with, in hours. */
export const SYSLOG_DEFAULT_HOURS = 24;

/** The longest window the server accepts (`httputil.ParseHours`: 1..8760). */
export const SYSLOG_MAX_HOURS = 8760;

/** The severity CEILING the server accepts: 0 (emerg) to 7 (debug). */
export const SYSLOG_SEVERITIES = ['0', '1', '2', '3', '4', '5', '6', '7'] as const;

/** The filters, as the URL holds them. */
export interface SyslogUrlFilters {
  /** The window, in hours. */
  hours: number;
  /** A device id, or '' for "all devices". */
  deviceId: string;
  /** A probe id, or '' for "all probes". */
  probeId: string;
  /** '', or a severity ceiling of '0'..'7'. */
  severity: string;
  /** The full-text search, or ''. */
  search: string;
}

/** No filter at all. */
export const EMPTY_SYSLOG_URL_FILTERS: SyslogUrlFilters = {
  hours: SYSLOG_DEFAULT_HOURS,
  deviceId: '',
  probeId: '',
  severity: '',
  search: '',
};

function toParams(input: URLSearchParams | string): URLSearchParams {
  if (input instanceof URLSearchParams) return new URLSearchParams(input);
  const raw = String(input ?? '');
  return new URLSearchParams(raw.startsWith('?') ? raw.slice(1) : raw);
}

/**
 * A positive integer id, as the server's ids are.
 *
 * The server parses the id as a 32-bit unsigned integer and answers a larger
 * one with a 400, so the bound is the same here.
 */
export function sanitizeId(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d{1,10}$/.test(trimmed)) return '';
  const id = Number(trimmed);
  return id > 0 && id <= 0xffffffff ? String(id) : '';
}

/**
 * The window, in hours.
 *
 * The legacy console accepted any positive number (the `hours` default is
 * numeric, so `stateFromURL` coerced it), but the server bounds the window
 * to a year. A value outside that range is dropped rather than sent: the
 * server would silently ignore it and the page would show a window it is not
 * actually showing.
 */
export function sanitizeHours(
  raw: string | null | undefined,
  fallback: number = SYSLOG_DEFAULT_HOURS,
): number {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return fallback;
  const value = Number(trimmed);
  if (!Number.isFinite(value) || value <= 0) return fallback;
  // A fraction of an hour is the shortest window, not no window.
  return Math.min(Math.max(1, Math.floor(value)), SYSLOG_MAX_HOURS);
}

/** One of the severity ceilings the server accepts. */
export function sanitizeSeverity(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  return (SYSLOG_SEVERITIES as readonly string[]).includes(trimmed) ? trimmed : '';
}

/**
 * The search text.
 *
 * The server runs it as a LIKE scan over the retention window, so it is
 * trimmed and bounded. Control characters are dropped: they have no place in
 * a query string and the server would receive them verbatim.
 */
export function sanitizeSearch(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  // eslint-disable-next-line no-control-regex
  const cleaned = trimmed.replace(/[\u0000-\u001f\u007f]/g, ' ');
  return cleaned.slice(0, 200);
}

/**
 * The filters the URL holds.
 *
 * A junk value is dropped rather than passed on: the server refuses a
 * non-numeric `device_id` with a 400, and an unknown severity would silently
 * match everything.
 */
export function parseSyslogUrlFilters(
  input: URLSearchParams | string,
): SyslogUrlFilters {
  const params = toParams(input);
  return {
    hours: sanitizeHours(params.get('hours')),
    deviceId: sanitizeId(params.get('device_id')),
    probeId: sanitizeId(params.get('probe_id')),
    severity: sanitizeSeverity(params.get('severity')),
    search: sanitizeSearch(params.get('search')),
  };
}

/**
 * The filters with a change applied, ready for the URL.
 *
 * Only the five filter keys are touched: every unknown key survives, and an
 * empty filter is REMOVED rather than written as an empty parameter. The
 * window is left out when it is the default, so the URL stays clean.
 */
export function writeSyslogUrlFilters(
  current: URLSearchParams | string,
  patch: Partial<SyslogUrlFilters>,
): URLSearchParams {
  const params = toParams(current);
  const next: SyslogUrlFilters = { ...parseSyslogUrlFilters(params), ...patch };

  const values: Array<[string, string]> = [
    ['device_id', sanitizeId(next.deviceId)],
    ['probe_id', sanitizeId(next.probeId)],
    ['severity', sanitizeSeverity(next.severity)],
    ['search', sanitizeSearch(next.search)],
  ];
  for (const [key, value] of values) {
    if (value === '') params.delete(key);
    else params.set(key, value);
  }
  const hours = sanitizeHours(String(next.hours));
  if (hours === SYSLOG_DEFAULT_HOURS) params.delete('hours');
  else params.set('hours', String(hours));
  return params;
}
