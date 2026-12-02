/**
 * The traps page's URL-backed filters.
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
 * (cmd/api/static/js/admin-main.js:5111-5129):
 *
 *   hours, severity, trap_type
 *
 * `hours` is the window (a number of hours); the other two are the server's
 * own filters for `GET /admin/api/traps`.
 */

import { sanitizeHours, sanitizeId, SYSLOG_DEFAULT_HOURS } from '@/lib/syslog-url';

/** The window the page opens with, in hours. */
export const TRAPS_DEFAULT_HOURS = SYSLOG_DEFAULT_HOURS;

/** The filters, as the URL holds them. */
export interface TrapsUrlFilters {
  /** The window, in hours. */
  hours: number;
  /** A device id, or '' for "all devices". */
  deviceId: string;
  /** The trap type, or '' for "all types". */
  trapType: string;
  /** The severity, or '' for "all severities". */
  severity: string;
}

/** No filter at all. */
export const EMPTY_TRAPS_URL_FILTERS: TrapsUrlFilters = {
  hours: TRAPS_DEFAULT_HOURS,
  deviceId: '',
  trapType: '',
  severity: '',
};

function toParams(input: URLSearchParams | string): URLSearchParams {
  if (input instanceof URLSearchParams) return new URLSearchParams(input);
  const raw = String(input ?? '');
  return new URLSearchParams(raw.startsWith('?') ? raw.slice(1) : raw);
}

/**
 * A short free-text value (a severity name or a trap type).
 *
 * Both are matched against a string column, so almost anything is legal -
 * but a URL is not the place for a paragraph, and control characters have no
 * place in a query string at all.
 */
export function sanitizeToken(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  // eslint-disable-next-line no-control-regex
  const cleaned = trimmed.replace(/[\u0000-\u001f\u007f]/g, ' ');
  return cleaned.slice(0, 120);
}

/** The filters the URL holds. */
export function parseTrapsUrlFilters(input: URLSearchParams | string): TrapsUrlFilters {
  const params = toParams(input);
  return {
    hours: sanitizeHours(params.get('hours'), TRAPS_DEFAULT_HOURS),
    deviceId: sanitizeId(params.get('device_id')),
    trapType: sanitizeToken(params.get('trap_type')),
    severity: sanitizeToken(params.get('severity')),
  };
}

/**
 * The filters with a change applied, ready for the URL.
 *
 * Only the four filter keys are touched: every unknown key survives, and an
 * empty filter is REMOVED rather than written as an empty parameter. The
 * window is left out when it is the default, so the URL stays clean.
 */
export function writeTrapsUrlFilters(
  current: URLSearchParams | string,
  patch: Partial<TrapsUrlFilters>,
): URLSearchParams {
  const params = toParams(current);
  const next: TrapsUrlFilters = { ...parseTrapsUrlFilters(params), ...patch };

  const values: Array<[string, string]> = [
    ['device_id', sanitizeId(next.deviceId)],
    ['trap_type', sanitizeToken(next.trapType)],
    ['severity', sanitizeToken(next.severity)],
  ];
  for (const [key, value] of values) {
    if (value === '') params.delete(key);
    else params.set(key, value);
  }
  const hours = sanitizeHours(String(next.hours), TRAPS_DEFAULT_HOURS);
  if (hours === TRAPS_DEFAULT_HOURS) params.delete('hours');
  else params.set('hours', String(hours));
  return params;
}
