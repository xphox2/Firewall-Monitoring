/**
 * The alerts page's URL-backed filters.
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
 * (cmd/api/static/js/admin-main.js:5085-5109) and the ones the server
 * accepts (internal/api/handlers/handlers_analytics.go, applyAlertFilters):
 *
 *   device_id, site_id, alert_type, severity, acknowledged
 *
 * `hours` (the statistics window) is a legacy key too; it has its own
 * reader and writer below because it is the page's window, not a list
 * filter - the list has no time window.
 *
 * `tab` and `alert` belong to the PAGE, not to the filters: they are never
 * touched here, so writing a filter can neither close the open drawer nor
 * move the operator off the tab they are on.
 */

/** The severities the page offers — the same three the legacy console had. */
export const ALERT_SEVERITY_VALUES = ['critical', 'warning', 'info'] as const;

/** The acknowledgement states the server's `acknowledged` filter accepts. */
export const ALERT_ACKNOWLEDGED_VALUES = ['true', 'false'] as const;

/**
 * The site filter's "no site" sentinel.
 *
 * The server accepts the word for the bucket of alerts whose device has no
 * site (applyAlertFilters), and the page's site picker offers it too.
 */
export const ALERT_SITE_UNASSIGNED = 'unassigned';

/** The filters, as the URL holds them. */
export interface AlertUrlFilters {
  /** A device id, or '' for "all devices". */
  deviceId: string;
  /** A site id, the `unassigned` sentinel, or '' for "all sites". */
  siteId: string;
  /** '', 'critical', 'warning' or 'info'. */
  severity: string;
  /** An alert type, or '' for "all types". */
  alertType: string;
  /** '', 'true' or 'false'. */
  acknowledged: string;
}

/** No filter at all. */
export const EMPTY_ALERT_URL_FILTERS: AlertUrlFilters = {
  deviceId: '',
  siteId: '',
  severity: '',
  alertType: '',
  acknowledged: '',
};

export interface AlertUrlOptions {
  /**
   * The alert types the page offers.
   *
   * An empty list means "not known yet" (the stats request has not landed
   * yet), and every well-formed type is accepted then. Once the list IS
   * known, a type outside it is dropped.
   */
  alertTypes?: readonly string[];
}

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
function sanitizeId(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d{1,10}$/.test(trimmed)) return '';
  const id = Number(trimmed);
  return id > 0 && id <= 0xffffffff ? String(id) : '';
}

/** The site id, or the `unassigned` sentinel. */
function sanitizeSiteId(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim().toLowerCase();
  if (trimmed === ALERT_SITE_UNASSIGNED) return ALERT_SITE_UNASSIGNED;
  return sanitizeId(trimmed);
}

/** One of the severities the page offers. */
function sanitizeSeverity(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim().toLowerCase();
  return (ALERT_SEVERITY_VALUES as readonly string[]).includes(trimmed) ? trimmed : '';
}

/** One of the two acknowledgement states. */
function sanitizeAcknowledged(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim().toLowerCase();
  return (ALERT_ACKNOWLEDGED_VALUES as readonly string[]).includes(trimmed) ? trimmed : '';
}

/**
 * An alert type.
 *
 * The type is a token (`CPU_HIGH`, `SFLOW_SECURITY_DIGEST`), so a value
 * with spaces or punctuation is not a type at all and is dropped. When the
 * page already knows the types it offers, a type outside that list is
 * dropped too.
 */
export function sanitizeAlertType(
  raw: string | null | undefined,
  known: readonly string[] = [],
): string {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed || trimmed.length > 64) return '';
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(trimmed)) return '';
  if (known.length > 0 && !known.includes(trimmed)) return '';
  return trimmed;
}

/**
 * The filters the URL holds.
 *
 * A junk value is dropped rather than passed on: the server refuses a
 * non-numeric `device_id` with a 400, and an unknown severity or
 * acknowledgement state would silently match nothing.
 */
export function parseAlertUrlFilters(
  input: URLSearchParams | string,
  options: AlertUrlOptions = {},
): AlertUrlFilters {
  const params = toParams(input);
  return {
    deviceId: sanitizeId(params.get('device_id')),
    siteId: sanitizeSiteId(params.get('site_id')),
    severity: sanitizeSeverity(params.get('severity')),
    alertType: sanitizeAlertType(params.get('alert_type'), options.alertTypes ?? []),
    acknowledged: sanitizeAcknowledged(params.get('acknowledged')),
  };
}

/**
 * The filters with a change applied, ready for the URL.
 *
 * Only the five filter keys are touched: `tab`, `alert` and every unknown
 * key survive, and an empty filter is REMOVED rather than written as an
 * empty parameter.
 */
export function writeAlertUrlFilters(
  current: URLSearchParams | string,
  patch: Partial<AlertUrlFilters>,
  options: AlertUrlOptions = {},
): URLSearchParams {
  const params = toParams(current);
  const next: AlertUrlFilters = { ...parseAlertUrlFilters(params, options), ...patch };

  const values: Array<[string, string]> = [
    ['device_id', sanitizeId(next.deviceId)],
    ['site_id', sanitizeSiteId(next.siteId)],
    ['severity', sanitizeSeverity(next.severity)],
    ['alert_type', sanitizeAlertType(next.alertType, options.alertTypes ?? [])],
    ['acknowledged', sanitizeAcknowledged(next.acknowledged)],
  ];
  for (const [key, value] of values) {
    if (value === '') params.delete(key);
    else params.set(key, value);
  }
  return params;
}

/** The statistics windows the page offers, in hours. */
export const ALERT_HOURS_VALUES = [1, 6, 12, 24, 168, 720] as const;

/** The window the page opens with. */
export const ALERT_DEFAULT_HOURS = 24;

/**
 * The statistics window the URL names.
 *
 * Only a window the page offers is accepted: any other number would leave
 * every range pill unselected while the tiles show some window.
 */
export function parseAlertHours(input: URLSearchParams | string): number {
  const raw = String(toParams(input).get('hours') ?? '').trim();
  if (!/^\d{1,4}$/.test(raw)) return ALERT_DEFAULT_HOURS;
  const hours = Number(raw);
  return (ALERT_HOURS_VALUES as readonly number[]).includes(hours) ? hours : ALERT_DEFAULT_HOURS;
}

/** The URL with the window set; the default window is left out. */
export function writeAlertHours(current: URLSearchParams | string, hours: number): URLSearchParams {
  const params = toParams(current);
  if (hours === ALERT_DEFAULT_HOURS || !(ALERT_HOURS_VALUES as readonly number[]).includes(hours)) {
    params.delete('hours');
  } else {
    params.set('hours', String(hours));
  }
  return params;
}
