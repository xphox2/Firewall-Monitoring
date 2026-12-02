/**
 * The events page's URL-backed filters.
 *
 * The legacy console kept the filter state in the query string: it read it
 * out of the URL on load (`stateFromURL`, cmd/api/static/js/admin-events.js:149-164)
 * and wrote it back on every change (`syncURL`, :166-188). A bookmarked or
 * shared filtered view survived a reload, and the Back button walked the
 * filters.
 *
 * The V2 console kept the filters in component state, so a copied link
 * opened an unfiltered page and the Back button left the page instead of
 * undoing the last filter change.
 *
 * The keys are the ones the legacy console used:
 *
 *   net:  hours, site_id, device_id, probe_id, activity, action,
 *         src_ip, dst_ip, rule_key
 *   sec:  sec_class, sec_device, sec_severity, sec_admin_user,
 *         sec_sig_name, sec_tunnel_name, sec_wan_name
 *   tab:  events_tab
 *
 * The two streams keep SEPARATE filters (the security tab has its own
 * device/class/severity and its own substring boxes), so the keys are
 * separate too.
 *
 * `events_tab` is the legacy name of the stream tab. The V2 console has
 * four tabs (stream, analytics, security, security-analytics), so it keeps
 * its own `tab` parameter and READS `events_tab` as an alias: a legacy link
 * (`/events?events_tab=security`) still lands on the security stream.
 */

/** The window the page opens with, in hours. */
export const EVENTS_DEFAULT_HOURS = 24;

/** The severities the security stream accepts (CEF 0-10). */
export const EVENTS_SEC_SEVERITIES = [
  '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10',
] as const;

/** The filters, as the URL holds them. */
export interface EventsUrlFilters {
  /** The window, in hours. */
  hours: number;
  /** The network stream's filters. */
  siteId: string;
  deviceId: string;
  probeId: string;
  activity: string;
  action: string;
  srcIp: string;
  dstIp: string;
  ruleKey: string;
  /** The security stream's filters. */
  secClass: string;
  secDevice: string;
  secSeverity: string;
  secAdminUser: string;
  secSigName: string;
  secTunnelName: string;
  secWanName: string;
}

/** No filter at all. */
export const EMPTY_EVENTS_URL_FILTERS: EventsUrlFilters = {
  hours: EVENTS_DEFAULT_HOURS,
  siteId: '',
  deviceId: '',
  probeId: '',
  activity: '',
  action: '',
  srcIp: '',
  dstIp: '',
  ruleKey: '',
  secClass: '',
  secDevice: '',
  secSeverity: '',
  secAdminUser: '',
  secSigName: '',
  secTunnelName: '',
  secWanName: '',
};

function toParams(input: URLSearchParams | string): URLSearchParams {
  if (input instanceof URLSearchParams) return new URLSearchParams(input);
  const raw = String(input ?? '');
  return new URLSearchParams(raw.startsWith('?') ? raw.slice(1) : raw);
}

/** A positive integer id, as the server's ids are. */
function sanitizeId(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d{1,10}$/.test(trimmed)) return '';
  const id = Number(trimmed);
  return id > 0 && id <= 0xffffffff ? String(id) : '';
}

/**
 * A numeric enum filter (the activity and the action).
 *
 * The server rejects a non-numeric value with a 400 rather than ignoring
 * it, so anything that is not a plain number is dropped here.
 */
function sanitizeEnum(raw: string | null | undefined): string {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d{1,6}$/.test(trimmed)) return '';
  return trimmed;
}

/** A short free-text value. */
function sanitizeToken(raw: string | null | undefined, max = 200): string {
  const trimmed = String(raw ?? '').trim();
  // eslint-disable-next-line no-control-regex
  const cleaned = trimmed.replace(/[\u0000-\u001f\u007f]/g, ' ');
  return cleaned.slice(0, max);
}

/**
 * The window, in hours.
 *
 * The legacy console accepted any positive number (`parseFloat`), but the
 * server bounds the window (`httputil.ParseHours`: 1..8760). A value outside
 * that range is dropped rather than sent: the server would ignore it and the
 * page would claim a window it is not showing.
 */
export function sanitizeHours(
  raw: string | null | undefined,
  fallback: number = EVENTS_DEFAULT_HOURS,
): number {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return fallback;
  const value = Number(trimmed);
  if (!Number.isFinite(value) || value <= 0) return fallback;
  // A fraction of an hour is the shortest window, not no window.
  return Math.min(Math.max(1, Math.floor(value)), 8760);
}

/** The filters the URL holds. */
export function parseEventsUrlFilters(
  input: URLSearchParams | string,
): EventsUrlFilters {
  const params = toParams(input);
  return {
    hours: sanitizeHours(params.get('hours')),
    siteId: sanitizeId(params.get('site_id')),
    deviceId: sanitizeId(params.get('device_id')),
    probeId: sanitizeId(params.get('probe_id')),
    activity: sanitizeEnum(params.get('activity')),
    action: sanitizeEnum(params.get('action')),
    srcIp: sanitizeToken(params.get('src_ip'), 64),
    dstIp: sanitizeToken(params.get('dst_ip'), 64),
    ruleKey: sanitizeToken(params.get('rule_key'), 200),
    secClass: sanitizeEnum(params.get('sec_class')),
    secDevice: sanitizeId(params.get('sec_device')),
    secSeverity: (EVENTS_SEC_SEVERITIES as readonly string[]).includes(
      String(params.get('sec_severity') ?? '').trim(),
    )
      ? String(params.get('sec_severity')).trim()
      : '',
    secAdminUser: sanitizeToken(params.get('sec_admin_user')),
    secSigName: sanitizeToken(params.get('sec_sig_name')),
    secTunnelName: sanitizeToken(params.get('sec_tunnel_name')),
    secWanName: sanitizeToken(params.get('sec_wan_name')),
  };
}

/**
 * The filters with a change applied, ready for the URL.
 *
 * Only the filter keys are touched: `tab` and every unknown key survive, and
 * an empty filter is REMOVED rather than written as an empty parameter. The
 * window is left out when it is the default, so the URL stays clean.
 */
export function writeEventsUrlFilters(
  current: URLSearchParams | string,
  patch: Partial<EventsUrlFilters>,
): URLSearchParams {
  const params = toParams(current);
  const next: EventsUrlFilters = { ...parseEventsUrlFilters(params), ...patch };

  const values: Array<[string, string]> = [
    ['site_id', sanitizeId(next.siteId)],
    ['device_id', sanitizeId(next.deviceId)],
    ['probe_id', sanitizeId(next.probeId)],
    ['activity', sanitizeEnum(next.activity)],
    ['action', sanitizeEnum(next.action)],
    ['src_ip', sanitizeToken(next.srcIp, 64)],
    ['dst_ip', sanitizeToken(next.dstIp, 64)],
    ['rule_key', sanitizeToken(next.ruleKey, 200)],
    ['sec_class', sanitizeEnum(next.secClass)],
    ['sec_device', sanitizeId(next.secDevice)],
    ['sec_admin_user', sanitizeToken(next.secAdminUser)],
    ['sec_sig_name', sanitizeToken(next.secSigName)],
    ['sec_tunnel_name', sanitizeToken(next.secTunnelName)],
    ['sec_wan_name', sanitizeToken(next.secWanName)],
  ];
  for (const [key, value] of values) {
    if (value === '') params.delete(key);
    else params.set(key, value);
  }
  const secSeverity = String(next.secSeverity ?? '').trim();
  if ((EVENTS_SEC_SEVERITIES as readonly string[]).includes(secSeverity)) {
    params.set('sec_severity', secSeverity);
  } else {
    params.delete('sec_severity');
  }
  const hours = sanitizeHours(String(next.hours));
  if (hours === EVENTS_DEFAULT_HOURS) params.delete('hours');
  else params.set('hours', String(hours));
  return params;
}

/**
 * The tab a legacy `events_tab` parameter names.
 *
 * The legacy console had two streams ('network' and 'security'); the V2
 * console has four tabs, and 'network' is the event STREAM. An unknown value
 * is ignored, so the page falls back to its own default.
 */
export function legacyEventsTab(value: string | null | undefined): string {
  const trimmed = String(value ?? '').trim().toLowerCase();
  if (trimmed === 'security') return 'security';
  if (trimmed === 'network') return 'stream';
  return '';
}
