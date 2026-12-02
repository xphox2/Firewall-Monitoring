/**
 * The events analytics scope.
 *
 * The three analytics endpoints — the raw net-event analytics
 * (`/admin/api/events/analytics`), the daily rollups
 * (`/admin/api/events/rollups`) and the security-event analytics
 * (`/admin/api/security-events/analytics`) — all accept `device_id` and
 * `site_id`. The console only ever asked for the fleet-wide numbers, so an
 * operator triaging one device's policy hits saw the whole fleet's.
 *
 * The scope is also shown on the tab: a number without the scope it was
 * counted over reads as "the fleet's", whatever it was.
 */

export interface AnalyticsScope {
  /** The device filter, as the filter bar holds it (a string). */
  deviceId?: string;
  /** The site filter, as the filter bar holds it (a string). */
  siteId?: string;
}

/** A non-negative integer — what the server's numeric validator accepts. */
function isNumeric(value: string | undefined): boolean {
  if (value === undefined || value === '') return false;
  return /^\d+$/.test(String(value).trim());
}

/**
 * The query for an analytics endpoint.
 *
 * `device_id` and `site_id` are only sent when they parse: the server
 * rejects a non-numeric value with a 400 rather than ignoring it.
 */
export function buildAnalyticsQuery(
  scope: AnalyticsScope,
  window: { hours?: number; days?: number } = {},
): URLSearchParams {
  const params = new URLSearchParams();
  if (window.hours !== undefined) params.set('hours', String(window.hours));
  if (window.days !== undefined) params.set('days', String(window.days));
  if (isNumeric(scope.deviceId)) params.set('device_id', String(scope.deviceId).trim());
  if (isNumeric(scope.siteId)) params.set('site_id', String(scope.siteId).trim());
  return params;
}

/**
 * What the numbers are scoped to, in words.
 *
 * "All devices · All sites" when nothing is filtered, the names of the
 * device and the site when they are.
 */
export function analyticsScopeLabel(
  scope: AnalyticsScope,
  devices: Array<{ id: number; name: string }> = [],
  sites: Array<{ id: number; name: string }> = [],
): string {
  const device = scope.deviceId
    ? devices.find((d) => String(d.id) === String(scope.deviceId))?.name ||
      `Device #${scope.deviceId}`
    : 'All devices';
  const site = scope.siteId
    ? sites.find((s) => String(s.id) === String(scope.siteId))?.name || `Site #${scope.siteId}`
    : 'All sites';
  return `${device} · ${site}`;
}
