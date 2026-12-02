/** One row of the alerts list — and of the alert detail drawer. */
export interface AlertRow {
  id: number;
  device_id?: number;
  site_id?: number | null;
  site_name?: string;
  device_name?: string;
  alert_type: string;
  severity: string;
  title?: string;
  message: string;
  metric_name?: string;
  threshold?: number;
  current_value?: number;
  acknowledged: boolean;
  acknowledged_at?: string | null;
  resolved_at?: string | null;
  snoozed_until?: string | null;
  /** Who snoozed the alert, for the audit trail. */
  snoozed_by?: string;
  snoozed_reason?: string;
  notes?: string;
  /** The notification profile that routed the alert, when one did. */
  policy_id?: number | null;
  source_addr?: string;
  /** The incident this alert is grouped under (F12), when it is. */
  incident_id?: number | null;
  /** Maintenance-suppressed: the alert is not actionable. */
  suppressed?: boolean;
  timestamp?: string;
  created_at?: string;
}

/** A flow detection linked to an alert. */
export interface LinkedDetection {
  id: number;
  detected_at?: string;
  detector?: string;
  category?: string;
  severity?: string;
  src_addr?: string;
  dst_addr?: string;
  dst_port?: number;
  score?: number;
  message?: string;
  acknowledged?: boolean;
}

/** One row of the storm-incident list. */
export interface IncidentRow {
  id: number;
  title: string;
  severity: string;
  alert_count: number;
  device_id?: number;
  started_at: string;
  resolved_at?: string | null;
  updated_at?: string;
}

export interface AlertFilters {
  deviceId: string;
  siteId: string;
  severity: string;
  alertType: string;
  includeSnoozed: boolean;
}

/**
 * Whether the operator may select this row for a bulk acknowledge.
 *
 * Only an OPEN row: acknowledged, resolved and maintenance-suppressed rows
 * have nothing left to acknowledge, and offering them a checkbox invites a
 * bulk action that does nothing (the server skips acknowledged rows) or
 * that the operator did not mean.
 *
 * A SNOOZED row stays selectable: the snooze silences the notification, it
 * does not acknowledge the alert, and the server's ID-list acknowledge
 * writes every selected row that is not acknowledged yet. The snoozed rows
 * show at all only when the operator asks for them (`include_snoozed`).
 */
export function isSelectableAlert(alert: {
  acknowledged?: boolean;
  resolved_at?: string | null;
  suppressed?: boolean;
  snoozed_until?: string | null;
}): boolean {
  return !alert.acknowledged && !alert.resolved_at && !alert.suppressed;
}

/** The incident an alert is grouped under, or null. */
export function alertIncidentId(alert: { incident_id?: number | null }): number | null {
  const id = alert.incident_id;
  return typeof id === 'number' && Number.isFinite(id) && id > 0 ? id : null;
}

export const EMPTY_ALERT_FILTERS: AlertFilters = {
  deviceId: '',
  siteId: '',
  severity: '',
  alertType: '',
  includeSnoozed: false,
};

export const ALERT_RANGES = [
  { value: '1h', hours: 1 },
  { value: '6h', hours: 6 },
  { value: '12h', hours: 12 },
  { value: '24h', hours: 24 },
  { value: '7d', hours: 168 },
  { value: '30d', hours: 720 },
] as const;

/** Query string for GET /api/alerts (the list has no time-window param). */
export function buildAlertQuery(opts: {
  acknowledged: boolean;
  filters: AlertFilters;
  offset: number;
  limit?: number;
}): string {
  const params = new URLSearchParams({
    acknowledged: opts.acknowledged ? 'true' : 'false',
    limit: String(opts.limit ?? 50),
    offset: String(Math.max(0, opts.offset)),
  });
  if (opts.filters.deviceId) params.set('device_id', opts.filters.deviceId);
  if (opts.filters.siteId) params.set('site_id', opts.filters.siteId);
  if (opts.filters.severity) params.set('severity', opts.filters.severity);
  if (opts.filters.alertType) params.set('alert_type', opts.filters.alertType);
  if (opts.filters.includeSnoozed) params.set('include_snoozed', 'true');
  return params.toString();
}

/**
 * Query string for the BULK-BY-FILTER endpoints
 * (POST /api/alerts/bulk-acknowledge-filter, /bulk-snooze-filter).
 *
 * It carries EVERY filter the list carries - device, site, type, severity,
 * include_snoozed - because the server scopes the action with the list's own
 * predicates (handlers_analytics.go, bulkAlertFilter). The site was once
 * missing on the server, so the console withheld the cross-page shortcut
 * under a site filter; the server now scopes by site, and refuses a filter it
 * cannot apply rather than dropping it.
 *
 * The acknowledged value comes from the QUEUE (the open tab is
 * acknowledged=false, the history tab acknowledged=true), not from a
 * control: the tab already says which set is being worked on.
 */
export function buildAlertBulkFilterQuery(
  filters: AlertFilters,
  acknowledged: boolean,
): string {
  const params = new URLSearchParams();
  if (filters.deviceId) params.set('device_id', filters.deviceId);
  if (filters.siteId) params.set('site_id', filters.siteId);
  if (filters.alertType) params.set('alert_type', filters.alertType);
  if (filters.severity) params.set('severity', filters.severity);
  // The list hides snoozed alerts unless this is set, and the by-filter
  // endpoints honour it too — so the action reaches exactly the set the
  // operator is shown.
  if (filters.includeSnoozed) params.set('include_snoozed', 'true');
  params.set('acknowledged', acknowledged ? 'true' : 'false');
  return params.toString();
}

export type AlertState = 'suppressed' | 'resolved' | 'acknowledged' | 'snoozed' | 'open';

/**
 * The state shown for an alert.
 *
 * A maintenance-suppressed alert comes first: it was raised inside a
 * maintenance window, nobody was notified, and it is not actionable - so it
 * must not read as an open alert waiting for an operator.
 */
export function alertState(
  alert: {
    acknowledged?: boolean;
    snoozed_until?: string | null;
    resolved_at?: string | null;
    suppressed?: boolean;
  },
  now: number = Date.now(),
): AlertState {
  if (alert.suppressed) return 'suppressed';
  if (alert.resolved_at) return 'resolved';
  if (alert.acknowledged) return 'acknowledged';
  if (alert.snoozed_until) {
    const until = new Date(alert.snoozed_until).getTime();
    if (Number.isFinite(until) && until > now) return 'snoozed';
  }
  return 'open';
}

/** The label each state carries in the list and in the detail drawer. */
export const ALERT_STATE_LABEL: Record<AlertState, string> = {
  suppressed: 'maint',
  resolved: 'resolved',
  acknowledged: 'acknowledged',
  snoozed: 'snoozed',
  open: 'open',
};

/**
 * Alert types the server raises about ITSELF (its disks, its archive, its
 * flow summary). Their rows carry no device.
 */
export const SERVER_ALERT_TYPES: readonly string[] = [
  'SERVER_DISK_HIGH',
  'FLOW_SUMMARY_STALLED',
  'ARCHIVE_LAG',
  'ARCHIVE_NEEDS_ATTENTION',
  'ARCHIVE_SEAL_OVERDUE',
  'RETENTION_HELD',
  'ARCHIVE_UNSETTLED_LONG',
  'ARCHIVE_GATE_UNREADABLE',
];

/** What the device cell says for an alert, and why. */
export interface AlertDeviceLabel {
  /** The text to show. */
  text: string;
  /** The device to link to, when the alert has one. */
  deviceId: number | null;
  /** An explanation for a device-less row. */
  title?: string;
}

/**
 * The device an alert belongs to.
 *
 * A device-less alert is not "unknown": a storm digest is site-wide and a
 * server alert is about the Firewall-Mon server itself, and the list says
 * which instead of showing a dash.
 */
export function alertDeviceLabel(alert: {
  device_id?: number;
  device_name?: string;
  alert_type?: string;
}): AlertDeviceLabel {
  const deviceId = typeof alert.device_id === 'number' && alert.device_id > 0 ? alert.device_id : null;
  if (deviceId !== null) {
    return { text: alert.device_name || `DEV-${deviceId}`, deviceId };
  }
  if (alert.device_name) return { text: alert.device_name, deviceId: null };
  if (alert.alert_type === 'SFLOW_SECURITY_DIGEST') {
    return {
      text: 'Site-wide',
      deviceId: null,
      title: 'Site-wide storm rollup: many sources, no single device',
    };
  }
  if (alert.alert_type && SERVER_ALERT_TYPES.includes(alert.alert_type)) {
    return {
      text: 'Firewall-Mon server',
      deviceId: null,
      title: 'The Firewall-Mon server itself, not a monitored device',
    };
  }
  return { text: '—', deviceId: null };
}

/**
 * The tooltip behind a state badge: when it happened and the notes.
 * `formatWhen` is the display-timezone formatter.
 */
export function alertStateDetail(
  alert: {
    acknowledged?: boolean;
    acknowledged_at?: string | null;
    resolved_at?: string | null;
    snoozed_until?: string | null;
    suppressed?: boolean;
    notes?: string;
  },
  formatWhen: (iso: string) => string,
  now: number = Date.now(),
): string {
  const notes = alert.notes ? ` — ${alert.notes}` : '';
  switch (alertState(alert, now)) {
    case 'suppressed':
      return 'Raised during a maintenance window: no notification was sent';
    case 'resolved':
      return `Auto-cleared ${formatWhen(String(alert.resolved_at))}${notes}`;
    case 'acknowledged':
      return `${alert.acknowledged_at ? formatWhen(alert.acknowledged_at) : 'Acknowledged'}${notes}`;
    case 'snoozed':
      return `Snoozed until ${formatWhen(String(alert.snoozed_until))}`;
    default:
      return '';
  }
}

/**
 * The hours of a single snooze.
 *
 * The server clamps to 1..720 silently; the form refuses instead, so the
 * operator is not told "snoozed" for a duration they did not ask for.
 */
export function parseSnoozeHours(raw: string): number | null {
  const trimmed = String(raw ?? '').trim();
  if (!/^\d{1,4}$/.test(trimmed)) return null;
  const hours = Number(trimmed);
  return hours >= 1 && hours <= 720 ? hours : null;
}

/** "1–50 of 123" (or "0 of 0"). */
export function pageRange(offset: number, count: number, total: number): string {
  if (total === 0 || count === 0) return `0 of ${total}`;
  return `${offset + 1}–${offset + count} of ${total}`;
}

/** Compact label for a stats bucket ("2026-10-20 14:00" → "14:00"). */
export function compactBucket(bucket: string): string {
  const value = String(bucket ?? '');
  const time = value.match(/(\d{2}):(\d{2})(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$/);
  if (time) return `${time[1]}:${time[2]}`;
  const date = value.match(/(\d{4})-(\d{2})-(\d{2})/);
  if (date) return `${date[2]}-${date[3]}`;
  return value;
}

/**
 * The trend buckets for the compact bar list (the last `maxBars` of them). The stats endpoint always
 * buckets by hour, so multi-day windows are aggregated per day here — twelve
 * hourly bars would otherwise all read "14:00" and cover only half a day.
 */
export function trendBars(
  buckets: Array<{ bucket: string; count: number }> | undefined,
  maxBars = 12,
  groupByDay = false,
): Array<{ label: string; count: number }> {
  const rows = buckets ?? [];
  if (!groupByDay) {
    return rows.slice(-maxBars).map((b) => ({
      label: compactBucket(b.bucket),
      count: Number(b.count) || 0,
    }));
  }
  const byDay = new Map<string, number>();
  for (const row of rows) {
    const day = String(row.bucket ?? '').slice(0, 10);
    if (!day) continue;
    byDay.set(day, (byDay.get(day) ?? 0) + (Number(row.count) || 0));
  }
  return Array.from(byDay.entries())
    .slice(-maxBars)
    .map(([day, count]) => ({ label: compactBucket(day), count }));
}
