/**
 * The scoped-overrides table of the alerting overview
 * (GET /admin/api/alert-config/overview → `overrides`).
 */

export interface AlertOverrideRow {
  scope: string;
  scope_id: number;
  scope_name: string;
  alert_type: string;
  /** threshold | disabled | custom */
  kind?: string;
  value?: number | null;
  shadowed_by_rule?: boolean;
}

const SCOPE_LABEL: Record<string, string> = {
  device: 'Device',
  site: 'Site',
  policy: 'Profile',
  rule: 'Event Rule',
  event_profile: 'Event Profile',
};

const METRIC_LABEL: Record<string, string> = {
  CPU_HIGH: 'CPU',
  MEMORY_HIGH: 'Memory',
  DISK_HIGH: 'Disk',
  SESSIONS_HIGH: 'Sessions',
};

export function overrideScopeLabel(scope: string): string {
  return SCOPE_LABEL[scope] ?? scope;
}

/** What the row overrides, and whether it switches alerting off. */
export function overrideMetric(row: AlertOverrideRow): { text: string; disabled: boolean } {
  if (row.kind === 'disabled') {
    // A device row is the master off-switch; an event-profile row is one
    // alert type toggled Off by that profile.
    const text =
      row.scope === 'event_profile' && row.alert_type
        ? `${row.alert_type} toggled off`
        : 'All alerts disabled';
    return { text, disabled: true };
  }
  if (row.kind === 'custom') return { text: 'Custom metric rule', disabled: false };
  return { text: METRIC_LABEL[row.alert_type] ?? row.alert_type, disabled: false };
}

/** Thousands separators without a locale: the same text for every operator. */
function groupThousands(value: number): string {
  const [whole, fraction] = String(value).split('.');
  const grouped = whole.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return fraction ? `${grouped}.${fraction}` : grouped;
}

export function overrideValue(row: AlertOverrideRow): string {
  if (row.kind === 'disabled') return '—';
  if (row.value === undefined || row.value === null) return '';
  const value = Number(row.value);
  if (!Number.isFinite(value)) return '';
  if (row.kind !== 'custom' && row.alert_type === 'SESSIONS_HIGH') {
    return groupThousands(Math.round(value));
  }
  const rounded = Math.round(value * 100) / 100;
  const percent = row.kind !== 'custom' && METRIC_LABEL[row.alert_type] ? '%' : '';
  return `${rounded}${percent}`;
}

/** Whether to say the value is out-ranked by an event rule. */
export function overrideShadowed(row: AlertOverrideRow): boolean {
  return row.kind !== 'disabled' && row.kind !== 'custom' && !!row.shadowed_by_rule;
}

const SCOPE_ORDER: Record<string, number> = { device: 0, site: 1, policy: 2, rule: 3 };

/** Device, site, profile, rule, then the rest; by name inside a scope. */
export function sortOverrides(rows: AlertOverrideRow[] | null | undefined): AlertOverrideRow[] {
  return [...(rows ?? [])].sort((a, b) => {
    const sa = SCOPE_ORDER[a.scope] ?? 9;
    const sb = SCOPE_ORDER[b.scope] ?? 9;
    if (sa !== sb) return sa - sb;
    return (a.scope_name || '').localeCompare(b.scope_name || '');
  });
}
