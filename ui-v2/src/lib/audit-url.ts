/**
 * The audit log's URL-backed filters: `?hours=&actor=&action=`.
 *
 * The classic console kept them in the query string, so a filtered audit
 * view could be bookmarked, shared and reloaded. Defaults are omitted from
 * the URL; every other parameter (the page's `tab`) is left alone.
 */

export const AUDIT_RANGES = [
  { value: '1', label: '1h' },
  { value: '6', label: '6h' },
  { value: '12', label: '12h' },
  { value: '24', label: '24h' },
  { value: '168', label: '7d' },
  { value: '720', label: '30d' },
] as const;

export const AUDIT_DEFAULT_HOURS = '24';

export interface AuditUrlFilters {
  hours: string;
  actor: string;
  action: string;
}

export const DEFAULT_AUDIT_FILTERS: AuditUrlFilters = {
  hours: AUDIT_DEFAULT_HOURS,
  actor: '',
  action: '',
};

function clip(raw: string | null): string {
  return String(raw ?? '').trim().slice(0, 200);
}

export function parseAuditUrl(search: URLSearchParams | string): AuditUrlFilters {
  const params = typeof search === 'string' ? new URLSearchParams(search.replace(/^\?/, '')) : search;
  const hours = String(params.get('hours') ?? '').trim();
  return {
    hours: AUDIT_RANGES.some((r) => r.value === hours) ? hours : AUDIT_DEFAULT_HOURS,
    actor: clip(params.get('actor')),
    action: clip(params.get('action')),
  };
}

/** `current` with the audit keys rewritten; defaults are left out. */
export function writeAuditUrl(current: URLSearchParams, filters: AuditUrlFilters): URLSearchParams {
  const next = new URLSearchParams(current);
  const set = (key: string, value: string, fallback: string) => {
    if (value && value !== fallback) next.set(key, value);
    else next.delete(key);
  };
  set('hours', filters.hours, AUDIT_DEFAULT_HOURS);
  set('actor', filters.actor.trim(), '');
  set('action', filters.action.trim(), '');
  return next;
}

/** The active filters, for the chip strip. */
export function auditFilterChips(
  filters: AuditUrlFilters,
): Array<{ key: keyof AuditUrlFilters; label: string }> {
  const chips: Array<{ key: keyof AuditUrlFilters; label: string }> = [];
  if (filters.hours !== AUDIT_DEFAULT_HOURS) {
    const range = AUDIT_RANGES.find((r) => r.value === filters.hours);
    chips.push({ key: 'hours', label: `Last ${range?.label ?? `${filters.hours}h`}` });
  }
  if (filters.actor.trim()) chips.push({ key: 'actor', label: `Actor: ${filters.actor.trim()}` });
  if (filters.action.trim()) chips.push({ key: 'action', label: `Action: ${filters.action.trim()}` });
  return chips;
}
