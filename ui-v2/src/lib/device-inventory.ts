/**
 * The device inventory's live columns.
 *
 * The device LIST endpoint (`GET /admin/api/devices`) carries the device's
 * own configuration — its name, address, vendor, site and probe — but not the
 * live telemetry. V1 filled the CPU / memory / session columns from the
 * dashboard composite (`GET /admin/api/dashboard`, whose `enrichments` map
 * holds one row per device), and the console still exposes it:
 * internal/api/handlers/handlers_dashboard.go — GetDashboardAll, ~:845-1050.
 *
 * The per-device alert indicator comes from the device's own alert-config
 * row (`GET /admin/api/devices/:id/alert-config`): a device with NO row
 * inherits the global thresholds and carries no indicator, a row with
 * `alerts_enabled: false` is muted, and any other row is a custom override
 * (V1: cmd/api/static/js/admin-main.js:669-694).
 */

import { formatDateTime } from '@/lib/utils';

/** One device's enrichment, as the dashboard composite reports it. */
export interface DeviceEnrichment {
  device_id?: number;
  has_status?: boolean;
  status_time?: string | null;
  status_rows?: number;
  cpu_usage?: number;
  memory_usage?: number;
  session_count?: number;
  iface_total?: number;
  iface_up?: number;
  iface_down?: number;
  vpn_total?: number;
  vpn_up?: number;
  ha_mode?: string;
  ha_members?: number;
}

/** A device's alert-config row. */
export interface DeviceAlertConfigRow {
  id?: number;
  device_id?: number;
  policy_id?: number | null;
  alerts_enabled?: boolean;
  cpu_threshold?: number;
  memory_threshold?: number;
  disk_threshold?: number;
  session_threshold?: number;
}

/**
 * The enrichment map, keyed by device id.
 *
 * The server keys it by the device id as a STRING (JSON object keys are
 * strings), so the lookup is by string too.
 */
export function parseEnrichments(payload: unknown): Record<string, DeviceEnrichment> {
  if (!payload || typeof payload !== 'object') return {};
  const rec = payload as Record<string, unknown>;
  // The dashboard composite nests the map under `enrichments`; a caller that
  // already unwrapped it passes the map itself.
  const source =
    rec.enrichments && typeof rec.enrichments === 'object'
      ? (rec.enrichments as Record<string, unknown>)
      : rec;
  const out: Record<string, DeviceEnrichment> = {};
  for (const [key, value] of Object.entries(source)) {
    if (!value || typeof value !== 'object') continue;
    if (!/^\d+$/.test(key)) continue;
    out[key] = value as DeviceEnrichment;
  }
  return out;
}

/** The tone of a usage percentage: V1's 60 / 80 thresholds. */
export type UsageTone = 'ok' | 'warn' | 'crit';

export function usageTone(pct: number | null | undefined): UsageTone {
  const v = Number(pct);
  if (!isFinite(v)) return 'ok';
  if (v >= 80) return 'crit';
  if (v >= 60) return 'warn';
  return 'ok';
}

/**
 * The tooltip of a live column.
 *
 * V1 put the record count and the last poll in the title, so an operator
 * could tell "the device reports 0%" from "the collector never reported"
 * (cmd/api/static/js/admin-main.js:696-732).
 */
export function enrichmentTooltip(e: DeviceEnrichment | undefined): string {
  if (!e) return 'No telemetry recorded for this device yet.';
  const rows = e.status_rows ?? 0;
  if (!e.has_status) {
    return `${rows} system_status record(s) — check the collector logs.`;
  }
  const last = e.status_time ? formatDateTime(e.status_time) : 'unknown';
  return `Last: ${last} | ${rows} record(s)`;
}

/** The alert indicator of a device, or null when it carries none. */
export type AlertIndicator = 'muted' | 'custom';

export function alertIndicator(
  cfg: DeviceAlertConfigRow | undefined | null,
): AlertIndicator | null {
  if (!cfg) return null;
  // No row means "inherits the global thresholds" — nothing to show.
  if (!cfg.id) return null;
  return cfg.alerts_enabled === false ? 'muted' : 'custom';
}

/** The name of the probe that polls a device, or null. */
export function probeName(
  device: { probe?: { name?: string } | null } | null | undefined,
): string | null {
  const name = device?.probe?.name;
  return name && name.trim() ? name : null;
}

/** The name of the site a device belongs to, or null. */
export function siteName(
  device: { site?: { name?: string } | null } | null | undefined,
): string | null {
  const name = device?.site?.name;
  return name && name.trim() ? name : null;
}
