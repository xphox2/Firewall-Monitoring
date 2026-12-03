/**
 * Why a device shows "No data" — GET /admin/api/dashboard/diag.
 *
 * The server counts each active device's system_status rows and reads the
 * latest one. The inventory's "No data" cells open these numbers, so an
 * operator can tell "the collector never sent a status row" from "it did,
 * but long ago" from "the device is assigned no collector at all".
 */

type Wire = Record<string, unknown>;

export interface DeviceDiag {
  deviceId: number;
  name: string;
  ipAddress: string;
  status: string;
  lastPolled: string | null;
  probeId: number | null;
  statusRows: number;
  latestCpu: number;
  latestMem: number;
  latestTime: string | null;
}

function validTime(value: unknown): string | null {
  // Go's zero time means "never".
  return typeof value === 'string' && value && !value.startsWith('0001-') ? value : null;
}

export function normaliseDeviceDiag(raw: unknown): DeviceDiag[] {
  return (Array.isArray(raw) ? raw : [])
    .map((row) => {
      const r = (row && typeof row === 'object' ? row : {}) as Wire;
      const probe = Number(r.probe_id);
      return {
        deviceId: Number(r.device_id) || 0,
        name: typeof r.name === 'string' ? r.name : '',
        ipAddress: typeof r.ip_address === 'string' ? r.ip_address : '',
        status: typeof r.status === 'string' ? r.status : '',
        lastPolled: validTime(r.last_polled),
        probeId: Number.isFinite(probe) && probe > 0 ? probe : null,
        statusRows: Number(r.status_rows) || 0,
        latestCpu: Number(r.latest_cpu) || 0,
        latestMem: Number(r.latest_mem) || 0,
        latestTime: validTime(r.latest_time),
      };
    })
    .filter((row) => row.deviceId > 0);
}

export function diagForDevice(rows: DeviceDiag[], deviceId: number): DeviceDiag | null {
  return rows.find((row) => row.deviceId === deviceId) ?? null;
}

/** A status row older than this is stale: the collector polls every minute. */
export const DIAG_STALE_MS = 15 * 60_000;

export type DiagVerdict = 'no-collector' | 'never-reported' | 'stale' | 'reporting';

/** The likeliest reason the cell has no data, from the counts. */
export function diagVerdict(diag: DeviceDiag, now = Date.now()): DiagVerdict {
  if (diag.statusRows === 0) return diag.probeId == null ? 'no-collector' : 'never-reported';
  const latest = diag.latestTime ? Date.parse(diag.latestTime) : NaN;
  if (Number.isNaN(latest) || now - latest > DIAG_STALE_MS) return 'stale';
  return 'reporting';
}

export function diagVerdictText(verdict: DiagVerdict): string {
  switch (verdict) {
    case 'no-collector':
      return 'No collector is assigned to this device, so nothing polls it. Assign a collector in the device editor.';
    case 'never-reported':
      return 'A collector is assigned but has never sent a status row for this device. Check that the collector is online and can reach the device over SNMP.';
    case 'stale':
      return 'The collector did report, but its latest status row is old. The device or the collector stopped answering.';
    case 'reporting':
      return 'Status rows are arriving. The list refreshes once a minute, so the cell should fill on its next refresh.';
  }
}
