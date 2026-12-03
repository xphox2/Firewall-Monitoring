/**
 * The bulk clean-up of orphaned IPSec tunnels —
 * POST /admin/api/ipsec/rollback-orphaned.
 *
 * An orphan is a tunnel with an end on a decommissioned device: retired
 * (the row is kept) or purged (the row is gone). Such a peer can never come
 * up, so the LIVE end's configuration is pure debt. The server rolls the live
 * end back and skips the dead one, advances a tunnel stuck mid-rollback, and
 * reports — never silently drops — what it cannot clean.
 *
 * The confirmation lists the orphans BEFORE the POST, computed here with the
 * server's own rule (handlers_ipsec.go `ipsecTunnelHasDeadEnd`): an end whose
 * device id is set and that is retired or absent from the device list.
 */

type Wire = Record<string, unknown>;

export interface OrphanTunnelInput {
  id: number;
  name: string;
  status?: string;
  a_device_id?: number;
  b_device_id?: number;
}

export interface OrphanDeviceInput {
  id: number;
  name: string;
  retired_at?: string | null;
}

export interface DeadEnd {
  side: 'A' | 'B';
  deviceId: number;
  /** The device's name; null for a purged device (its row is gone). */
  name: string | null;
  reason: 'retired' | 'deleted';
}

export interface OrphanTunnel {
  id: number;
  name: string;
  status: string;
  deadEnds: DeadEnd[];
  /** Already rolled back: the server reports it and changes nothing. */
  alreadyClean: boolean;
}

/**
 * The orphaned tunnels, the ones the server will act on first. The device
 * list must be the UNSCOPED one (retired devices included): a device absent
 * from it reads as purged.
 */
export function orphanedTunnels(
  tunnels: OrphanTunnelInput[],
  devices: OrphanDeviceInput[],
): OrphanTunnel[] {
  const byId = new Map(devices.map((d) => [d.id, d]));
  const out: OrphanTunnel[] = [];
  for (const t of tunnels) {
    const deadEnds: DeadEnd[] = [];
    for (const [side, id] of [
      ['A', t.a_device_id],
      ['B', t.b_device_id],
    ] as const) {
      if (!id) continue;
      const device = byId.get(id);
      if (!device) deadEnds.push({ side, deviceId: id, name: null, reason: 'deleted' });
      else if (device.retired_at) deadEnds.push({ side, deviceId: id, name: device.name, reason: 'retired' });
    }
    if (deadEnds.length === 0) continue;
    const status = t.status ?? '';
    out.push({ id: t.id, name: t.name, status, deadEnds, alreadyClean: status === 'rolled_back' });
  }
  return out.sort((a, b) => Number(a.alreadyClean) - Number(b.alreadyClean) || a.name.localeCompare(b.name));
}

/** "end B (fw-branch, retired)" / "end A (device #12, deleted)". */
export function deadEndText(end: DeadEnd): string {
  return `end ${end.side} (${end.name ?? `device #${end.deviceId}`}, ${end.reason})`;
}

export interface OrphanSkippedEnd {
  end: number;
  deviceId: number;
  reason: string;
}

export interface OrphanReportRow {
  tunnelId: number;
  name: string;
  status: string;
  action: string;
  error: string;
  skippedEnds: OrphanSkippedEnd[];
  commands: string[];
  discovered: number;
}

export interface OrphanReport {
  rows: OrphanReportRow[];
  summary: { orphans: number; rollingBack: number; manual: number; discovering: number };
}

function asObject(value: unknown): Wire {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Wire) : {};
}

function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function normaliseOrphanReport(raw: unknown): OrphanReport {
  const body = asObject(raw);
  const rows = asArray(body.tunnels).map((row) => {
    const r = asObject(row);
    return {
      tunnelId: Number(r.tunnel_id) || 0,
      name: typeof r.name === 'string' ? r.name : '',
      status: typeof r.status === 'string' ? r.status : '',
      action: typeof r.action === 'string' ? r.action : '',
      error: typeof r.error === 'string' ? r.error : '',
      skippedEnds: asArray(r.skipped_ends).map((e) => {
        const end = asObject(e);
        return {
          end: Number(end.end) || 0,
          deviceId: Number(end.device_id) || 0,
          reason: typeof end.skip_reason === 'string' ? end.skip_reason : '',
        };
      }),
      commands: asArray(r.commands).filter((c): c is string => typeof c === 'string'),
      discovered: asArray(r.discovered).length,
    };
  });
  const summary = asObject(body.summary);
  return {
    rows,
    summary: {
      orphans: Number(summary.orphans) || rows.length,
      rollingBack: Number(summary.rolling_back) || 0,
      manual: Number(summary.needs_manual_cleanup) || 0,
      discovering: Number(summary.discovering) || 0,
    },
  };
}

export type OrphanActionTone = 'ok' | 'progress' | 'warn' | 'crit';

/** The words and the colour of what the server did with one tunnel. */
export function orphanAction(action: string): { label: string; tone: OrphanActionTone } {
  switch (action) {
    case 'rolled_back':
      return { label: 'Rolled back', tone: 'ok' };
    case 'already_clean':
      return { label: 'Already clean', tone: 'ok' };
    case 'rolling_back':
      return { label: 'Rolling back', tone: 'progress' };
    case 'discovering':
      return { label: 'Asking the device', tone: 'progress' };
    case 'in_flight':
      return { label: 'Busy — retry later', tone: 'warn' };
    case 'discovery_partial':
      return { label: 'Partly located', tone: 'warn' };
    case 'needs_manual_cleanup':
      return { label: 'Clean by hand', tone: 'warn' };
    case 'rollback_failed':
      return { label: 'Rollback failed', tone: 'crit' };
    case 'discovery_failed':
      return { label: 'Device did not answer', tone: 'crit' };
    case 'error':
      return { label: 'Error', tone: 'crit' };
    default:
      return { label: action ? action.replace(/_/g, ' ') : 'Unknown', tone: 'warn' };
  }
}

/** Whether running the clean-up again can move this tunnel further. */
export function orphanNeedsRerun(action: string): boolean {
  return action === 'discovering' || action === 'in_flight' || action === 'discovery_partial';
}
