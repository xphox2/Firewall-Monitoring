/**
 * The collector probes: their lifecycle states, the list's filters and the
 * data totals the console shows.
 *
 * The wire shapes come from the Go handlers:
 *
 *   - `internal/api/handlers/handlers_probes.go` — the list, the create, the
 *     update (PUT /admin/api/probes/:id), the delete, the batched per-probe
 *     stats (GET /admin/api/probes/stats?ids=…) and the orphan-safe global
 *     totals (GET /admin/api/probes/stats/global);
 *   - `internal/models/models.go` — `models.Probe`.
 */

/** The probes' wire shape (models.Probe, redacted). */
export interface ProbeRecord {
  id: number;
  name: string;
  description?: string;
  site_id?: number | null;
  site?: { id: number; name: string } | null;
  listen_address?: string;
  listen_port?: number;
  enabled?: boolean;
  status: string;
  approval_status: string;
  rejected_reason?: string;
  decommissioned_at?: string | null;
  /** The collector's build; "" means too old to report it. */
  agent_version?: string;
  last_seen?: string;
  last_data_received?: string;
  /** The TFTP address the FortiGates use to reach this collector. */
  tftp_server_ip?: string;
  registration_key?: string;
}

/** One probe's stored-row counts (GET /admin/api/probes/stats). */
export interface ProbeStats {
  probe_id: number;
  syslog: number;
  traps: number;
  flows: number;
  pings: number;
  /** The names of the figures that came from planner statistics. */
  approx?: string[];
}

/** The running totals of every probe's telemetry (GET /admin/api/probes/stats/global). */
export interface ProbeGlobalStats {
  syslog: number;
  traps: number;
  flows: number;
  pings: number;
  syslog_last_hour: number;
  traps_last_hour: number;
  flows_last_hour: number;
  pings_last_hour: number;
  /** The all-time totals are estimates from the planner's statistics. */
  approx?: boolean;
}

/** The filters the probe list offers. */
export type ProbeFilter = 'all' | 'pending' | 'approved' | 'rejected' | 'decommissioned';

export const PROBE_FILTERS: Array<{ id: ProbeFilter; label: string }> = [
  { id: 'all', label: 'All' },
  { id: 'pending', label: 'Pending' },
  { id: 'approved', label: 'Approved' },
  { id: 'rejected', label: 'Rejected' },
  { id: 'decommissioned', label: 'Decommissioned' },
];

/**
 * A probe's lifecycle state.
 *
 * A decommissioned probe is retired but its data is preserved, so it lives
 * under its own tab and is hidden from the active ones.
 */
export function probeState(probe: ProbeRecord): ProbeFilter {
  if (probe.decommissioned_at) return 'decommissioned';
  const approval = probe.approval_status || 'pending';
  if (approval === 'approved') return 'approved';
  if (approval === 'rejected') return 'rejected';
  return 'pending';
}

/**
 * The probes a filter shows.
 *
 * The decommissioned ones are hidden from the active tabs — they live under
 * their own tab — while their data still counts in the totals.
 */
export function filterProbes(probes: ProbeRecord[], filter: ProbeFilter): ProbeRecord[] {
  const list = probes ?? [];
  if (filter === 'decommissioned') {
    return list.filter((p) => Boolean(p.decommissioned_at));
  }
  const active = list.filter((p) => !p.decommissioned_at);
  if (filter === 'all') return active;
  return active.filter((p) => probeState(p) === filter);
}

/** How many probes each filter holds. */
export function probeFilterCounts(
  probes: ProbeRecord[],
): Record<ProbeFilter, number> {
  const list = probes ?? [];
  return {
    all: list.filter((p) => !p.decommissioned_at).length,
    pending: list.filter((p) => probeState(p) === 'pending').length,
    approved: list.filter((p) => probeState(p) === 'approved').length,
    rejected: list.filter((p) => probeState(p) === 'rejected').length,
    decommissioned: list.filter((p) => probeState(p) === 'decommissioned').length,
  };
}

/**
 * The collector's build.
 *
 * "unknown" rather than a blank or a guess: it means a collector too old to
 * report its build, which is a real answer — and the one worth being able to
 * see.
 */
export function agentVersion(probe: ProbeRecord): string {
  return probe.agent_version && probe.agent_version.trim() ? probe.agent_version : 'unknown';
}

/** The site's name, when the probe has one. */
export function probeSiteName(probe: ProbeRecord): string {
  return probe.site?.name ?? '';
}

/**
 * The ids the per-probe stats are requested for.
 *
 * Only the APPROVED, non-decommissioned probes: a retired probe's card is
 * not shown, and its data still counts in the global totals.
 */
export function statsProbeIds(probes: ProbeRecord[]): number[] {
  return (probes ?? [])
    .filter((p) => p.approval_status === 'approved' && !p.decommissioned_at)
    .map((p) => p.id);
}

/** The stats by probe id. */
export function probeStatsMap(rows: ProbeStats[] | undefined | null): Map<number, ProbeStats> {
  const map = new Map<number, ProbeStats>();
  for (const row of rows ?? []) map.set(row.probe_id, row);
  return map;
}

/** Whether a figure came from planner statistics (so it is approximate). */
export function isApprox(stats: ProbeStats | undefined, key: string): boolean {
  return Boolean(stats?.approx && stats.approx.includes(key));
}

/**
 * The draft of a probe's editable fields.
 *
 * The server accepts `name`, `site_id`, `description` and `tftp_server_ip`
 * (handlers_probes.go:179), and validates the site (it must exist) and the
 * listen port.
 */
export interface ProbeDraft {
  name: string;
  site_id: number;
  description: string;
  tftp_server_ip: string;
}

/** The draft of an existing probe. */
export function probeDraft(probe: ProbeRecord): ProbeDraft {
  return {
    name: probe.name ?? '',
    site_id: probe.site_id ?? 0,
    description: probe.description ?? '',
    tftp_server_ip: probe.tftp_server_ip ?? '',
  };
}

/** The body of PUT /admin/api/probes/:id. */
export function probeUpdateBody(draft: ProbeDraft): Record<string, unknown> {
  return {
    name: draft.name.trim(),
    site_id: draft.site_id || 0,
    description: draft.description.trim(),
    tftp_server_ip: draft.tftp_server_ip.trim(),
  };
}

/** Whether a draft can be saved. */
export function probeDraftValid(draft: ProbeDraft): boolean {
  return draft.name.trim().length > 0;
}

/**
 * The help of the TFTP field.
 *
 * The FortiGates use it as the TFTP server argument when a configuration
 * backup is triggered, so it has to be the address the DEVICE can reach the
 * collector at — not the collector's own idea of its address.
 */
export const TFTP_HELP =
  'The address the FortiGates use to reach this collector for TFTP configuration backups. Leave blank to fall back to per-device auto-detection.';

/**
 * The warning the operator gets before a key is rotated.
 *
 * The old key stops working IMMEDIATELY, so a collector that has not been
 * given the new one is locked out until it is.
 */
export const REGENERATE_KEY_WARNING =
  'The current key stops working immediately; the running collector is locked out until it is given the new key.';
