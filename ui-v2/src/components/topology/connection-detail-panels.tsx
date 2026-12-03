import { Fragment, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Cable, ChevronDown, ChevronRight, ShieldCheck } from 'lucide-react';
import { apiFetch } from '@/lib/api';
import {
  cn,
  formatBytes,
  formatCompactNumber,
  formatDateTime,
  formatNumber,
  formatRelativeTime,
} from '@/lib/utils';
import { formatBitsPerSecond } from '@/lib/chart';
import { bucketSeconds } from '@/lib/chart';
import { formatUpDuration, tunnelCountersObserved, tunnelUpSeconds } from '@/lib/topology';
import {
  CONNECTION_TRAFFIC_RANGES,
  bridgeSubtitle,
  buildTunnelPathModel,
  countLogicalTunnels,
  discoveryMethodLabel,
  groupSideTunnels,
  headlineBytes,
  pairLinkInterfaces,
  tunnelClaim,
  type TunnelClaim,
  type TunnelRowLike,
  type TunnelTraffic,
} from '@/lib/connections';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { DetailSection } from '@/components/ui/detail-section';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import { useFilterLoad } from '@/lib/use-filter-load';
import { ConnectionBridge } from '@/components/topology/connection-bridge';
import { ConnectionFlowAnalysis } from '@/components/topology/connection-flow-analysis';
import { LinkTelemetryChart } from '@/components/topology/link-telemetry-chart';
import { BandwidthViewToggle } from '@/components/devices/bandwidth-chart';
import { bandwidthSeries, type BandwidthView } from '@/lib/device-charts';

/**
 * How often the open detail re-reads itself. The classic detail page did the
 * same every 30 s while its tab was visible; TanStack Query pauses an
 * interval while the page is hidden, which is the same gate.
 */
export const CONNECTION_REFRESH_MS = 30_000;

export interface TunnelRow extends TunnelRowLike {
  id?: number;
  tunnel_name: string;
  tunnel_type?: string;
  interface_name?: string;
  mode?: string;
  /** When the server last saw this row report "up" (an observation, not a counter). */
  last_up_at?: string | null;
}

export interface InterfaceRow {
  device_id?: number;
  device_name?: string;
  if_name?: string;
  if_index?: number;
  ip_address?: string;
  subnet?: string;
  kind?: string;
  vlan_id?: number;
  parent?: string;
  speed?: number;
  status?: string;
  in_bytes?: number;
  out_bytes?: number;
  in_errors?: number;
  out_errors?: number;
}

export interface OverlayRow {
  device_id?: number;
  device_name?: string;
  type?: string;
  name?: string;
  vni?: number;
  carrier_iface?: string;
  dest_port?: number;
  remote_vteps?: string[] | null;
  /** The overlay's own interface_stats index, when it has one. */
  if_index?: number;
  status?: string;
  in_bytes?: number;
  out_bytes?: number;
}

export interface EvidenceRow {
  tier?: string;
  device_id?: number;
  device_name?: string;
  fresh?: boolean;
  local_if_name?: string;
  local_if_index?: number;
  remote_mac?: string;
  remote_ip?: string;
  remote_port?: string;
  remote_sysname?: string;
  vlan_id?: number;
  timestamp?: string;
  note?: string;
}

export interface Phase2Row {
  source_tunnel?: string;
  dest_tunnel?: string;
  source_phase1?: string;
  dest_phase1?: string;
  local_subnet?: string;
  remote_subnet?: string;
  source_status?: string;
  dest_status?: string;
  src_bytes_in?: number;
  src_bytes_out?: number;
  dst_bytes_in?: number;
  dst_bytes_out?: number;
  src_uptime?: number;
  dst_uptime?: number;
}

export interface ConnectionDetail {
  connection?: {
    id: number;
    name?: string;
    connection_type?: string;
    status?: string;
    latency?: number;
    source_device_id?: number;
    dest_device_id?: number;
    source_device?: { id?: number; name?: string; ip_address?: string; vendor?: string };
    dest_device?: { id?: number; name?: string; ip_address?: string; vendor?: string };
    auto_detected?: boolean;
    match_method?: string;
    tunnel_names?: string;
    source_if_name?: string;
    dest_if_name?: string;
    vlan_ids?: string;
  };
  family?: string;
  source_tunnels?: TunnelRow[];
  dest_tunnels?: TunnelRow[];
  interfaces?: InterfaceRow[];
  overlays?: OverlayRow[];
  evidence?: EvidenceRow[];
  total_bytes_in?: number;
  total_bytes_out?: number;
  throughput_in?: number;
  throughput_out?: number;
  has_flow_data?: boolean;
  phase2_matches?: Phase2Row[];
  window_hours?: number;
  source_window?: { tunnel_name?: string; in_bytes?: number; out_bytes?: number };
  dest_window?: { tunnel_name?: string; in_bytes?: number; out_bytes?: number };
  /** Per-tunnel-name window deltas; absent when the end has none. */
  source_path_totals?: Record<string, { in_bytes?: number; out_bytes?: number }>;
  dest_path_totals?: Record<string, { in_bytes?: number; out_bytes?: number }>;
  source_provenance?: { shared_counter?: boolean; interleaved?: Record<string, boolean> };
  dest_provenance?: { shared_counter?: boolean; interleaved?: Record<string, boolean> };
}

interface TrafficPoint {
  bucket: string;
  bucket_ms: number;
  in_bytes: number;
  out_bytes: number;
  in_packets: number;
  out_packets: number;
}

const FAMILY_LABEL: Record<string, string> = {
  tunnel: 'VPN tunnel',
  overlay: 'Overlay (VXLAN / L3)',
  direct: 'Direct link',
  offnet: 'Off-net',
};

/**
 * "Up for" of one tunnel row. `tunnel_uptime` is a real duration on OPNsense
 * only: a FortiGate dial-up row carries the SA lifetime and a static one 0 or
 * 1, so anything else gets a dash and says why (tunnelUpSeconds).
 */
function UpFor({
  row,
  vendor,
}: {
  row: { tunnel_uptime?: number; status?: string };
  vendor: string | undefined;
}) {
  const seconds = tunnelUpSeconds(row, vendor);
  if (seconds === null) {
    return (
      <span
        className="text-text-faint"
        title="Not shown: only OPNsense reports how long a tunnel has been up. Other vendors send a configured lifetime here, not an age."
      >
        —
      </span>
    );
  }
  return <span>{formatUpDuration(seconds)}</span>;
}

/** A link to a device's page, or the plain name when the id is unknown. */
function DeviceLink({ id, name }: { id?: number; name: string }) {
  if (!id) return <>{name}</>;
  return (
    <Link to={`/devices/${id}`} className="text-accent-text hover:underline">
      {name}
    </Link>
  );
}

function StatusChip({ status }: { status?: string }) {
  const value = String(status ?? 'unknown').toLowerCase();
  const up = /up|online|active|ok|established/.test(value);
  const down = /down|offline|failed|error/.test(value);
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
        up
          ? 'bg-sig-ok/15 text-sig-ok-text'
          : down
            ? 'bg-sig-crit/15 text-sig-crit-text'
            : 'bg-bg-panel text-text-faint',
      )}
    >
      {status || 'unknown'}
    </span>
  );
}

export function ConnectionOverview({ detail }: { detail: ConnectionDetail | undefined }) {
  if (!detail) return <p className="p-6 text-center text-xs text-text-dim">Loading connection…</p>;
  const connection = detail.connection;
  const source = connection?.source_device;
  const dest = connection?.dest_device;
  const sourceName = source?.name || `Device #${connection?.source_device_id ?? '?'}`;
  const destName = dest?.name || `Device #${connection?.dest_device_id ?? '?'}`;
  const subtitle = bridgeSubtitle(connection);
  const method = discoveryMethodLabel(connection);
  const headline = headlineBytes(detail);
  const family = detail.family ?? '';

  return (
    <div className="space-y-4">
      {/* The bridge: the source and destination joined by a live link. */}
      <div>
        <ConnectionBridge
          sourceName={source?.name}
          destName={dest?.name}
          status={connection?.status}
          connectionType={connection?.connection_type}
        />
        {/*
          The port-to-port facts of an L2-inferred link: which port on which
          device, how the link was established, on which VLANs, and whether
          the evidence behind it has stopped arriving.
        */}
        {subtitle && (
          <div className="mt-1 flex flex-wrap items-center justify-center gap-2 text-[11px]">
            {subtitle.ports && (
              <span className="font-mono font-semibold text-text">
                <span className="font-normal text-text-faint">{sourceName}:</span>
                {subtitle.ports.source}
                <span className="mx-1 text-text-faint">↔</span>
                <span className="font-normal text-text-faint">{destName}:</span>
                {subtitle.ports.dest}
              </span>
            )}
            {subtitle.method && (
              <span className="rounded bg-accent/15 px-1.5 py-0.5 text-[10px] font-semibold text-accent-text">
                {subtitle.method}
              </span>
            )}
            {subtitle.vlans && (
              <span className="font-mono text-text-faint">VLAN {subtitle.vlans}</span>
            )}
            {subtitle.stale && (
              <span
                className="rounded bg-sig-warn/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-warn-text"
                title="The LLDP / MAC-table / ARP rows this link was inferred from have stopped arriving."
              >
                Stale evidence
              </span>
            )}
          </div>
        )}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span className="rounded bg-accent/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-accent-text">
          {FAMILY_LABEL[family] ?? (family || 'link')}
        </span>
        <StatusChip status={connection?.status} />
        <span className="font-mono text-[11px] text-text-dim">{connection?.connection_type}</span>
        {/* HOW the link was found: provisioned, matched by address, inferred… */}
        {method && (
          <span
            className="rounded border border-border px-1.5 py-0.5 text-[10px] font-semibold text-text-dim"
            title="How this link was discovered"
          >
            {method}
          </span>
        )}
        {connection?.latency ? (
          <span className="font-mono text-[11px] text-text-faint">
            {connection.latency.toFixed(1)} ms
          </span>
        ) : null}
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
        {[
          { label: 'Source', device: source, id: connection?.source_device_id, name: sourceName },
          { label: 'Destination', device: dest, id: connection?.dest_device_id, name: destName },
        ].map((endpoint) => (
          <div
            key={endpoint.label}
            className="rounded-lg border border-border bg-bg-panel px-3 py-2.5"
          >
            <div className="text-[10px] uppercase text-text-faint">{endpoint.label}</div>
            <div className="text-xs font-semibold text-text">
              <DeviceLink id={endpoint.device?.id ?? endpoint.id} name={endpoint.name} />
            </div>
            <div className="font-mono text-[11px] text-text-dim">
              {endpoint.device?.ip_address || '—'}
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
        {/* Direct links return before the throughput loop; showing 0 bps beside
            GB of cumulative traffic would be actively misleading. */}
        {family !== 'direct' && (
          <>
            <Kpi
              label="Throughput in"
              value={formatBitsPerSecond((detail.throughput_in ?? 0) * 8)}
              tone="text-accent"
            />
            <Kpi
              label="Throughput out"
              value={formatBitsPerSecond((detail.throughput_out ?? 0) * 8)}
              tone="text-accent"
            />
          </>
        )}
        <Kpi label={headline.inLabel} value={formatBytes(headline.inBytes)} title={headline.note} />
        <Kpi label={headline.outLabel} value={formatBytes(headline.outBytes)} title={headline.note} />
      </div>

      {detail.window_hours ? (
        <DetailSection
          title={`Window totals (${detail.window_hours}h, reset-safe)`}
          fields={[
            [
              'Source',
              detail.source_window
                ? `${formatBytes(detail.source_window.in_bytes ?? 0)} in · ${formatBytes(
                    detail.source_window.out_bytes ?? 0,
                  )} out`
                : '',
            ],
            [
              'Destination',
              detail.dest_window
                ? `${formatBytes(detail.dest_window.in_bytes ?? 0)} in · ${formatBytes(
                    detail.dest_window.out_bytes ?? 0,
                  )} out`
                : '',
            ],
          ]}
        />
      ) : null}

      <div className="flex flex-wrap items-center gap-3 text-[11px] text-text-dim">
        <span className={cn('flex items-center gap-1', detail.has_flow_data ? 'text-sig-ok-text' : '')}>
          <Activity className="h-3.5 w-3.5" />
          {detail.has_flow_data ? 'Flow telemetry available' : 'No flow telemetry in the window'}
        </span>
        <span className="flex items-center gap-1">
          <Cable className="h-3.5 w-3.5" />
          {/*
            What is counted depends on the family, and for tunnels it is the
            LOGICAL tunnel, not the row: one tunnel is reported as several
            rows (a FortiGate's SSH config row, its SNMP state row, one
            dial-up instance per connected peer) and each end reports its own.
          */}
          {family === 'direct'
            ? `${(detail.interfaces ?? []).length} interface(s)`
            : family === 'overlay' && (detail.overlays ?? []).length > 0
              ? `${(detail.overlays ?? []).length} overlay(s)`
              : `${countLogicalTunnels(detail.source_tunnels, detail.dest_tunnels)} tunnel(s)`}
        </span>
        {family === 'tunnel' && (
          <span className="flex items-center gap-1">
            <ShieldCheck className="h-3.5 w-3.5" />
            {(detail.phase2_matches ?? []).length} phase-2 match(es)
          </span>
        )}
      </div>
    </div>
  );
}

function Kpi({
  label,
  value,
  tone,
  title,
}: {
  label: string;
  value: string;
  tone?: string;
  title?: string;
}) {
  return (
    <div className="rounded-lg border border-border bg-bg-panel p-2.5" title={title}>
      <div className="text-[10px] uppercase text-text-faint">{label}</div>
      <div className={cn('mt-0.5 font-mono text-sm font-bold', tone ?? 'text-text')}>{value}</div>
    </div>
  );
}

/**
 * ONE end's tunnels, grouped by logical tunnel.
 *
 * A flat list shows one tunnel as several unrelated-looking rows (a config
 * row, a state row, a row per selector or per connected peer). Each group
 * carries the tunnel's own state, when it was last seen up, and - on demand -
 * its traffic as this device counted it.
 */
export function ConnectionTunnels({
  tunnels,
  side,
  deviceId,
  deviceName,
  vendor,
  agreed,
  carrier,
}: {
  tunnels: TunnelRow[] | undefined | null;
  side: 'source' | 'destination';
  /** The device these rows belong to, for the per-tunnel chart. */
  deviceId?: number;
  deviceName?: string;
  /** The device's vendor: it decides whether an uptime can be shown at all. */
  vendor?: string;
  /** The row names the server paired with the other end. */
  agreed?: Set<string>;
  /** The rows are an overlay's carrier tunnels. */
  carrier?: boolean;
}) {
  const groups = useMemo(() => groupSideTunnels(tunnels), [tunnels]);
  const [expanded, setExpanded] = useState<string | null>(null);

  if (groups.length === 0) {
    return (
      <p className="p-6 text-center text-xs text-text-faint">
        {carrier
          ? `No carrier tunnels reported on the ${side} device.`
          : `No tunnels reported on the ${side} device.`}
      </p>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
            <th scope="col" className="px-2 py-1.5">Tunnel</th>
            <th scope="col" className="px-2 py-1.5">Type</th>
            <th scope="col" className="px-2 py-1.5">Status</th>
            <th scope="col" className="px-2 py-1.5">Remote</th>
            <th scope="col" className="px-2 py-1.5">Local subnet</th>
            <th scope="col" className="px-2 py-1.5">Remote subnet</th>
            <th scope="col" className="px-2 py-1.5 text-right">In</th>
            <th scope="col" className="px-2 py-1.5 text-right">Out</th>
            <th scope="col" className="px-2 py-1.5 text-right">Up for</th>
          </tr>
        </thead>
        {groups.map((group) => {
          const open = expanded === group.key;
          return (
            <tbody key={group.key} className="border-b border-border/60">
              <tr>
                <th
                  scope="row"
                  colSpan={2}
                  className="px-2 py-1.5 text-left font-mono text-[11px] font-semibold text-text"
                >
                  <button
                    type="button"
                    aria-expanded={open}
                    disabled={!deviceId}
                    onClick={() => setExpanded(open ? null : group.key)}
                    className="inline-flex items-center gap-1 text-left hover:text-accent-text"
                    title="Show this tunnel's traffic"
                  >
                    {open ? (
                      <ChevronDown className="h-3 w-3 shrink-0" />
                    ) : (
                      <ChevronRight className="h-3 w-3 shrink-0" />
                    )}
                    {group.label}
                    {group.rows.length > 1 && (
                      <span className="font-normal text-text-faint">
                        ({group.rows.length} selectors)
                      </span>
                    )}
                  </button>
                </th>
                <td className="px-2 py-1.5">
                  <span className="flex flex-wrap items-center gap-1">
                    <ClaimCell claim={group.claim} who={deviceName || side} />
                    {/*
                      Not an uptime: the last time THIS system saw the tunnel
                      report "up". Shown on a tunnel that is not up, where
                      "when did it last work" is the question.
                    */}
                    {group.claim !== 'up' && group.lastUpAt && (
                      <span
                        className="rounded border border-border px-1 text-[9px] text-text-faint"
                        title={`Last seen up ${formatDateTime(group.lastUpAt)}`}
                      >
                        last up {formatRelativeTime(group.lastUpAt)}
                      </span>
                    )}
                  </span>
                </td>
                <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim" colSpan={6}>
                  {group.remoteIp || '—'}
                </td>
              </tr>
              {open && deviceId ? (
                <tr>
                  <td colSpan={9} className="bg-bg-panel/40 px-3 py-2.5">
                    <LinkTelemetryChart
                      source={{ kind: 'tunnel', deviceId, group: group.chartGroup }}
                      title={`${group.label} as ${deviceName || `the ${side} device`} counted it`}
                    />
                  </td>
                </tr>
              ) : null}
              {group.rows.map((tunnel, idx) => (
                <tr key={`${tunnel.tunnel_name}-${idx}`}>
                  <td className="py-1 pl-6 pr-2 font-mono text-[10px] text-text-dim">
                    ↳ {tunnel.tunnel_name}
                    {agreed?.has(tunnel.tunnel_name) && (
                      <span
                        className="ml-1 rounded border border-border px-1 text-[9px] text-text-faint"
                        title="The other end reports the same path, and the server paired the two."
                      >
                        ↔ peer
                      </span>
                    )}
                  </td>
                  <td className="px-2 py-1 font-mono text-[10px] uppercase text-text-faint">
                    {tunnel.tunnel_type || '—'}
                  </td>
                  <td className="px-2 py-1">
                    <ClaimCell claim={tunnelClaim(tunnel)} who={deviceName || side} child />
                  </td>
                  <td className="px-2 py-1 font-mono text-[10px] text-text-dim">
                    {tunnel.remote_ip || '—'}
                  </td>
                  <td className="px-2 py-1 font-mono text-[10px] text-accent-text">
                    {tunnel.local_subnet || '—'}
                  </td>
                  <td className="px-2 py-1 font-mono text-[10px] text-sig-ok-text">
                    {tunnel.remote_subnet || '—'}
                  </td>
                  {/* A config row (or one whose "up" came from a dial-up
                      instance) counts nothing: a dash, never "0 B". */}
                  <td className="px-2 py-1 text-right font-mono text-[10px] text-text-dim">
                    {tunnelCountersObserved(tunnel) ? formatBytes(tunnel.bytes_in ?? 0) : '—'}
                  </td>
                  <td className="px-2 py-1 text-right font-mono text-[10px] text-text-dim">
                    {tunnelCountersObserved(tunnel) ? formatBytes(tunnel.bytes_out ?? 0) : '—'}
                  </td>
                  <td className="px-2 py-1 text-right font-mono text-[10px] text-text-faint">
                    <UpFor row={tunnel} vendor={vendor} />
                  </td>
                </tr>
              ))}
            </tbody>
          );
        })}
      </table>
    </div>
  );
}

/**
 * The connection's events: the alerts, traps and syslog of BOTH endpoints.
 *
 * `GET /admin/api/connections/:id/events?hours=` -
 * `GetConnectionEvents` (internal/api/handlers/handlers_connections.go) over
 * `GetConnectionEvents` (internal/database/devices.go), which merges the
 * alerts, the traps and the warning-level syslog of the two devices and
 * sorts them newest first.
 *
 * The legacy console's panel had the same table (diagram-panels.js:194-241).
 */
export interface ConnectionEventRow {
  timestamp?: string;
  source?: string;
  device_id?: number;
  severity?: string;
  type?: string;
  message?: string;
}

const EVENT_RANGES = [
  { hours: 1, label: '1h' },
  { hours: 6, label: '6h' },
  { hours: 24, label: '24h' },
  { hours: 168, label: '7d' },
] as const;

/** The server's event severities: critical / warning / info (and notice). */
function SeverityChip({ severity }: { severity?: string }) {
  const value = String(severity ?? '').toLowerCase();
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[9px] font-semibold uppercase',
        value === 'critical'
          ? 'bg-sig-crit/15 text-sig-crit-text'
          : value === 'warning'
            ? 'bg-sig-warn/15 text-sig-warn-text'
            : 'bg-bg-panel text-text-faint',
      )}
    >
      {severity || 'unknown'}
    </span>
  );
}

export function ConnectionEvents({
  connectionId,
  deviceNames,
}: {
  connectionId: number;
  /** The endpoint names, so a row says which device it came from. */
  deviceNames?: Map<number, string>;
}) {
  const [hours, setHours] = useState(24);
  const hostRef = useRef<HTMLDivElement | null>(null);

  const queryKey = ['connection-events', connectionId, hours];
  const query = useQuery({
    queryKey,
    // The signal goes to the request, so Cancel really aborts it.
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/connections/${connectionId}/events?hours=${hours}`, {
        signal,
      }),
    // A range switch keeps the previous rows under the overlay (Cancel).
    placeholderData: keepPreviousData,
    refetchInterval: CONNECTION_REFRESH_MS,
  });
  // V1's panel load: the previous rows stay under an overlay with Cancel; a
  // cancelled or failed switch puts the range back to the rows on screen and
  // says so, with Retry.
  const load = useFilterLoad({
    query,
    queryKey,
    filters: hours,
    restore: setHours,
    what: 'events',
    label: 'Loading events…',
  });
  const data = load.data;
  // The first load has no rows to keep, but it is cancellable too.
  const firstLoad = data === undefined && query.isFetching;

  const rows: ConnectionEventRow[] = Array.isArray(data) ? (data as ConnectionEventRow[]) : [];

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div
          className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1"
          role="group"
          aria-label="Events window"
        >
          {EVENT_RANGES.map((option) => (
            <button
              key={option.hours}
              type="button"
              aria-pressed={hours === option.hours}
              onClick={() => setHours(option.hours)}
              className={cn(
                'rounded px-2 py-1 font-mono text-[11px] font-medium',
                hours === option.hours
                  ? 'bg-accent text-on-accent'
                  : 'text-text-dim hover:text-text',
              )}
            >
              {option.label}
            </button>
          ))}
        </div>
      </div>

      <LoadNotice notice={load.notice} />

      <div className="fwmon-load-host" ref={hostRef}>
        {load.showError ? (
          <div
            role="alert"
            className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
          >
            <p>Could not load the events for this connection.</p>
            <button
              type="button"
              onClick={() => void query.refetch()}
              className="mt-1.5 rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold text-sig-crit-text hover:bg-sig-crit/10"
            >
              Retry
            </button>
          </div>
        ) : data === undefined ? (
          <p className="p-6 text-center text-xs text-text-dim">
            {firstLoad ? 'Loading events…' : 'Load cancelled.'}
          </p>
        ) : rows.length === 0 ? (
          <p className="p-6 text-center text-xs text-text-faint">
            No alerts, traps or syslog entries from either endpoint in this window.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                  <th scope="col" className="px-2 py-1.5">Time</th>
                  <th scope="col" className="px-2 py-1.5">Device</th>
                  <th scope="col" className="px-2 py-1.5">Source</th>
                  <th scope="col" className="px-2 py-1.5">Severity</th>
                  <th scope="col" className="px-2 py-1.5">Type</th>
                  <th scope="col" className="px-2 py-1.5">Message</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border/60">
                {rows.map((row, idx) => (
                  <tr key={`${row.timestamp}-${row.device_id}-${idx}`}>
                    <td className="px-2 py-1.5 font-mono text-[10px] text-text-faint">
                      {row.timestamp ? formatDateTime(row.timestamp) : '—'}
                    </td>
                    <td className="px-2 py-1.5 text-[11px] text-text">
                      {deviceNames?.get(row.device_id ?? -1) ?? `Device #${row.device_id ?? '?'}`}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-[10px] uppercase text-text-faint">
                      {row.source || '—'}
                    </td>
                    <td className="px-2 py-1.5">
                      <SeverityChip severity={row.severity} />
                    </td>
                    <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                      {row.type || '—'}
                    </td>
                    <td className="px-2 py-1.5 text-[11px] text-text-dim">{row.message || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <LoadingOverlay
          {...load.overlay}
          active={load.overlay.active || firstLoad}
          hostRef={hostRef}
        />
      </div>
    </div>
  );
}

function ClaimCell({ claim, who, child }: { claim: TunnelClaim | null; who: string; child?: boolean }) {
  if (claim === null) {
    return (
      <span className="text-[10px] text-text-faint" title={`${who} did not report this tunnel.`}>
        not reported
      </span>
    );
  }
  if (claim === '') {
    // Not DOWN: a config-derived row cannot observe liveness at all.
    return (
      <span
        className="text-text-faint"
        title={
          child
            ? 'This writer reads configuration and cannot observe liveness; the tunnel’s state is on the row above.'
            : 'This writer reads configuration and cannot observe liveness, so it reported no state.'
        }
      >
        —
      </span>
    );
  }
  return <StatusChip status={claim} />;
}

function TrafficCell({
  traffic,
  sourceName,
  destName,
}: {
  traffic: TunnelTraffic;
  sourceName: string;
  destName: string;
}) {
  if (traffic.bytes !== null) {
    const fromSource = traffic.origin === 'source';
    return (
      <span>
        {formatBytes(traffic.bytes)}{' '}
        <span
          className="rounded border border-border px-1 text-[9px] uppercase text-text-faint"
          title={`Reported by ${fromSource ? sourceName : destName}`}
        >
          {fromSource ? 'src' : 'dst'}
        </span>
      </span>
    );
  }
  if (traffic.shared) {
    return (
      <span
        className="text-text-faint"
        title="No per-path figure exists here: this device reports one counter series for the whole tunnel rather than one per selector, or two children share a single name. Use the tunnel's own total instead."
      >
        shared counter
      </span>
    );
  }
  return <span className="text-text-faint">—</span>;
}

/**
 * The paired path table: ONE group per logical tunnel, one line per path,
 * both ends' state on the same line (the legacy panel's Tunnels tab).
 *
 * The model - the pairing, "not reported", whose traffic figure it is - is
 * buildTunnelPathModel; this only draws it.
 */
export function ConnectionTunnelFamilies({ detail }: { detail: ConnectionDetail | undefined }) {
  const model = useMemo(() => buildTunnelPathModel(detail), [detail]);
  const [expanded, setExpanded] = useState<string | null>(null);

  if (!detail) return <p className="p-6 text-center text-xs text-text-dim">Loading tunnels…</p>;
  if (model.length === 0) {
    return (
      <p className="p-6 text-center text-xs text-text-faint">
        No tunnels reported for this connection.
      </p>
    );
  }

  const sourceName = detail.connection?.source_device?.name || 'Source';
  const destName = detail.connection?.dest_device?.name || 'Destination';
  const hours = detail.window_hours || 24;
  const sourceId = detail.connection?.source_device_id;
  const destId = detail.connection?.dest_device_id;

  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
            <th scope="col" className="px-2 py-1.5">Path</th>
            <th scope="col" className="px-2 py-1.5">{sourceName}</th>
            <th scope="col" className="px-2 py-1.5">{destName}</th>
            <th
              scope="col"
              className="px-2 py-1.5 text-right"
              title={`Bytes over the last ${hours}h, from per-poll deltas - not a lifetime counter. The tag names which end reported it; the two ends count differently and are not expected to agree.`}
            >
              Traffic ({hours}h)
            </th>
            <th scope="col" className="px-2 py-1.5">Remote IP</th>
          </tr>
        </thead>
        {model.map((group) => (
          <tbody key={group.key} className="border-b border-border/60">
            <tr>
              <th scope="row" className="px-2 py-1.5 text-left font-mono text-[11px] font-semibold text-text">
                <button
                  type="button"
                  aria-expanded={expanded === group.key}
                  onClick={() => setExpanded(expanded === group.key ? null : group.key)}
                  className="inline-flex items-center gap-1 text-left hover:text-accent-text"
                  title="Show this tunnel's traffic as each end counted it"
                >
                  {expanded === group.key ? (
                    <ChevronDown className="h-3 w-3 shrink-0" />
                  ) : (
                    <ChevronRight className="h-3 w-3 shrink-0" />
                  )}
                  {group.label}
                  {group.paths.length > 1 ? (
                    <span className="font-normal text-text-faint">({group.paths.length} paths)</span>
                  ) : null}
                </button>
              </th>
              <td className="px-2 py-1.5">
                <ClaimCell claim={group.sourceClaim} who={sourceName} />
              </td>
              <td className="px-2 py-1.5">
                <ClaimCell claim={group.destClaim} who={destName} />
              </td>
              <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                <TrafficCell traffic={group.traffic} sourceName={sourceName} destName={destName} />
              </td>
              <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                {group.remoteIps.join(' ↔ ') || '—'}
              </td>
            </tr>
            {expanded === group.key ? (
              <tr>
                <td colSpan={5} className="bg-bg-panel/40 px-3 py-2.5">
                  {/*
                    One chart per END, not one for the tunnel: the two devices
                    count differently, and each is asked for the tunnel by the
                    name IT knows it by.
                  */}
                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                    {sourceId && group.sourceChartGroup ? (
                      <LinkTelemetryChart
                        source={{ kind: 'tunnel', deviceId: sourceId, group: group.sourceChartGroup }}
                        title={`As ${sourceName} counted it`}
                      />
                    ) : (
                      <p className="text-[11px] text-text-faint">
                        {sourceName} did not report this tunnel, so it has no chart for it.
                      </p>
                    )}
                    {destId && group.destChartGroup ? (
                      <LinkTelemetryChart
                        source={{ kind: 'tunnel', deviceId: destId, group: group.destChartGroup }}
                        title={`As ${destName} counted it`}
                      />
                    ) : (
                      <p className="text-[11px] text-text-faint">
                        {destName} did not report this tunnel, so it has no chart for it.
                      </p>
                    )}
                  </div>
                </td>
              </tr>
            ) : null}
            {group.paths.map((path, idx) => (
              <tr key={`${path.source?.tunnel_name ?? ''}|${path.dest?.tunnel_name ?? ''}|${idx}`}>
                <td className="py-1 pl-6 pr-2 font-mono text-[10px] text-text-faint">
                  ↳ {path.localSubnet} ↔ {path.remoteSubnet}
                  {path.inferred ? (
                    <span
                      className="ml-1 text-[9px] text-text-faint"
                      title="The server did not pair these two rows, so this pairing was inferred from mirrored selectors."
                    >
                      inferred
                    </span>
                  ) : null}
                </td>
                <td className="px-2 py-1">
                  <ClaimCell
                    claim={path.source ? tunnelClaim(path.source) : null}
                    who={sourceName}
                    child
                  />
                </td>
                <td className="px-2 py-1">
                  <ClaimCell claim={path.dest ? tunnelClaim(path.dest) : null} who={destName} child />
                </td>
                <td className="px-2 py-1 text-right font-mono text-[10px] text-text-dim">
                  <TrafficCell traffic={path.traffic} sourceName={sourceName} destName={destName} />
                </td>
                <td />
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}

const L2_TIER_LABEL: Record<string, string> = { lldp: 'LLDP', fdb: 'MAC table', arp: 'ARP' };

function interfaceMeta(iface: InterfaceRow): string {
  const bits: string[] = [];
  if (iface.kind) bits.push(iface.kind);
  if (iface.vlan_id) bits.push(`VLAN ${iface.vlan_id}`);
  if (iface.parent) bits.push(`↳ ${iface.parent}`);
  return bits.join(' · ');
}

function InterfaceSide({
  title,
  deviceId,
  rows,
  rowKey,
  expanded,
  onToggle,
}: {
  title: string;
  deviceId?: number;
  rows: InterfaceRow[];
  rowKey: string;
  expanded: string | null;
  onToggle: (key: string) => void;
}) {
  return (
    <div className="min-w-0">
      <div className="mb-1 text-[11px] text-text-dim">
        <DeviceLink id={deviceId} name={title} />
      </div>
      {rows.length === 0 ? (
        <p className="px-0.5 py-1.5 text-[11px] text-text-faint">— no interfaces reported —</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                <th scope="col" className="px-2 py-1.5">Interface</th>
                <th scope="col" className="px-2 py-1.5">IP</th>
                <th scope="col" className="px-2 py-1.5">Speed</th>
                <th scope="col" className="px-2 py-1.5">Status</th>
                <th scope="col" className="px-2 py-1.5 text-right">In</th>
                <th scope="col" className="px-2 py-1.5 text-right">Out</th>
                <th scope="col" className="px-2 py-1.5 text-right">Errors</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {rows.map((iface, idx) => {
                const key = `${rowKey}-${iface.device_id}-${iface.if_index}-${idx}`;
                const open = expanded === key;
                const errors = (iface.in_errors ?? 0) + (iface.out_errors ?? 0);
                const meta = interfaceMeta(iface);
                const chartable = Boolean(iface.device_id) && (iface.if_index ?? 0) > 0;
                return (
                  <Fragment key={key}>
                    <tr>
                      <td className="px-2 py-1.5 font-mono text-[11px] text-text">
                        <button
                          type="button"
                          aria-expanded={open}
                          disabled={!chartable}
                          onClick={() => onToggle(key)}
                          className="inline-flex items-center gap-1 text-left hover:text-accent-text"
                          title={
                            chartable
                              ? "Show this interface's traffic"
                              : 'This interface has no counter series to chart.'
                          }
                        >
                          {open ? (
                            <ChevronDown className="h-3 w-3 shrink-0" />
                          ) : (
                            <ChevronRight className="h-3 w-3 shrink-0" />
                          )}
                          {iface.if_name || '—'}
                        </button>
                        {meta && <div className="pl-4 text-[10px] text-text-faint">{meta}</div>}
                      </td>
                      <td className="px-2 py-1.5 font-mono text-[10px] text-accent-text">
                        {iface.ip_address || '—'}
                      </td>
                      <td className="px-2 py-1.5 font-mono text-[10px] text-text-faint">
                        {iface.speed ? `${Math.round(iface.speed / 1_000_000)} Mbps` : '—'}
                      </td>
                      <td className="px-2 py-1.5">
                        <StatusChip status={iface.status} />
                      </td>
                      <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                        {formatBytes(iface.in_bytes ?? 0)}
                      </td>
                      <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                        {formatBytes(iface.out_bytes ?? 0)}
                      </td>
                      <td
                        className={cn(
                          'px-2 py-1.5 text-right font-mono text-[10px]',
                          errors > 0 ? 'text-sig-warn-text' : 'text-text-faint',
                        )}
                      >
                        {errors > 0 ? formatNumber(errors) : '—'}
                      </td>
                    </tr>
                    {open && chartable ? (
                      <tr>
                        <td colSpan={7} className="bg-bg-panel/40 px-3 py-2.5">
                          <LinkTelemetryChart
                            source={{
                              kind: 'interface',
                              deviceId: iface.device_id as number,
                              ifIndex: iface.if_index as number,
                            }}
                            title={`${iface.if_name ?? 'Interface'} on ${title}`}
                          />
                        </td>
                      </tr>
                    ) : null}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/**
 * A direct link's interfaces, paired the way the two devices share them:
 * device ↔ segment ↔ device. The pairing itself is pairLinkInterfaces.
 */
export function ConnectionInterfaces({ detail }: { detail: ConnectionDetail | undefined }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  const connection = detail?.connection;
  const pairing = useMemo(
    () =>
      pairLinkInterfaces(detail?.interfaces, {
        source_device_id: connection?.source_device_id,
        dest_device_id: connection?.dest_device_id,
        source_if_name: connection?.source_if_name,
        dest_if_name: connection?.dest_if_name,
      }),
    [detail?.interfaces, connection],
  );

  if (!detail) return <p className="p-6 text-center text-xs text-text-dim">Loading interfaces…</p>;
  if ((detail.interfaces ?? []).length === 0) {
    return (
      <p className="p-6 text-center text-xs text-text-faint">No interface telemetry for this link.</p>
    );
  }

  const sourceName = connection?.source_device?.name || 'Source';
  const destName = connection?.dest_device?.name || 'Destination';
  const toggle = (key: string) => setExpanded((current) => (current === key ? null : key));
  const sides = (source: InterfaceRow[], dest: InterfaceRow[], rowKey: string) => (
    <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
      <InterfaceSide
        title={sourceName}
        deviceId={connection?.source_device_id}
        rows={source}
        rowKey={`${rowKey}-s`}
        expanded={expanded}
        onToggle={toggle}
      />
      <InterfaceSide
        title={destName}
        deviceId={connection?.dest_device_id}
        rows={dest}
        rowKey={`${rowKey}-d`}
        expanded={expanded}
        onToggle={toggle}
      />
    </div>
  );
  const hasLeftover = pairing.leftover.source.length + pairing.leftover.dest.length > 0;

  return (
    <div className="space-y-3">
      {pairing.portLevel ? (
        <div className="rounded-lg border border-border bg-bg-card p-3">
          <div className="mb-2 flex flex-wrap items-center gap-2">
            <span className="text-[10px] uppercase tracking-wide text-text-faint">Link endpoints</span>
            {/*
              An L2 link can truthfully join two interfaces in different IP
              networks (a port bridged into another LAN). That is worth
              saying, because traffic will not route across it as it looks.
            */}
            {pairing.subnets.length > 1 ? (
              <span className="text-[11px] text-sig-warn-text">
                L3 subnets differ across this L2 link ({pairing.subnets.join(' vs ')})
              </span>
            ) : pairing.subnets.length === 1 ? (
              <span className="font-mono text-[11px] text-text-faint">{pairing.subnets[0]}</span>
            ) : null}
          </div>
          {sides(pairing.leftover.source, pairing.leftover.dest, 'ends')}
        </div>
      ) : (
        <>
          {pairing.segments.map((segment, index) => (
            <div
              key={`${segment.label}-${index}`}
              className="rounded-lg border border-border bg-bg-card p-3"
            >
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <span className="rounded border border-border bg-bg-panel px-2 py-0.5 font-mono text-[11px] font-semibold text-text">
                  {segment.label}
                </span>
                <span className="text-[10px] uppercase tracking-wide text-text-faint">
                  {segment.kind}
                </span>
                <span className="text-[11px] text-text-dim">
                  {sourceName} ↔ {destName}
                </span>
              </div>
              {sides(segment.source, segment.dest, `seg${index}`)}
            </div>
          ))}
          {hasLeftover && (
            <div className="rounded-lg border border-border bg-bg-card p-3">
              <div className="mb-2 text-[11px] text-text-dim">
                {pairing.segments.length > 0 ? 'Other interfaces' : 'Interfaces on this link'}
                {pairing.segments.length > 0 && (
                  <span className="ml-1 text-text-faint">(could not be paired to the other end)</span>
                )}
              </div>
              {sides(pairing.leftover.source, pairing.leftover.dest, 'rest')}
            </div>
          )}
        </>
      )}
    </div>
  );
}

/**
 * An overlay link: its overlay interfaces (VNI, carrier, VTEPs, counters and
 * a chart), then the carrier tunnel each end rides on - in the same tab, as
 * the classic panel had it, because the carrier's state is what explains an
 * overlay that is down.
 */
export function ConnectionOverlays({
  detail,
  agreed,
}: {
  detail: ConnectionDetail | undefined;
  /** The carrier row names the server paired with the other end, per side. */
  agreed?: { source: Set<string>; dest: Set<string> };
}) {
  if (!detail) return <p className="p-6 text-center text-xs text-text-dim">Loading overlays…</p>;
  const connection = detail.connection;
  return (
    <div className="space-y-4">
      <OverlayCards overlays={detail.overlays ?? []} />
      <section aria-label="Carrier tunnel" className="space-y-2">
        <h3 className="text-xs font-semibold text-text">
          Carrier tunnel{' '}
          <span className="font-normal text-text-faint">
            — the encrypted path the overlay rides on
          </span>
        </h3>
        <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
          <div className="min-w-0 space-y-1">
            <div className="text-[11px] text-text-faint">
              {connection?.source_device?.name || 'Source device'}
            </div>
            <ConnectionTunnels
              tunnels={detail.source_tunnels}
              side="source"
              deviceId={connection?.source_device_id}
              deviceName={connection?.source_device?.name}
              vendor={connection?.source_device?.vendor}
              agreed={agreed?.source}
              carrier
            />
          </div>
          <div className="min-w-0 space-y-1">
            <div className="text-[11px] text-text-faint">
              {connection?.dest_device?.name || 'Destination device'}
            </div>
            <ConnectionTunnels
              tunnels={detail.dest_tunnels}
              side="destination"
              deviceId={connection?.dest_device_id}
              deviceName={connection?.dest_device?.name}
              vendor={connection?.dest_device?.vendor}
              agreed={agreed?.dest}
              carrier
            />
          </div>
        </div>
      </section>
    </div>
  );
}

function OverlayCards({ overlays }: { overlays: OverlayRow[] }) {
  const [expanded, setExpanded] = useState<string | null>(null);
  if (overlays.length === 0) {
    return (
      <p className="px-1 py-2 text-xs text-text-faint">
        No overlay interface detail available — the configuration was not captured for these
        devices. The carrier tunnel is shown below.
      </p>
    );
  }
  return (
    <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
      {overlays.map((overlay, idx) => {
        const key = `${overlay.device_id}-${overlay.name}-${idx}`;
        const open = expanded === key;
        const chartable = Boolean(overlay.device_id) && (overlay.if_index ?? 0) > 0;
        const vteps = overlay.remote_vteps ?? [];
        return (
          <div key={key} className="rounded-lg border border-border bg-bg-panel px-2.5 py-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] font-semibold text-text">{overlay.name}</span>
              <StatusChip status={overlay.status} />
            </div>
            <div className="text-[10px] text-text-dim">
              <DeviceLink id={overlay.device_id} name={overlay.device_name || 'device'} />
            </div>
            <div className="font-mono text-[10px] text-text-dim">
              {overlay.type} · VNI {overlay.vni ?? '—'}
              {overlay.dest_port ? ` · UDP ${overlay.dest_port}` : ''}
              {overlay.carrier_iface ? ` · via ${overlay.carrier_iface}` : ''}
            </div>
            {vteps.length > 0 && (
              <div className="truncate font-mono text-[10px] text-text-faint" title={vteps.join(', ')}>
                VTEPs: {vteps.join(', ')}
              </div>
            )}
            <div className="mt-1 flex items-center justify-between gap-2 font-mono text-[10px] text-text-dim">
              <span>
                {formatBytes(overlay.in_bytes ?? 0)} in · {formatBytes(overlay.out_bytes ?? 0)} out
              </span>
              {chartable && (
                <button
                  type="button"
                  aria-expanded={open}
                  onClick={() => setExpanded(open ? null : key)}
                  className="rounded border border-border px-1.5 py-0.5 text-[10px] text-text-dim hover:text-text"
                >
                  {open ? 'Hide chart' : 'Chart'}
                </button>
              )}
            </div>
            {open && chartable ? (
              <div className="mt-2">
                <LinkTelemetryChart
                  source={{
                    kind: 'interface',
                    deviceId: overlay.device_id as number,
                    ifIndex: overlay.if_index as number,
                  }}
                  title={`${overlay.name} on ${overlay.device_name || 'device'}`}
                />
              </div>
            ) : null}
          </div>
        );
      })}
    </div>
  );
}

/**
 * Why the link is drawn: the L2 evidence of a direct link, or the phase-2
 * pairs of a tunnel. Which one applies follows the connection's family.
 */
export function ConnectionEvidence({ detail }: { detail: ConnectionDetail | undefined }) {
  if (!detail) return <p className="p-6 text-center text-xs text-text-dim">Loading evidence…</p>;
  const matches = detail.phase2_matches ?? [];
  const evidence = detail.evidence ?? [];
  const tunnelFamily = detail.family !== 'direct';
  const sourceVendor = detail.connection?.source_device?.vendor;
  const destVendor = detail.connection?.dest_device?.vendor;

  return (
    <div className="space-y-4">
      {!tunnelFamily && (
        <div>
          <h3 className="mb-1.5 text-xs font-semibold text-text">Discovery evidence (LLDP / MAC table / ARP)</h3>
          {evidence.length === 0 ? (
            <p className="text-[11px] text-text-faint">
              No link evidence for this connection — it has aged out, was configured manually, or
              the endpoints do not expose LLDP, their MAC table or their ARP cache. Evidence expires
              when a device stops reporting it, so an old link can outlive the rows that drew it.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                    <th scope="col" className="px-2 py-1.5">Tier</th>
                    <th scope="col" className="px-2 py-1.5">Reported by</th>
                    <th scope="col" className="px-2 py-1.5">Local port</th>
                    <th scope="col" className="px-2 py-1.5">Remote</th>
                    <th scope="col" className="px-2 py-1.5">VLAN</th>
                    <th scope="col" className="px-2 py-1.5">Age</th>
                    <th scope="col" className="px-2 py-1.5">Note</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {evidence.map((row, idx) => {
                    const tier = String(row.tier ?? '').toLowerCase();
                    return (
                      <tr key={`${row.tier}-${row.device_id}-${idx}`}>
                        <td className="px-2 py-1.5 font-mono text-[10px] text-accent">
                          {L2_TIER_LABEL[tier] ?? (row.tier || '—')}
                        </td>
                        <td className="px-2 py-1.5 text-[11px] text-text">
                          <DeviceLink
                            id={row.device_id}
                            name={row.device_name || `Device #${row.device_id ?? '?'}`}
                          />
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[10px] text-text">
                          {row.local_if_name || '—'}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                          {[row.remote_sysname, row.remote_port, row.remote_mac, row.remote_ip]
                            .filter(Boolean)
                            .join(' · ') || '—'}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                          {row.vlan_id ? row.vlan_id : '—'}
                        </td>
                        <td className="px-2 py-1.5 text-[10px]">
                          <span
                            className="inline-flex items-center gap-1"
                            title={row.timestamp ? formatDateTime(row.timestamp) : undefined}
                          >
                            <span
                              aria-hidden="true"
                              className={cn(
                                'inline-block h-1.5 w-1.5 rounded-full',
                                row.fresh ? 'bg-sig-ok' : 'bg-text-faint',
                              )}
                            />
                            <span className={row.fresh ? 'text-sig-ok-text' : 'text-text-faint'}>
                              {row.timestamp ? formatRelativeTime(row.timestamp) : row.fresh ? 'fresh' : 'stale'}
                            </span>
                          </span>
                        </td>
                        <td className="px-2 py-1.5 text-[10px] text-sig-warn-text">
                          {row.note || ''}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {tunnelFamily && (
        <div>
          <h3 className="mb-1.5 text-xs font-semibold text-text">Phase-2 correlation</h3>
          {matches.length === 0 ? (
            <p className="text-[11px] text-text-faint">
              No phase-2 selector pair matched between the two ends.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                    <th scope="col" className="px-2 py-1.5">Source ↔ destination</th>
                    <th scope="col" className="px-2 py-1.5">Selectors</th>
                    <th scope="col" className="px-2 py-1.5">Status</th>
                    <th scope="col" className="px-2 py-1.5 text-right">Up for (src / dst)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {matches.map((match, idx) => (
                    <tr key={`${match.source_tunnel}-${match.dest_tunnel}-${idx}`}>
                      <td className="px-2 py-1.5 font-mono text-[10px] text-text">
                        {match.source_tunnel} ↔ {match.dest_tunnel}
                      </td>
                      <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                        {match.local_subnet || '—'} → {match.remote_subnet || '—'}
                      </td>
                      <td className="px-2 py-1.5">
                        <span className="flex flex-wrap gap-1">
                          <StatusChip status={match.source_status} />
                          <StatusChip status={match.dest_status} />
                        </span>
                      </td>
                      <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-faint">
                        <UpFor
                          row={{ tunnel_uptime: match.src_uptime, status: match.source_status }}
                          vendor={sourceVendor}
                        />{' '}
                        /{' '}
                        <UpFor
                          row={{ tunnel_uptime: match.dst_uptime, status: match.dest_status }}
                          vendor={destVendor}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {(detail.source_provenance?.shared_counter || detail.dest_provenance?.shared_counter) && (
        <div className="rounded-lg border border-sig-warn/40 bg-sig-warn/10 px-3 py-2 text-[11px] text-sig-warn-text">
          One endpoint reports a single counter series across all of its phase-2 names, so
          per-selector byte totals cannot be attributed. Use the window totals above.
        </div>
      )}
    </div>
  );
}

const TRAFFIC_VIEW_TITLE: Record<BandwidthView, string> = {
  rate: 'throughput',
  total: 'transfer per bucket',
  mix: 'throughput and transfer',
};

// The ranges the traffic endpoint honours.
//
// `parseTrafficRangeHours` (internal/api/handlers/handlers_connections.go)
// accepts a NUMBER of hours - `strconv.ParseFloat` - and only the four legacy
// launch tokens as words. The console used to send the TOKENS ("6h"), which
// do not parse and silently fell back to the 24h window, so six of the ten
// windows served the wrong data.
export function ConnectionTraffic({
  connectionId,
  hasFlowData,
}: {
  connectionId: number;
  hasFlowData?: boolean;
}) {
  const queryClient = useQueryClient();
  const [rangeHours, setRangeHours] = useState(24);
  // Rate answers "how busy is it", transfer "how much moved", combined both
  // at once: the same buckets read three ways, with the device page's views.
  const [view, setView] = useState<BandwidthView>('rate');
  const range =
    CONNECTION_TRAFFIC_RANGES.find((option) => option.hours === rangeHours)?.value ??
    CONNECTION_TRAFFIC_RANGES[5].value;

  const queryKey = ['connection-traffic', connectionId, range];
  const { data, isLoading, isFetching, isPlaceholderData, isError, refetch } = useQuery({
    queryKey,
    queryFn: ({ signal }) =>
      apiFetch<TrafficPoint[]>(`/admin/api/connections/${connectionId}/traffic?range=${range}`, {
        signal,
      }),
    // The previous chart stays while a new range loads, and the chosen range
    // and mode survive the periodic refresh.
    placeholderData: keepPreviousData,
    refetchInterval: CONNECTION_REFRESH_MS,
  });

  const points = Array.isArray(data) ? data : [];

  const chart = useMemo(() => {
    const timestamps = points.map((point) => point.bucket_ms);
    const seconds = bucketSeconds(timestamps) || 3600;
    const inBytes = points.map((point) => Number(point.in_bytes) || 0);
    const outBytes = points.map((point) => Number(point.out_bytes) || 0);
    return {
      timestamps,
      inBytes,
      outBytes,
      inbound: inBytes.map((bytes) => (bytes * 8) / seconds),
      outbound: outBytes.map((bytes) => (bytes * 8) / seconds),
      totalIn: inBytes.reduce((sum, bytes) => sum + bytes, 0),
      totalOut: outBytes.reduce((sum, bytes) => sum + bytes, 0),
    };
  }, [points]);
  const drawn = useMemo(
    () =>
      bandwidthSeries(
        {
          timestamps: chart.timestamps,
          inRate: chart.inbound,
          outRate: chart.outbound,
          inBytes: chart.inBytes,
          outBytes: chart.outBytes,
        },
        view,
      ),
    [chart, view],
  );

  const rangeLabel =
    CONNECTION_TRAFFIC_RANGES.find((option) => option.hours === rangeHours)?.label ?? range;
  // A range switch in flight: the chart on screen is still the previous one.
  const switching = isFetching && isPlaceholderData;
  // The switch was cancelled: the pills name a range the chart does not show.
  const cancelled = isPlaceholderData && !isFetching && !isError;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-0.5 rounded-lg border border-border bg-bg-panel p-1">
            {CONNECTION_TRAFFIC_RANGES.map((option) => (
              <button
                key={option.value}
                type="button"
                aria-pressed={rangeHours === option.hours}
                onClick={() => setRangeHours(option.hours)}
                className={cn(
                  'rounded px-2 py-1 font-mono text-[11px] font-medium',
                  rangeHours === option.hours
                    ? 'bg-accent text-on-accent'
                    : 'text-text-dim hover:text-text',
                )}
              >
                {option.label}
              </button>
            ))}
          </div>
          <BandwidthViewToggle view={view} onViewChange={setView} label="Chart reading" />
        </div>
        <div className="flex gap-3 font-mono text-[11px] text-text-dim">
          <span>
            <span className="text-accent">{formatBytes(chart.totalIn)}</span> in
          </span>
          <span>
            <span className="text-sig-warn-text">{formatBytes(chart.totalOut)}</span> out
          </span>
        </div>
      </div>

      {isError && points.length === 0 ? (
        <div
          role="alert"
          className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <p>Could not load connection traffic.</p>
          <button
            type="button"
            onClick={() => void refetch()}
            className="mt-1.5 rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold text-sig-crit-text hover:bg-sig-crit/10"
          >
            Retry
          </button>
        </div>
      ) : (
        <div className="rounded-xl border border-border bg-bg-card p-3.5">
          <TimeSeriesChart
            title={`Connection ${TRAFFIC_VIEW_TITLE[view]} — ${rangeLabel}`}
            timestamps={chart.timestamps}
            series={drawn.series}
            kind={drawn.kind}
            isLoading={isLoading || switching}
            emptyMessage="No traffic data for this range."
            onCancelLoad={() => void queryClient.cancelQueries({ queryKey })}
            notice={
              isError
                ? {
                    message: 'The reload failed — showing the previous chart.',
                    onRetry: () => void refetch(),
                  }
                : cancelled
                  ? {
                      message: 'Cancelled — showing the previous range.',
                      onRetry: () => void refetch(),
                    }
                  : null
            }
          />
        </div>
      )}

      <div className="grid grid-cols-3 gap-2">
        <Kpi label="Samples" value={formatCompactNumber(points.length)} />
        <Kpi
          label="Peak in"
          value={formatBitsPerSecond(Math.max(0, ...chart.inbound))}
          tone="text-accent"
        />
        <Kpi
          label="Peak out"
          value={formatBitsPerSecond(Math.max(0, ...chart.outbound))}
          tone="text-sig-warn-text"
        />
      </div>

      <div className="border-t border-border pt-3">
        <ConnectionFlowAnalysis connectionId={connectionId} hasFlowData={hasFlowData} />
      </div>
    </div>
  );
}
