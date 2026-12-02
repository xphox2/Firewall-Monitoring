import { useMemo, useState } from 'react';
import { Link } from 'react-router';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { cn, formatBytes } from '@/lib/utils';
import { FilterBar, FilterButton, FilterSearch } from '@/components/ui/filter-bar';
import {
  filterTunnels,
  findTunnel,
  tunnelClaim,
  tunnelCountersObserved,
  tunnelDisplayName,
  tunnelFilters,
  tunnelKey,
  tunnelState,
  tunnelTypeTone,
  tunnelUptimeCell,
  tunnelUptimeIsAge,
  type DeviceTunnel,
} from '@/lib/device-detail';

/**
 * The tunnel table of the device page.
 *
 * V1's table (cmd/api/static/js/admin-device-detail.js:1318-1400) carried the
 * PHASE-2 selectors — the local and the remote subnet — the cumulative
 * byte counters and, in the uptime column, "last up X ago" for a tunnel
 * that is DOWN.
 *
 * The uptime rule is deliberate: a FortiGate dial-up row carries the
 * configured SA lifetime (a constant 43200 or 7200) and a static tunnel
 * reports 0 or 1, so `tunnel_uptime` is NOT an age
 * (cmd/api/static/js/admin-common.js:2188-2216). An UP tunnel
 * therefore shows a duration only for a vendor that reports a real one
 * (tunnelUptimeIsAge), and a DOWN tunnel shows "last up <relative>" from the
 * server's `last_up_at` — a timestamp derived from the rows that really
 * reported 'up'.
 */
export function VpnTunnelTable({
  tunnels,
  vendor,
  expandedName,
  onToggleExpand,
}: {
  tunnels: DeviceTunnel[];
  /** The device's vendor: only some vendors report a real tunnel age. */
  vendor?: string | null;
  /** The key (tunnelKey) of the expanded tunnel, or null. */
  expandedName: string | null;
  /** Called with the tunnel's key to expand (or to collapse). */
  onToggleExpand: (key: string) => void;
}) {
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const rows = tunnels ?? [];
  const uptimeIsAge = tunnelUptimeIsAge(vendor);
  const pills = useMemo(() => tunnelFilters(rows), [rows]);
  const visible = useMemo(() => filterTunnels(rows, filter, search), [rows, filter, search]);
  // The key of a row is its position in the FULL list when it has no name,
  // so it is resolved before the filter narrows the list.
  const keys = useMemo(() => {
    const map = new Map<DeviceTunnel, string>();
    rows.forEach((row, idx) => map.set(row, tunnelKey(row, idx)));
    return map;
  }, [rows]);

  return (
    <div className="space-y-3">
      <FilterBar testId="device-tunnel-filters">
        {pills.map((pill) => (
          <FilterButton
            key={pill.key}
            aria-pressed={filter === pill.key}
            onClick={() => setFilter(pill.key)}
            className={cn(filter === pill.key && 'border-accent/50 bg-accent/15 text-accent-text')}
          >
            {pill.label}
            <span className="font-mono text-[10px] text-text-faint">{pill.count}</span>
          </FilterButton>
        ))}
        <FilterSearch
          value={search}
          onChange={setSearch}
          placeholder="Filter tunnels..."
          ariaLabel="Filter tunnels by name, phase 1, interface or remote address"
          type="search"
        />
        <span className="ml-auto text-[11px] text-text-faint">
          {visible.length} shown / {rows.length} total
        </span>
      </FilterBar>

      {visible.length === 0 ? (
        <p className="text-xs text-text-dim">
          {rows.length === 0
            ? 'No VPN tunnels reported for this device.'
            : 'No tunnel matches the filter.'}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border bg-bg-panel text-[10px] uppercase tracking-wider text-text-faint">
                <th scope="col" className="px-2 py-1.5">Tunnel</th>
                <th scope="col" className="px-2 py-1.5">Phase 1</th>
                <th scope="col" className="px-2 py-1.5">Type</th>
                <th scope="col" className="px-2 py-1.5">Interface</th>
                <th scope="col" className="px-2 py-1.5">Remote</th>
                <th scope="col" className="px-2 py-1.5">Mode</th>
                <th scope="col" className="px-2 py-1.5">Status</th>
                <th scope="col" className="px-2 py-1.5">State</th>
                <th scope="col" className="px-2 py-1.5">Local subnet</th>
                <th scope="col" className="px-2 py-1.5">Remote subnet</th>
                <th scope="col" className="px-2 py-1.5 text-right">Bytes in</th>
                <th scope="col" className="px-2 py-1.5 text-right">Bytes out</th>
                <th scope="col" className="px-2 py-1.5">Uptime / last up</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {visible.map((tunnel, idx) => {
                const key = keys.get(tunnel) ?? tunnelKey(tunnel, idx);
                const name = tunnelDisplayName(tunnel);
                const expanded = expandedName === key;
                const Chevron = expanded ? ChevronDown : ChevronRight;
                const claim = tunnelClaim(tunnel);
                const observed = tunnelCountersObserved(tunnel);
                const uptime = tunnelUptimeCell(tunnel, uptimeIsAge);
                const state = tunnelState(tunnel);
                return (
                  <tr key={`${key}-${idx}`}>
                    <td className="px-2 py-1.5">
                      <button
                        type="button"
                        onClick={() => onToggleExpand(key)}
                        aria-expanded={expanded}
                        className={cn(
                          'inline-flex items-center gap-1 font-mono font-semibold hover:text-accent-text',
                          // A row with no tunnel name is still a row: it is
                          // shown under what identifies it, in a quieter
                          // style so it is not mistaken for a real name.
                          tunnel.tunnel_name ? 'text-text' : 'italic text-text-dim',
                        )}
                      >
                        <Chevron className="h-3 w-3" aria-hidden="true" />
                        {name}
                      </button>
                    </td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">
                      {tunnel.phase1_name || tunnel.tunnel_name || '—'}
                    </td>
                    <td className="px-2 py-1.5">
                      <TunnelTypeBadge type={tunnel.tunnel_type} />
                    </td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">
                      {tunnel.interface_name || '—'}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">
                      <RemoteGateway tunnel={tunnel} />
                    </td>
                    <td className="px-2 py-1.5 text-text-dim">{tunnel.mode || '—'}</td>
                    <td className="px-2 py-1.5">
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                          claim === 'up'
                            ? 'bg-sig-ok/15 text-sig-ok-text'
                            : claim === 'down'
                              ? 'bg-sig-crit/15 text-sig-crit-text'
                              : 'bg-bg-card text-text-faint',
                        )}
                      >
                        {tunnel.status || tunnel.state || 'unknown'}
                      </span>
                    </td>
                    <td className="px-2 py-1.5">
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] font-semibold',
                          state.tone === 'online' && 'bg-sig-ok/15 text-sig-ok-text',
                          state.tone === 'up' && 'bg-accent/15 text-accent-text',
                          state.tone === 'inactive' && 'bg-bg-card text-text-faint',
                        )}
                        title={
                          state.tone === 'online'
                            ? 'Active and carrying traffic'
                            : state.tone === 'up'
                              ? 'Active, but no traffic counted yet'
                              : undefined
                        }
                      >
                        {state.label}
                      </span>
                    </td>
                    <td className="px-2 py-1.5 font-mono text-accent-text">
                      {tunnel.local_subnet || '—'}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-sig-ok-text">
                      {tunnel.remote_subnet || '—'}
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {observed ? formatBytes(tunnel.bytes_in ?? 0) : '—'}
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {observed ? formatBytes(tunnel.bytes_out ?? 0) : '—'}
                    </td>
                    <td className="px-2 py-1.5 text-text-dim" title={uptime.title}>
                      {uptime.text}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {expandedName ? (
        <ExpandedTunnelDetail
          tunnels={rows}
          expandedName={expandedName}
          uptimeIsAge={uptimeIsAge}
        />
      ) : null}
    </div>
  );
}

/**
 * The expanded detail of one tunnel row (V1's detail grid,
 * cmd/api/static/js/admin-device-detail.js:1376-1387).
 */
function ExpandedTunnelDetail({
  tunnels,
  expandedName,
  uptimeIsAge,
}: {
  tunnels: DeviceTunnel[];
  expandedName: string;
  uptimeIsAge: boolean;
}) {
  const tunnel = findTunnel(tunnels, expandedName);
  if (!tunnel) return null;
  const observed = tunnelCountersObserved(tunnel);

  const items: [string, string][] = [
    ['Phase 1', tunnel.phase1_name || tunnel.tunnel_name || '—'],
    ['Type', tunnel.tunnel_type || '—'],
    ['Interface', tunnel.interface_name || '—'],
    ['Remote GW', tunnel.remote_ip || '—'],
    ['Mode', tunnel.mode || '—'],
    ['State', tunnelState(tunnel).label],
    ['Local subnet', tunnel.local_subnet || '—'],
    ['Remote subnet', tunnel.remote_subnet || '—'],
    ['Bytes in', observed ? formatBytes(tunnel.bytes_in ?? 0) : '—'],
    ['Bytes out', observed ? formatBytes(tunnel.bytes_out ?? 0) : '—'],
    ['Uptime / last up', tunnelUptimeCell(tunnel, uptimeIsAge).text],
  ];

  return (
    <div className="rounded-lg border border-accent/30 bg-bg-panel p-3">
      <h4 className="text-xs font-semibold text-text">{tunnelDisplayName(tunnel)} — detail</h4>
      <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1.5 sm:grid-cols-3 lg:grid-cols-5">
        {items.map(([label, value]) => (
          <div key={label}>
            <div className="text-[10px] uppercase tracking-wide text-text-faint">{label}</div>
            <div className="break-words font-mono text-[11px] text-text">{value}</div>
          </div>
        ))}
      </div>
    </div>
  );
}

/** The tunnel type, as a badge (V1: getTunnelTypeBadge). */
function TunnelTypeBadge({ type }: { type?: string | null }) {
  if (!type) return <span className="text-text-faint">—</span>;
  const tone = tunnelTypeTone(type);
  return (
    <span
      className={cn(
        'whitespace-nowrap rounded border px-1.5 py-0.5 text-[10px] font-semibold',
        tone === 'ipsec' && 'border-accent/40 bg-accent/15 text-accent-text',
        tone === 'dialup' && 'border-sig-warn/40 bg-sig-warn/15 text-sig-warn-text',
        tone === 'sslvpn' && 'border-sig-ok/40 bg-sig-ok/15 text-sig-ok-text',
        tone === 'other' && 'border-border bg-bg-card text-text-dim',
      )}
    >
      {type}
    </span>
  );
}

/**
 * The remote gateway, as a pivot.
 *
 * When the server resolved the far end to a monitored device
 * (`remote_device_id`, internal/models/models.go — VPNStatus) the address
 * opens that device; otherwise it opens the syslog page searched for the
 * address, so the operator can at least read what the far end logged
 * (V1: cmd/api/static/js/admin-device-detail.js:1316-1331).
 */
function RemoteGateway({ tunnel }: { tunnel: DeviceTunnel }) {
  const ip = tunnel.remote_ip;
  if (!ip) return <>—</>;
  if (tunnel.remote_device_id) {
    return (
      <Link
        to={`/devices/${tunnel.remote_device_id}`}
        title="Open the peer device (matched by its address)"
        className="text-accent-text hover:underline"
      >
        {ip}
      </Link>
    );
  }
  return (
    <Link
      to={`/syslog?search=${encodeURIComponent(ip)}`}
      title={`Search syslog for messages mentioning ${ip}`}
      className="hover:text-accent-text hover:underline"
    >
      {ip}
    </Link>
  );
}
