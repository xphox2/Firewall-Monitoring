import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { cn, formatBytes } from '@/lib/utils';
import { FilterBar, FilterButton, FilterSearch } from '@/components/ui/filter-bar';
import {
  filterTunnels,
  tunnelClaim,
  tunnelCountersObserved,
  tunnelFilters,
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
  /** The name of the expanded tunnel, or null. */
  expandedName: string | null;
  /** Called with the tunnel name to expand (or to collapse). */
  onToggleExpand: (name: string) => void;
}) {
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const rows = tunnels ?? [];
  const uptimeIsAge = tunnelUptimeIsAge(vendor);
  const pills = useMemo(() => tunnelFilters(rows), [rows]);
  const visible = useMemo(() => filterTunnels(rows, filter, search), [rows, filter, search]);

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
                <th scope="col" className="px-2 py-1.5">Type</th>
                <th scope="col" className="px-2 py-1.5">Interface</th>
                <th scope="col" className="px-2 py-1.5">Remote</th>
                <th scope="col" className="px-2 py-1.5">Mode</th>
                <th scope="col" className="px-2 py-1.5">Status</th>
                <th scope="col" className="px-2 py-1.5">Local subnet</th>
                <th scope="col" className="px-2 py-1.5">Remote subnet</th>
                <th scope="col" className="px-2 py-1.5 text-right">Bytes in</th>
                <th scope="col" className="px-2 py-1.5 text-right">Bytes out</th>
                <th scope="col" className="px-2 py-1.5">Uptime / last up</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {visible.map((tunnel, idx) => {
                const name = tunnel.tunnel_name || tunnel.tunnel_group || `tunnel-${idx}`;
                const expanded = expandedName === name;
                const Chevron = expanded ? ChevronDown : ChevronRight;
                const claim = tunnelClaim(tunnel);
                const observed = tunnelCountersObserved(tunnel);
                const uptime = tunnelUptimeCell(tunnel, uptimeIsAge);
                return (
                  <tr key={`${name}-${idx}`}>
                    <td className="px-2 py-1.5">
                      <button
                        type="button"
                        onClick={() => onToggleExpand(name)}
                        aria-expanded={expanded}
                        className="inline-flex items-center gap-1 font-mono font-semibold text-text hover:text-accent-text"
                      >
                        <Chevron className="h-3 w-3" aria-hidden="true" />
                        {name}
                      </button>
                      {tunnel.phase1_name && tunnel.phase1_name !== name ? (
                        <div className="pl-4 text-[10px] text-text-faint">{tunnel.phase1_name}</div>
                      ) : null}
                    </td>
                    <td className="px-2 py-1.5 text-text-dim">{tunnel.tunnel_type || '—'}</td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">
                      {tunnel.interface_name || '—'}
                    </td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">{tunnel.remote_ip || '—'}</td>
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
  const tunnel = tunnels.find(
    (t) => (t.tunnel_name || t.tunnel_group) === expandedName,
  );
  if (!tunnel) return null;
  const observed = tunnelCountersObserved(tunnel);

  const items: [string, string][] = [
    ['Type', tunnel.tunnel_type || '—'],
    ['Interface', tunnel.interface_name || '—'],
    ['Remote GW', tunnel.remote_ip || '—'],
    ['Mode', tunnel.mode || '—'],
    ['Local subnet', tunnel.local_subnet || '—'],
    ['Remote subnet', tunnel.remote_subnet || '—'],
    ['Bytes in', observed ? formatBytes(tunnel.bytes_in ?? 0) : '—'],
    ['Bytes out', observed ? formatBytes(tunnel.bytes_out ?? 0) : '—'],
    ['Uptime / last up', tunnelUptimeCell(tunnel, uptimeIsAge).text],
  ];

  return (
    <div className="rounded-lg border border-accent/30 bg-bg-panel p-3">
      <h4 className="text-xs font-semibold text-text">{expandedName} — detail</h4>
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
