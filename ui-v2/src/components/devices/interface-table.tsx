import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { cn, formatBytes } from '@/lib/utils';
import { FilterBar, FilterButton, FilterSearch } from '@/components/ui/filter-bar';
import { PublicInterfaceToggle } from '@/components/devices/public-interface-toggle';
import {
  filterInterfaces,
  formatInterfaceSpeed,
  interfaceAdminState,
  interfaceErrorCount,
  interfaceFilters,
  interfaceOperState,
  interfaceTypeLabel,
  sortInterfaces,
  type DeviceInterface,
} from '@/lib/device-detail';

/**
 * The interface table of the device page.
 *
 * V1's table (cmd/api/static/js/admin-device-detail.js:770-830) carried the
 * ALIAS, the SPEED, the ADMIN state next to the operational one and the
 * error counts — none of which V2 had — and a row expanded to the full
 * detail (index, type id, VLAN id, high speed, description, bytes, packets,
 * errors, discards).
 *
 * The pills and the search box are V1's too: All / Up / Down and
 * one per interface type, plus a free-text box over the name and the alias.
 */
export function InterfaceTable({
  deviceId,
  interfaces,
  expandedIndex,
  onToggleExpand,
  canEditPublic = false,
}: {
  /** The device the interfaces belong to (the public-dashboard map key). */
  deviceId: number;
  interfaces: DeviceInterface[];
  /** The ifIndex of the expanded row, or null. */
  expandedIndex: number | null;
  /** Called with the ifIndex of the row to expand (or to collapse). */
  onToggleExpand: (ifIndex: number) => void;
  /** Admin-only: the per-interface public-dashboard choice. */
  canEditPublic?: boolean;
}) {
  const [filter, setFilter] = useState('all');
  const [search, setSearch] = useState('');

  const rows = interfaces ?? [];
  const pills = useMemo(() => interfaceFilters(rows), [rows]);
  const visible = useMemo(
    () => sortInterfaces(filterInterfaces(rows, filter, search)),
    [rows, filter, search],
  );

  return (
    <div className="space-y-3">
      <FilterBar testId="device-interface-filters">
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
          placeholder="Filter interfaces..."
          ariaLabel="Filter interfaces by name or alias"
          type="search"
        />
        <span className="ml-auto text-[11px] text-text-faint">
          {visible.length} shown / {rows.length} total
        </span>
      </FilterBar>

      {visible.length === 0 ? (
        <p className="text-xs text-text-dim">
          {rows.length === 0
            ? 'No interfaces reported yet.'
            : 'No interface matches the filter.'}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-border">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border bg-bg-panel text-[10px] uppercase tracking-wider text-text-faint">
                <th scope="col" className="px-2 py-1.5">Name</th>
                <th scope="col" className="px-2 py-1.5">Alias</th>
                <th scope="col" className="px-2 py-1.5">Type</th>
                <th scope="col" className="px-2 py-1.5">Speed</th>
                <th scope="col" className="px-2 py-1.5">Status</th>
                <th scope="col" className="px-2 py-1.5">Admin</th>
                <th scope="col" className="px-2 py-1.5 text-right">In</th>
                <th scope="col" className="px-2 py-1.5 text-right">Out</th>
                <th scope="col" className="px-2 py-1.5 text-right">Errors</th>
                <th scope="col" className="px-2 py-1.5 text-right">MTU</th>
                <th scope="col" className="px-2 py-1.5">MAC</th>
                <th scope="col" className="px-2 py-1.5">
                  <span className="sr-only">Public dashboard</span>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {visible.map((iface, idx) => {
                const oper = interfaceOperState(iface);
                const admin = interfaceAdminState(iface);
                const expanded = expandedIndex === iface.index;
                const Chevron = expanded ? ChevronDown : ChevronRight;
                return (
                  <tr key={iface.index ?? `${iface.name}-${idx}`}>
                    <td className="px-2 py-1.5">
                      {typeof iface.index === 'number' ? (
                        <button
                          type="button"
                          onClick={() => onToggleExpand(iface.index as number)}
                          aria-expanded={expanded}
                          className="inline-flex items-center gap-1 font-mono font-semibold text-text hover:text-accent-text"
                        >
                          <Chevron className="h-3 w-3" aria-hidden="true" />
                          {iface.name || `ifIndex ${iface.index}`}
                        </button>
                      ) : (
                        <span className="font-mono font-semibold text-text">
                          {iface.name || '—'}
                        </span>
                      )}
                    </td>
                    <td className="px-2 py-1.5 text-text-dim">{iface.alias || '—'}</td>
                    <td className="px-2 py-1.5">
                      <InterfaceTypeBadge iface={iface} />
                    </td>
                    <td className="px-2 py-1.5 font-mono text-text-dim">
                      {formatInterfaceSpeed(iface)}
                    </td>
                    <td className="px-2 py-1.5">
                      <StateBadge state={oper} />
                    </td>
                    <td className="px-2 py-1.5">
                      <StateBadge state={admin} label={admin === 'unknown' ? '—' : admin} />
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {formatBytes(iface.in_bytes ?? 0)}
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {formatBytes(iface.out_bytes ?? 0)}
                    </td>
                    <td
                      className={cn(
                        'px-2 py-1.5 text-right font-mono',
                        interfaceErrorCount(iface) > 0 ? 'text-sig-warn-text' : 'text-text-dim',
                      )}
                    >
                      {interfaceErrorCount(iface).toLocaleString()}
                    </td>
                    <td className="px-2 py-1.5 text-right font-mono text-text-dim">
                      {iface.mtu ? iface.mtu : '—'}
                    </td>
                    <td className="whitespace-nowrap px-2 py-1.5 font-mono text-[11px] text-text-dim">
                      {iface.mac_address || '—'}
                    </td>
                    <td className="px-2 py-1.5">
                      {iface.name ? (
                        <PublicInterfaceToggle
                          deviceId={deviceId}
                          interfaceName={iface.name}
                          canEdit={canEditPublic}
                        />
                      ) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {expandedIndex != null ? (
        <ExpandedInterfaceDetail interfaces={rows} expandedIndex={expandedIndex} />
      ) : null}
    </div>
  );
}

/**
 * The expanded detail of one interface row.
 *
 * The V1 detail grid (cmd/api/static/js/admin-device-detail.js:801-817),
 * rendered under the table instead of inside it so the table stays a table.
 */
function ExpandedInterfaceDetail({
  interfaces,
  expandedIndex,
}: {
  interfaces: DeviceInterface[];
  expandedIndex: number;
}) {
  const iface = interfaces.find((i) => i.index === expandedIndex);
  if (!iface) return null;

  const items: [string, string][] = [
    ['Index', String(iface.index ?? '—')],
    ['Type ID', `${iface.type ?? '—'}${iface.type_name ? ` (${iface.type_name})` : ''}`],
    ['VLAN ID', iface.vlan_id ? String(iface.vlan_id) : '—'],
    ['High Speed', iface.high_speed ? `${iface.high_speed} Mbps` : '—'],
    ['Description', iface.description || '—'],
    ['MTU', iface.mtu ? String(iface.mtu) : '—'],
    ['MAC', iface.mac_address || '—'],
    ['In Bytes', formatBytes(iface.in_bytes ?? 0)],
    ['Out Bytes', formatBytes(iface.out_bytes ?? 0)],
    ['In Packets', (iface.in_packets ?? 0).toLocaleString()],
    ['Out Packets', (iface.out_packets ?? 0).toLocaleString()],
    ['In Errors', (iface.in_errors ?? 0).toLocaleString()],
    ['Out Errors', (iface.out_errors ?? 0).toLocaleString()],
    ['In Discards', (iface.in_discards ?? 0).toLocaleString()],
    ['Out Discards', (iface.out_discards ?? 0).toLocaleString()],
  ];

  return (
    <div className="rounded-lg border border-accent/30 bg-bg-panel p-3">
      <h4 className="text-xs font-semibold text-text">
        {iface.name || `Interface ${iface.index}`} — detail
      </h4>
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

function StateBadge({ state, label }: { state: 'up' | 'down' | 'unknown'; label?: string }) {
  return (
    <span
      className={cn(
        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
        state === 'up' && 'bg-sig-ok/15 text-sig-ok-text',
        state === 'down' && 'bg-sig-crit/15 text-sig-crit-text',
        state === 'unknown' && 'bg-bg-card text-text-faint',
      )}
    >
      {label ?? state}
    </span>
  );
}

/**
 * The interface type, as a badge.
 *
 * V1 gave the overlay and aggregate types their own colour so a VXLAN or a
 * LAG stood out in a long list of Ethernet ports
 * (cmd/api/static/js/admin-device-detail.js — getTypeBadge). A type with no
 * name is shown by its raw id, unbadged.
 */
function InterfaceTypeBadge({ iface }: { iface: DeviceInterface }) {
  const label = interfaceTypeLabel(iface);
  const name = (iface.type_name ?? '').toLowerCase();
  if (!name) return <span className="text-text-faint">{label}</span>;
  return (
    <span
      className={cn(
        'whitespace-nowrap rounded px-1.5 py-0.5 text-[10px] font-semibold',
        name === 'ethernet' && 'bg-sig-ok/15 text-sig-ok-text',
        (name === 'vxlan' || name === 'tunnel') && 'bg-accent/15 text-accent-text',
        name === 'lag' && 'bg-sig-warn/15 text-sig-warn-text',
        !['ethernet', 'vxlan', 'tunnel', 'lag'].includes(name) && 'bg-bg-card text-text-dim',
      )}
    >
      {label}
    </span>
  );
}
