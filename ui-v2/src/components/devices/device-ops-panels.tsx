import { useMemo, useState } from 'react';
import type { ReactNode } from 'react';
import { Link } from 'react-router';
import { cn, formatBytes, formatRelativeTime } from '@/lib/utils';
import { licenceState, syncTone } from '@/lib/device-status';
import { isHaPrimary } from '@/lib/device-detail';
import { FilterBar, FilterButton, FilterSearch } from '@/components/ui/filter-bar';

function Card({
  title,
  subtitle,
  children,
}: {
  title: string;
  subtitle?: string;
  children: ReactNode;
}) {
  return (
    <div className="rounded-xl border border-border bg-bg-card p-4">
      <div className="mb-3">
        <h2 className="text-sm font-semibold text-text">{title}</h2>
        {subtitle && <p className="text-[11px] text-text-faint">{subtitle}</p>}
      </div>
      {children}
    </div>
  );
}

/**
 * A panel with nothing to show, saying why. V1 drew every panel and put the
 * reason in it ("Enable SSH polling…", "requires FortiGate REST API…"), so
 * an operator could tell "not collected" from "not supported" and knew what
 * to turn on.
 */
function EmptyCard({ title, hint }: { title: string; hint: string }) {
  return (
    <Card title={title}>
      <p className="py-4 text-center text-xs text-text-dim">{hint}</p>
    </Card>
  );
}

/** The collection hints of the empty panels (V1's wording). */
export const PANEL_EMPTY_HINTS = {
  cpu: 'Awaiting processor data from the poller…',
  disks: 'Awaiting disk/load data from the poller…',
  security:
    'No security statistics available. Security stats require FortiGate REST API integration.',
  licences: 'No licence data available. Enable SSH polling to collect licence info.',
  ha: 'Standalone mode or awaiting HA data.',
  sdwan: 'No SD-WAN data available. SD-WAN health requires FortiGate REST API integration.',
  ping: 'Awaiting ping data from the probe…',
  alerts: 'No recent alerts — device is healthy.',
  sensors: 'Awaiting hardware sensor data. Enable SSH polling to collect sensor info.',
} as const;

function usageTone(pct: number): string {
  if (pct >= 90) return 'bg-sig-crit';
  if (pct >= 75) return 'bg-sig-warn';
  return 'bg-accent';
}

export function CoreCpuPanel({ processors }: { processors: any[] }) {
  if (!processors?.length) return <EmptyCard title="Per-core CPU" hint={PANEL_EMPTY_HINTS.cpu} />;
  const cores = [...processors].sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
  const average =
    cores.reduce((sum, core) => sum + (Number(core.usage) || 0), 0) / cores.length;
  return (
    <Card
      title={`Per-core CPU (${cores.length})`}
      subtitle={`${cores.length} core${cores.length === 1 ? '' : 's'}, avg ${average.toFixed(1)}%`}
    >
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
        {cores.map((core, idx) => {
          const usage = Math.max(0, Math.min(100, Number(core.usage) || 0));
          return (
            <div key={core.index ?? idx} className="rounded-lg border border-border bg-bg-panel p-2">
              <div className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-text-faint">core {core.index ?? idx}</span>
                <span className="text-text">{usage.toFixed(0)}%</span>
              </div>
              <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-bg-card">
                <div className={cn('h-full', usageTone(usage))} style={{ width: `${usage}%` }} />
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

export function DiskUsagePanel({
  disks,
  hideWhenEmpty = false,
}: {
  disks: any[];
  /** The load average is shown beside it, so an empty list needs no card. */
  hideWhenEmpty?: boolean;
}) {
  if (!disks?.length) {
    return hideWhenEmpty ? null : <EmptyCard title="Filesystems" hint={PANEL_EMPTY_HINTS.disks} />;
  }
  return (
    <Card title={`Filesystems (${disks.length})`}>
      <div className="space-y-2">
        {disks.map((disk, idx) => {
          const pct = Math.max(0, Math.min(100, Number(disk.used_percent) || 0));
          return (
            <div key={`${disk.mount}-${idx}`} className="space-y-1">
              <div className="flex items-center justify-between font-mono text-[11px]">
                <span className="text-text">{disk.mount || '—'}</span>
                <span className="text-text-dim">
                  {formatBytes(disk.used_bytes ?? 0)} / {formatBytes(disk.total_bytes ?? 0)} (
                  {pct.toFixed(0)}%)
                </span>
              </div>
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-bg-panel">
                <div className={cn('h-full', usageTone(pct))} style={{ width: `${pct}%` }} />
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

export function LoadAveragePanel({ load }: { load: any }) {
  if (!load) return null;
  const values = [
    ['1 min', load.load1],
    ['5 min', load.load5],
    ['15 min', load.load15],
  ] as const;
  return (
    <Card title="Load Average" subtitle={`Sampled ${formatRelativeTime(load.timestamp)}`}>
      <div className="grid grid-cols-3 gap-2">
        {values.map(([label, value]) => (
          <div key={label} className="rounded-lg border border-border bg-bg-panel p-2 text-center">
            <div className="text-[10px] uppercase text-text-faint">{label}</div>
            <div className="font-mono text-lg text-text">{Number(value ?? 0).toFixed(2)}</div>
          </div>
        ))}
      </div>
    </Card>
  );
}

export function SecurityStatsPanel({ stats }: { stats: any }) {
  if (!stats) return <EmptyCard title="Security Inspection Counters" hint={PANEL_EMPTY_HINTS.security} />;
  // The counters V1 showed, grouped as V1 grouped them
  // (cmd/api/static/js/admin-device-detail.js:1660-1685). The HTTP / SMTP
  // antivirus split and the three lower IPS severities were dropped by V2.
  const groups: Array<{ title: string; rows: Array<[string, unknown, string?]> }> = [
    {
      title: 'Antivirus',
      rows: [
        ['Detected', stats.av_detected],
        ['Blocked', stats.av_blocked],
        ['HTTP detected', stats.av_http_detected],
        ['SMTP detected', stats.av_smtp_detected],
      ],
    },
    {
      title: 'Intrusion prevention',
      rows: [
        ['Detected', stats.ips_detected],
        ['Blocked', stats.ips_blocked],
        ['Critical', stats.ips_critical, 'text-sig-crit-text'],
        ['High', stats.ips_high, 'text-sig-warn-text'],
        ['Medium', stats.ips_medium, 'text-sig-warn-text'],
        ['Low', stats.ips_low, 'text-accent-text'],
        ['Info', stats.ips_info, 'text-text-faint'],
      ],
    },
    {
      title: 'Web filter',
      rows: [
        ['HTTP blocked', stats.wf_http_blocked],
        ['HTTPS blocked', stats.wf_https_blocked],
        ['URL blocked', stats.wf_url_blocked],
      ],
    },
  ];
  return (
    <Card
      title="Security Inspection Counters"
      subtitle={`Latest sample ${formatRelativeTime(stats.timestamp)}`}
    >
      <div className="space-y-3">
        {groups.map((group) => (
          <div key={group.title}>
            <h3 className="mb-1.5 text-[11px] font-semibold text-text-dim">{group.title}</h3>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              {group.rows.map(([label, value, tone]) => (
                <div key={label} className="rounded-lg border border-border bg-bg-panel p-2">
                  <div className="text-[10px] uppercase text-text-faint">{label}</div>
                  <div className={cn('font-mono text-base', tone ?? 'text-text')}>
                    {(Number(value) || 0).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </Card>
  );
}

export function LicencePanel({ licences }: { licences: any[] }) {
  if (!licences?.length) {
    return <EmptyCard title="Licences & Subscriptions" hint={PANEL_EMPTY_HINTS.licences} />;
  }
  return (
    <Card title={`Licences & Subscriptions (${licences.length})`}>
      <div className="space-y-2">
        {licences.map((lic, idx) => {
          const state = licenceState(lic);
          const { days, expired, expiring } = state;
          return (
            <div
              key={`${lic.description}-${idx}`}
              className="rounded-lg border border-border bg-bg-panel p-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-text">
                  {lic.description || 'Licence'}
                </span>
                <span
                  className={cn(
                    'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                    state.tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
                    state.tone === 'warn' && 'bg-sig-warn/15 text-sig-warn-text',
                    state.tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
                  )}
                >
                  {state.label}
                </span>
              </div>
              <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-[11px] text-text-dim">
                <span>expires {lic.expiry_date || '—'}</span>
                {days != null && (
                  <span className={expired ? 'text-sig-crit-text' : expiring ? 'text-sig-warn-text' : ''}>
                    {expired
                      ? days === 0
                        ? 'today'
                        : `${Math.abs(days)}d ago`
                      : days === 0
                        ? 'today'
                        : `in ${days}d`}
                  </span>
                )}
                {lic.details && <span className="text-text-faint">{lic.details}</span>}
              </div>
            </div>
          );
        })}
      </div>
    </Card>
  );
}

export function HAPanel({ rows }: { rows: any[] }) {
  if (!rows?.length) return <EmptyCard title="High Availability Cluster" hint={PANEL_EMPTY_HINTS.ha} />;
  return (
    <Card title="High Availability Cluster" subtitle={`${rows.length} member row(s)`}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
              <th scope="col" className="px-2 py-1.5">Mode</th>
              <th scope="col" className="px-2 py-1.5">Group</th>
              <th scope="col" className="px-2 py-1.5">Member</th>
              <th scope="col" className="px-2 py-1.5">Serial</th>
              <th scope="col" className="px-2 py-1.5">Sync</th>
              <th scope="col" className="px-2 py-1.5 text-right">CPU</th>
              <th scope="col" className="px-2 py-1.5 text-right">Mem</th>
              <th scope="col" className="px-2 py-1.5 text-right">Network (kbps)</th>
              <th scope="col" className="px-2 py-1.5 text-right">Sessions</th>
              {/*
                Which member is the PRIMARY one. The server reports the
                primary's serial in `master_serial` on EVERY member row
                (internal/models/models.go:318), so the primary is the row
                whose member_serial equals it (V1:
                cmd/api/static/js/admin-device-detail.js:1623, 1633).
              */}
              <th scope="col" className="px-2 py-1.5">Role</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60 font-mono text-[11px]">
            {rows.map((ha, idx) => (
              <tr key={`${ha.member_serial}-${idx}`}>
                <td className="px-2 py-1.5 text-text">{ha.system_mode || '—'}</td>
                <td className="px-2 py-1.5 text-text-dim">
                  {ha.group_name || (ha.group_id ? `#${ha.group_id}` : '—')}
                </td>
                <td className="px-2 py-1.5 text-text">{ha.member_hostname || '—'}</td>
                <td className="px-2 py-1.5 text-text-faint">{ha.member_serial || '—'}</td>
                <td className="px-2 py-1.5">
                  {(() => {
                    const tone = syncTone(ha.sync_status);
                    return (
                      <span
                        className={cn(
                          'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                          tone === 'ok' && 'bg-sig-ok/15 text-sig-ok-text',
                          tone === 'crit' && 'bg-sig-crit/15 text-sig-crit-text',
                          tone === 'warn' && 'bg-sig-warn/15 text-sig-warn-text',
                        )}
                      >
                        {ha.sync_status || 'unknown'}
                      </span>
                    );
                  })()}
                </td>
                <td className="px-2 py-1.5 text-right">{Math.round(ha.cpu_usage ?? 0)}%</td>
                <td className="px-2 py-1.5 text-right">{Math.round(ha.memory_usage ?? 0)}%</td>
                {/* The same conversion V1 made for its "Network (kbps)"
                    column (cmd/api/static/js/admin-device-detail.js:1630). */}
                <td className="px-2 py-1.5 text-right">
                  {ha.network_usage ? (Number(ha.network_usage) / 1000).toFixed(1) : '0'}
                </td>
                <td className="px-2 py-1.5 text-right">
                  {(Number(ha.session_count) || 0).toLocaleString()}
                </td>
                <td className="px-2 py-1.5">
                  {isHaPrimary(ha) ? (
                    <span className="rounded bg-sig-ok/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-sig-ok-text">
                      Primary
                    </span>
                  ) : (ha.master_serial ?? '').trim() ? (
                    <span className="rounded bg-bg-panel px-1.5 py-0.5 text-[10px] font-semibold uppercase text-text-faint">
                      Secondary
                    </span>
                  ) : (
                    // No primary reported: "Secondary" on every row would
                    // claim a role nobody observed.
                    <span className="text-text-faint">—</span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function SdwanPanel({ rows }: { rows: any[] }) {
  if (!rows?.length) return <EmptyCard title="SD-WAN Health" hint={PANEL_EMPTY_HINTS.sdwan} />;
  return (
    <Card title="SD-WAN Health" subtitle={`${rows.length} member(s)`}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
              <th scope="col" className="px-2 py-1.5">Name</th>
              <th scope="col" className="px-2 py-1.5">Interface</th>
              <th scope="col" className="px-2 py-1.5">State</th>
              <th scope="col" className="px-2 py-1.5 text-right">Latency</th>
              <th scope="col" className="px-2 py-1.5 text-right">Loss</th>
              <th scope="col" className="px-2 py-1.5 text-right">Sent</th>
              <th scope="col" className="px-2 py-1.5 text-right">Received</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60 font-mono text-[11px]">
            {rows.map((row, idx) => (
              <tr key={`${row.name}-${row.interface}-${idx}`}>
                <td className="px-2 py-1.5 text-text">{row.name || '—'}</td>
                <td className="px-2 py-1.5 text-text-dim">{row.interface || '—'}</td>
                <td className="px-2 py-1.5">
                  <span
                    className={cn(
                      'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                      /up|ok|alive/i.test(row.state || '')
                        ? 'bg-sig-ok/15 text-sig-ok-text'
                        : 'bg-sig-crit/15 text-sig-crit-text',
                    )}
                  >
                    {row.state || 'unknown'}
                  </span>
                </td>
                {/*
                  A missing measurement is a dash, not "0.0 ms": a member
                  that reports nothing is not a member with a perfect link.
                  The thresholds are V1's (latency 100 / 200 ms, loss 1 / 5 %).
                */}
                <td
                  className={cn(
                    'px-2 py-1.5 text-right',
                    Number(row.latency) > 200
                      ? 'text-sig-crit-text'
                      : Number(row.latency) > 100
                        ? 'text-sig-warn-text'
                        : '',
                  )}
                >
                  {row.latency != null ? `${Number(row.latency).toFixed(1)} ms` : '—'}
                </td>
                <td
                  className={cn(
                    'px-2 py-1.5 text-right',
                    Number(row.packet_loss) > 5
                      ? 'text-sig-crit-text'
                      : Number(row.packet_loss) > 1
                        ? 'text-sig-warn-text'
                        : '',
                  )}
                >
                  {row.packet_loss != null ? `${Number(row.packet_loss).toFixed(2)}%` : '—'}
                </td>
                <td className="px-2 py-1.5 text-right text-text-dim">
                  {(Number(row.packet_send) || 0).toLocaleString()}
                </td>
                <td className="px-2 py-1.5 text-right text-text-dim">
                  {(Number(row.packet_recv) || 0).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export function PingSlaPanel({ rows }: { rows: any[] }) {
  if (!rows?.length) return <EmptyCard title="Ping SLA" hint={PANEL_EMPTY_HINTS.ping} />;
  return (
    <Card title={`Ping SLA (${rows.length} target${rows.length === 1 ? '' : 's'})`}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
              <th scope="col" className="px-2 py-1.5">Target</th>
              <th scope="col" className="px-2 py-1.5 text-right">Avg</th>
              <th scope="col" className="px-2 py-1.5 text-right">Min</th>
              <th scope="col" className="px-2 py-1.5 text-right">Max</th>
              <th scope="col" className="px-2 py-1.5 text-right">Loss</th>
              <th scope="col" className="px-2 py-1.5 text-right">Samples</th>
              <th scope="col" className="px-2 py-1.5 text-right">Updated</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-border/60 font-mono text-[11px]">
            {rows.map((row, idx) => (
              <tr key={`${row.target_ip}-${idx}`}>
                <td className="px-2 py-1.5 text-text">{row.target_ip || '—'}</td>
                <td className="px-2 py-1.5 text-right">{Number(row.avg_latency ?? 0).toFixed(1)} ms</td>
                <td className="px-2 py-1.5 text-right text-text-dim">
                  {Number(row.min_latency ?? 0).toFixed(1)}
                </td>
                <td className="px-2 py-1.5 text-right text-text-dim">
                  {Number(row.max_latency ?? 0).toFixed(1)}
                </td>
                <td
                  className={cn(
                    'px-2 py-1.5 text-right',
                    Number(row.packet_loss ?? 0) > 0 ? 'text-sig-warn-text' : '',
                  )}
                >
                  {Number(row.packet_loss ?? 0).toFixed(1)}%
                </td>
                <td className="px-2 py-1.5 text-right text-text-faint">{row.samples ?? 0}</td>
                <td className="px-2 py-1.5 text-right text-text-faint">
                  {formatRelativeTime(row.updated_at)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

/**
 * The recent alerts of one device.
 *
 * The server returns the twenty most recent alerts
 * (internal/api/handlers/handlers_devices.go — GetDeviceDetail, the
 * `recent_alerts` block, which limits to 20) and V1 showed all of them
 * (cmd/api/static/js/admin-device-detail.js:1521-1556). V2 showed the first
 * TEN, so half the history was dropped.
 *
 * The severity filter and the search box are V1's too, and the "view all
 * alerts" link is the pivot to the device's full history.
 */
export function RecentAlertsPanel({
  alerts,
  deviceId,
}: {
  alerts: any[];
  /** The device, for the "view all alerts" pivot. */
  deviceId?: number;
}) {
  const [severity, setSeverity] = useState('all');
  const [search, setSearch] = useState('');

  const all = alerts ?? [];
  const filtered = useMemo(() => {
    let rows = all;
    if (severity !== 'all') {
      rows = rows.filter((a) => (a?.severity ?? '').toLowerCase() === severity);
    }
    const q = search.trim().toLowerCase();
    if (!q) return rows;
    return rows.filter(
      (a) =>
        (a?.message ?? '').toLowerCase().includes(q) ||
        (a?.alert_type ?? '').toLowerCase().includes(q),
    );
  }, [all, severity, search]);

  if (all.length === 0) return <EmptyCard title="Recent alerts" hint={PANEL_EMPTY_HINTS.alerts} />;

  const severities = [...new Set(all.map((a) => (a?.severity ?? 'info').toLowerCase()))].sort();

  return (
    <Card
      title={`Recent alerts (${all.length})`}
      subtitle={`The ${all.length} most recent alerts for this device`}
    >
      <FilterBar testId="device-alert-filters" className="mb-3">
        <FilterButton
          aria-pressed={severity === 'all'}
          onClick={() => setSeverity('all')}
          className={cn(severity === 'all' && 'border-accent/50 bg-accent/15 text-accent-text')}
        >
          All
          <span className="font-mono text-[10px] text-text-faint">{all.length}</span>
        </FilterButton>
        {severities.map((sev) => (
          <FilterButton
            key={sev}
            aria-pressed={severity === sev}
            onClick={() => setSeverity(sev)}
            className={cn(severity === sev && 'border-accent/50 bg-accent/15 text-accent-text')}
          >
            {sev}
            <span className="font-mono text-[10px] text-text-faint">
              {all.filter((a) => (a?.severity ?? 'info').toLowerCase() === sev).length}
            </span>
          </FilterButton>
        ))}
        <FilterSearch
          value={search}
          onChange={setSearch}
          placeholder="Filter alerts..."
          ariaLabel="Filter this device's alerts by message or type"
          type="search"
        />
      </FilterBar>

      {filtered.length === 0 ? (
        <p className="text-xs text-text-dim">No alert matches the filter.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                <th scope="col" className="px-2 py-1.5">When</th>
                <th scope="col" className="px-2 py-1.5">Severity</th>
                <th scope="col" className="px-2 py-1.5">Type</th>
                <th scope="col" className="px-2 py-1.5">Message</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {filtered.map((alert, idx) => (
                <tr key={alert.id ?? idx}>
                  <td className="px-2 py-1.5 font-mono text-[11px] text-text-dim">
                    {formatRelativeTime(alert.timestamp)}
                  </td>
                  <td className="px-2 py-1.5">
                    <span
                      className={cn(
                        'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                        alert.severity === 'critical'
                          ? 'bg-sig-crit/15 text-sig-crit-text'
                          : alert.severity === 'warning'
                            ? 'bg-sig-warn/15 text-sig-warn-text'
                            : 'bg-accent/15 text-accent-text',
                      )}
                    >
                      {alert.severity || 'info'}
                    </span>
                  </td>
                  <td className="px-2 py-1.5 font-mono text-[11px] text-text-dim">
                    {alert.alert_type || '—'}
                  </td>
                  <td className="px-2 py-1.5 text-[11px] text-text">{alert.message || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {deviceId != null ? (
        <Link
          to={`/alerts?device_id=${deviceId}`}
          className="mt-3 inline-block text-[11px] font-medium text-accent-text hover:underline"
        >
          View all alerts for this device
        </Link>
      ) : null}
    </Card>
  );
}
