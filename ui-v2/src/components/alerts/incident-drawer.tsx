import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { cn, formatRelativeTime } from '@/lib/utils';
import type { AlertRow, IncidentRow } from '@/lib/alerts';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-sig-crit/15 text-sig-crit-text',
  warning: 'bg-sig-warn/15 text-sig-warn-text',
  info: 'bg-accent/15 text-accent-text',
};

export interface IncidentDrawerProps {
  /** The incident being shown, or null when it is not known yet. */
  incidentId: number | null;
  /** The incident, when the caller already holds it (the incidents list). */
  incident?: IncidentRow | null;
  onClose: () => void;
  /** Open one of the incident's member alerts. */
  onOpenAlert: (alertId: number) => void;
}

/**
 * The incident detail.
 *
 * The poller's correlator groups an alert storm around a device outage into
 * an incident; the member alerts' notifications are muted while they are
 * grouped, so the incident is the only place the operator can see the whole
 * story.
 *
 * The server exposes two read-only endpoints: GET /admin/api/incidents (the
 * list) and GET /admin/api/incidents/:id/alerts (the member alerts). There
 * is no single-incident GET, so the header metadata is resolved from the
 * list — the caller usually already has it.
 */
export function IncidentDrawer({
  incidentId,
  incident,
  onClose,
  onOpenAlert,
}: IncidentDrawerProps) {
  const { data: membersRes, isLoading, isError, error } = useQuery({
    queryKey: ['incident-alerts', incidentId],
    queryFn: () =>
      // A bare array, and JSON null when the incident has no alerts.
      apiFetch<AlertRow[] | null>(`/admin/api/incidents/${incidentId}/alerts`),
    enabled: incidentId !== null,
  });

  // The header, when the caller does not have the incident already: the
  // list is the only place the incident's own metadata lives.
  const { data: incidentList, isLoading: headerLoading } = useQuery({
    queryKey: ['storm-incidents', 'header'],
    queryFn: () => apiFetch<{ incidents?: IncidentRow[] }>('/admin/api/incidents?limit=500'),
    enabled: incidentId !== null && !incident,
  });

  // The incident's device, named. The incident list carries only the id.
  const { data: devices = [] } = useQuery({
    queryKey: ['devices'],
    queryFn: () => apiFetch<Array<{ id: number; name: string }>>('/admin/api/devices'),
    staleTime: 300_000,
    // The drawer is always mounted; it only asks once it is open.
    enabled: incidentId !== null,
  });

  const members: AlertRow[] = membersRes ?? [];
  const resolved =
    incident ?? (incidentList?.incidents ?? []).find((i) => i.id === incidentId) ?? null;
  const open = !resolved?.resolved_at;
  const deviceName = resolved?.device_id
    ? devices.find((d) => d.id === resolved.device_id)?.name ?? `DEV-${resolved.device_id}`
    : null;

  return (
    <SlideOverDrawer
      open={incidentId !== null}
      onOpenChange={(openState) => {
        if (!openState) onClose();
      }}
      title={resolved?.title || `Incident #${incidentId ?? ''}`}
      subtitle={resolved ? `Incident #${resolved.id}` : undefined}
      size="lg"
    >
      <div className="space-y-4">
        {/*
          Without the incident's own row there is no status to show: an
          "open" badge for an incident nobody looked up would be a guess.
        */}
        {!resolved ? (
          <p className="text-[11px] text-text-faint">
            {headerLoading
              ? 'Loading incident…'
              : 'Incident metadata not available (older than the 500 most recent incidents) — showing member alerts.'}
          </p>
        ) : (
          <div className="rounded-lg border border-border bg-bg-panel p-3">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={cn(
                  'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                  open ? 'bg-sig-crit/15 text-sig-crit-text' : 'bg-sig-ok/15 text-sig-ok-text',
                )}
              >
                {open ? 'open' : 'resolved'}
              </span>
              <span
                className={cn(
                  'rounded px-2 py-0.5 text-[10px] font-semibold uppercase',
                  SEVERITY_STYLE[resolved?.severity ?? 'info'] ?? SEVERITY_STYLE['info'],
                )}
              >
                {resolved?.severity || 'unknown'}
              </span>
              <span className="text-xs font-semibold text-text">
                {resolved?.title || `Incident #${incidentId ?? ''}`}
              </span>
            </div>
            <dl className="mt-2.5 grid grid-cols-1 gap-x-6 gap-y-1 text-[11px] sm:grid-cols-2">
              <div className="flex gap-1.5">
                <dt className="text-text-faint">Started:</dt>
                <dd className="text-text-dim">
                  {resolved?.started_at ? formatRelativeTime(resolved.started_at) : '—'}
                </dd>
              </div>
              <div className="flex gap-1.5">
                <dt className="text-text-faint">Resolved:</dt>
                <dd className="text-text-dim">
                  {resolved?.resolved_at ? formatRelativeTime(resolved.resolved_at) : 'still open'}
                </dd>
              </div>
              <div className="flex gap-1.5">
                <dt className="text-text-faint">Device:</dt>
                <dd className="font-mono text-text-dim">{deviceName ?? '—'}</dd>
              </div>
              <div className="flex gap-1.5">
                <dt className="text-text-faint">Grouped alerts:</dt>
                <dd className="text-text-dim">{resolved?.alert_count ?? members.length}</dd>
              </div>
            </dl>
          </div>
        )}

        <div>
          <h3 className="mb-1.5 text-xs font-semibold text-text">
            Member alerts ({members.length})
          </h3>
          <p className="mb-2 text-[11px] text-text-faint">
            The individual notifications are muted while the alerts are grouped here.
          </p>
          {isLoading ? (
            <p className="text-[11px] text-text-dim">Loading member alerts…</p>
          ) : isError ? (
            <p className="text-[11px] text-sig-crit-text" role="alert">
              Could not load the member alerts:{' '}
              {error instanceof Error ? error.message : 'request failed'}
            </p>
          ) : members.length === 0 ? (
            <p className="text-[11px] text-text-faint">No member alerts.</p>
          ) : (
            <div className="overflow-x-auto rounded-lg border border-border">
              <table className="w-full border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-border bg-bg-panel text-[10px] uppercase tracking-wider text-text-faint">
                    <th scope="col" className="px-2 py-1.5">When</th>
                    <th scope="col" className="px-2 py-1.5">Type</th>
                    <th scope="col" className="px-2 py-1.5">Message</th>
                    <th scope="col" className="px-2 py-1.5">Alert</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/60">
                  {members.map((member) => (
                    <tr key={member.id}>
                      <td className="whitespace-nowrap px-2 py-1.5 font-mono text-text-dim">
                        {formatRelativeTime(member.timestamp || member.created_at)}
                      </td>
                      <td className="px-2 py-1.5">
                        <span
                          className={cn(
                            'rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase',
                            SEVERITY_STYLE[member.severity] ?? 'bg-bg-panel text-text-dim',
                          )}
                        >
                          {member.alert_type}
                        </span>
                      </td>
                      <td className="px-2 py-1.5 text-[11px] text-text-dim">{member.message}</td>
                      <td className="px-2 py-1.5">
                        <button
                          type="button"
                          onClick={() => onOpenAlert(member.id)}
                          aria-label={`Open alert ${member.id}`}
                          className="rounded border border-border bg-bg-panel px-2 py-1 text-[11px] font-medium text-accent hover:bg-bg-hover"
                        >
                          View #{member.id}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </SlideOverDrawer>
  );
}
