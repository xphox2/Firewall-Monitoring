import { useCallback, useMemo, useState } from 'react';
import { Link } from 'react-router';
import { CancelledError, isCancelledError, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { ColumnDef } from '@tanstack/react-table';
import { apiFetch } from '@/lib/api';
import {
  parseFlowDetections,
  parseFlowSamples,
  type FlowDetection,
  type FlowSample,
} from '@/lib/flows';
import { protocolName, sortDetections } from '@/lib/flow-view';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import {
  cn,
  formatBytes,
  formatDateTime,
  formatNumber,
  formatRelativeTime,
  formatShortDateTime,
} from '@/lib/utils';
import { IpRef } from '@/components/ui/ip-ref';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { useToast } from '@/components/ui/toast';
import { useRouteGate } from '@/lib/role-gate';

export interface UseFlowDetectionsResult {
  rows: FlowDetection[];
  isFetching: boolean;
  isError: boolean;
  showError: boolean;
  isCancelled: boolean;
  retryingAfterError: boolean;
  visible: boolean;
  canCancel: boolean;
  cancel: () => void;
  retry: () => void;
}

export function useFlowDetections(hours: number): UseFlowDetectionsResult {
  const queryClient = useQueryClient();
  const queryKey = useMemo(() => ['flow-detections', hours] as const, [hours]);
  const [cancelledHours, setCancelledHours] = useState<number | null>(null);
  const [failedHours, setFailedHours] = useState<number | null>(null);

  const queryResult = useQuery({
    queryKey,
    queryFn: async (context) => {
      const signal = context.signal;
      setCancelledHours(null);
      try {
        const raw = await apiFetch<unknown>(
          `/admin/api/flows/detections?unacked=true&limit=100&hours=${encodeURIComponent(
            String(hours),
          )}`,
          { signal },
        );
        setFailedHours((prev) => (prev === hours ? null : prev));
        return sortDetections(parseFlowDetections(raw));
      } catch (err) {
        if (isCancelledError(err) || signal.aborted) {
          throw err instanceof CancelledError ? err : new CancelledError({ revert: true });
        }
        setFailedHours(hours);
        throw err;
      }
    },
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const rows = queryResult.data ?? [];
  // Esc cancels ONLY while the card is already on screen with rows (Refresh or post-Ack reload).
  const canCancel = queryResult.isFetching && rows.length > 0;

  const cancel = useCallback(() => {
    if (!queryResult.isFetching || rows.length === 0) return;
    setCancelledHours(hours);
    void queryClient.cancelQueries({ queryKey }, { revert: true });
  }, [queryResult.isFetching, rows.length, hours, queryClient, queryKey]);

  const retry = useCallback(() => {
    setCancelledHours(null);
    void queryResult.refetch();
  }, [queryResult]);

  const isCancelled = cancelledHours === hours && !queryResult.isFetching;
  const showError = queryResult.isError && !queryResult.isFetching && !isCancelled;
  const retryingAfterError =
    failedHours === hours && queryResult.isFetching && rows.length === 0;
  const visible = rows.length > 0 || showError || isCancelled || retryingAfterError;

  return {
    rows,
    isFetching: queryResult.isFetching,
    isError: queryResult.isError,
    showError,
    isCancelled,
    retryingAfterError,
    visible,
    canCancel,
    cancel,
    retry,
  };
}

function severityBadgeClass(sev: string | undefined): string {
  switch (sev) {
    case 'critical':
      return 'border-sig-crit/40 bg-sig-crit/15 text-sig-crit-text';
    case 'warning':
      return 'border-sig-warn/40 bg-sig-warn/15 text-sig-warn-text';
    default:
      return 'border-border bg-bg-panel text-text-dim';
  }
}

function parseDetailsEntries(details: string | undefined): Array<[string, string]> {
  if (!details) return [];
  try {
    const parsed = JSON.parse(details) as unknown;
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return Object.entries(parsed as Record<string, unknown>).map(([k, v]) => [
        k,
        typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? ''),
      ]);
    }
    return [['details', String(details)]];
  } catch {
    return [['details', details]];
  }
}

export interface FlowDetectionsProps {
  hours: number;
  detections: UseFlowDetectionsResult;
}

export function FlowDetections({ hours, detections }: FlowDetectionsProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const ackGate = useRouteGate('POST', '/admin/api/flows/detections/:id/ack');
  const [selected, setSelected] = useState<FlowDetection | null>(null);

  const sampleQueryUrl = useMemo(() => {
    if (!selected) return '';
    const params = new URLSearchParams({
      limit: '50',
      hours: String(Math.max(1, hours)),
    });
    if (selected.src_addr) params.set('src_addr', selected.src_addr);
    if (selected.dst_addr) params.set('dst_addr', selected.dst_addr);
    if (selected.dst_port && selected.dst_port > 0) {
      params.set('dst_port', String(selected.dst_port));
    }
    if (selected.protocol && selected.protocol > 0) {
      params.set('protocol', String(selected.protocol));
    }
    return `/admin/api/flows?${params.toString()}`;
  }, [selected, hours]);

  const {
    data: drawerSamples = [],
    isLoading: drawerSamplesLoading,
    isError: drawerSamplesError,
  } = useQuery({
    queryKey: ['flow-detection-samples', selected?.id, sampleQueryUrl],
    queryFn: async () => parseFlowSamples(await apiFetch<unknown>(sampleQueryUrl)),
    enabled: Boolean(selected && sampleQueryUrl),
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  });

  const drawerIps = useMemo(() => {
    const ips: Array<string | undefined> = [selected?.src_addr, selected?.dst_addr];
    for (const s of drawerSamples) {
      ips.push(s.src_addr, s.dst_addr);
    }
    return ips;
  }, [selected, drawerSamples]);

  const geoMap = useGeoLookup(drawerIps);

  const ackMutation = useMutation({
    mutationFn: async (id: number) =>
      apiFetch(`/admin/api/flows/detections/${encodeURIComponent(String(id))}/ack`, {
        method: 'POST',
      }),
    onSuccess: () => {
      toast({ title: 'Flow detection acknowledged', variant: 'success' });
      setSelected(null);
      void queryClient.invalidateQueries({ queryKey: ['flow-detections'] });
    },
    onError: (err: Error) => {
      toast({
        title: 'Could not acknowledge the detection',
        description: err.message,
        variant: 'error',
      });
    },
  });

  const columns = useMemo<ColumnDef<FlowDetection, unknown>[]>(
    () => [
      {
        accessorKey: 'severity',
        header: 'Severity',
        cell: ({ row }) => {
          const sev = row.original.severity || 'info';
          return (
            <span
              className={cn(
                'inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
                severityBadgeClass(sev),
              )}
            >
              {sev}
            </span>
          );
        },
      },
      {
        accessorKey: 'category',
        header: 'Category',
        cell: ({ row }) => <span className="text-xs text-text">{row.original.category || '—'}</span>,
      },
      {
        accessorKey: 'detector',
        header: 'Detector',
        cell: ({ row }) => (
          <code className="rounded bg-bg-panel px-1.5 py-0.5 font-mono text-[11px] text-text">
            {row.original.detector || '—'}
          </code>
        ),
      },
      {
        accessorKey: 'message',
        header: 'Finding',
        cell: ({ row }) => (
          <span className="text-xs text-text">{row.original.message || '—'}</span>
        ),
      },
      {
        accessorKey: 'detected_at',
        header: 'When',
        cell: ({ row }) => (
          <span
            title={row.original.detected_at || ''}
            className="font-mono text-xs text-text-dim whitespace-nowrap"
          >
            {formatRelativeTime(row.original.detected_at)}
          </span>
        ),
      },
      {
        id: 'actions',
        header: '',
        cell: ({ row }) => (
          <div className="flex justify-end">
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                setSelected(row.original);
              }}
              className="min-h-6 rounded border border-border bg-bg-panel px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
            >
              Show
            </button>
          </div>
        ),
      },
    ],
    [],
  );

  if (!detections.visible) {
    return null;
  }

  const detailEntries = parseDetailsEntries(selected?.details);

  return (
    <div
      data-testid="flows-detections-card"
      className="space-y-2.5 rounded-xl border border-border bg-bg-card p-4"
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div className="flex flex-wrap items-baseline gap-2">
          <h2 className="text-xs font-semibold text-text">Detections</h2>
          <span className="text-[11px] text-text-faint">good-vs-bad traffic findings</span>
        </div>
        {detections.isFetching && detections.rows.length > 0 ? (
          <span className="text-[11px] text-text-faint">Refreshing…</span>
        ) : null}
      </div>

      {detections.isCancelled ? (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim"
        >
          <span>Cancelled — showing the previous results</span>
          <button
            type="button"
            onClick={detections.retry}
            className="min-h-6 rounded border border-border bg-bg-card px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {detections.showError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>Could not load flow detections</span>
          <button
            type="button"
            onClick={detections.retry}
            className="min-h-6 rounded border border-border bg-bg-card px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {detections.retryingAfterError ? (
        <div role="status" className="py-2 text-xs text-text-faint">
          Loading…
        </div>
      ) : null}

      {detections.rows.length > 0 ? (
        <div className="relative" aria-busy={detections.isFetching || undefined}>
          {detections.isFetching ? (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 z-10 rounded-lg bg-bg/50 transition-opacity"
            />
          ) : null}
          <ResponsiveDataView
            data={detections.rows}
            columns={columns}
            getRowId={(r) => String(r.id)}
            renderMobileCard={(d) => {
              const sev = d.severity || 'info';
              return (
                <div className="space-y-1 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={cn(
                        'rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
                        severityBadgeClass(sev),
                      )}
                    >
                      {sev}
                    </span>
                    <code className="font-mono text-[11px] text-text">{d.detector || '—'}</code>
                    <span className="text-text-faint">{d.category || ''}</span>
                    <span className="ml-auto font-mono text-[11px] text-text-faint">
                      {formatRelativeTime(d.detected_at)}
                    </span>
                  </div>
                  <div className="text-text">{d.message || '—'}</div>
                </div>
              );
            }}
          />
        </div>
      ) : null}

      <SlideOverDrawer
        open={Boolean(selected)}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title="Detection Details"
        subtitle={selected ? `${selected.detector || 'detector'} · ${selected.category || ''}` : undefined}
        size="xl"
        footer={
          selected ? (
            <button
              type="button"
              disabled={ackMutation.isPending || !ackGate.allowed}
              title={ackGate.reason}
              onClick={() => ackMutation.mutate(selected.id)}
              className="rounded-md bg-accent px-3.5 py-1.5 text-xs font-semibold text-on-accent hover:opacity-90 disabled:opacity-50"
            >
              {ackMutation.isPending ? 'Acknowledging…' : 'Acknowledge & dismiss'}
            </button>
          ) : undefined
        }
      >
        {selected ? (
          <div className="space-y-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-border bg-bg-card px-3 py-2 text-xs">
                <div className="text-[10px] uppercase text-text-faint">Severity</div>
                <div className="mt-0.5">
                  <span
                    className={cn(
                      'inline-block rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase',
                      severityBadgeClass(selected.severity),
                    )}
                  >
                    {selected.severity || 'info'}
                  </span>
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs">
                <div className="text-[10px] uppercase text-text-faint">Detector / Category</div>
                <div className="mt-0.5 font-mono text-text">
                  {selected.detector || '—'} · {selected.category || '—'}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs">
                <div className="text-[10px] uppercase text-text-faint">When</div>
                <div className="mt-0.5 font-mono text-text">
                  {formatDateTime(selected.detected_at)}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs">
                <div className="text-[10px] uppercase text-text-faint">Alert</div>
                <div className="mt-0.5">
                  {selected.alert_id ? (
                    <Link
                      // The alert's own deep link: the Alerts page reads
                      // `alert` out of the URL and opens that alert's
                      // drawer (the same link a notification carries).
                      to={`/alerts?alert=${selected.alert_id}`}
                      onClick={() => setSelected(null)}
                      className="font-mono text-accent-text underline"
                    >
                      View alert #{selected.alert_id}
                    </Link>
                  ) : (
                    <span className="text-text-faint">not escalated</span>
                  )}
                </div>
              </div>
              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs sm:col-span-2">
                <div className="text-[10px] uppercase text-text-faint">Flow</div>
                <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-text">
                  <IpRef
                    ip={selected.src_addr || '?'}
                    geo={lookupGeoEntry(geoMap, selected.src_addr)}
                    showAsnOrg="always"
                  />
                  {selected.dst_addr ? (
                    <>
                      <span className="text-text-faint" aria-hidden="true">
                        →
                      </span>
                      <IpRef
                        ip={selected.dst_addr}
                        port={selected.dst_port}
                        geo={lookupGeoEntry(geoMap, selected.dst_addr)}
                        showAsnOrg="always"
                      />
                    </>
                  ) : null}
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs">
              <div className="text-[10px] uppercase text-text-faint">Message</div>
              <div className="mt-0.5 text-text">{selected.message || '—'}</div>
            </div>

            {detailEntries.length > 0 ? (
              <div className="rounded-lg border border-border bg-bg-panel p-3 font-mono text-xs">
                <div className="mb-1.5 font-sans text-[10px] uppercase text-text-faint">
                  Details
                </div>
                <div className="space-y-1">
                  {detailEntries.map(([key, value]) => (
                    <div key={key} className="break-words">
                      <span className="text-text-faint">{key}:</span>{' '}
                      <span className="text-text">{value}</span>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}

            <div className="space-y-2">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-text-faint">
                Sampled flows
              </div>
              {drawerSamplesLoading ? (
                <div className="text-xs text-text-faint">Loading…</div>
              ) : drawerSamplesError ? (
                <div
                  role="alert"
                  className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
                >
                  Could not load sampled flows.
                </div>
              ) : drawerSamples.length === 0 ? (
                <div className="text-xs text-text-faint">No matching samples.</div>
              ) : (
                <DrawerSamplesList samples={drawerSamples} geoMap={geoMap} />
              )}
            </div>
          </div>
        ) : null}
      </SlideOverDrawer>
    </div>
  );
}

function DrawerSamplesList({
  samples,
  geoMap,
}: {
  samples: FlowSample[];
  geoMap: ReturnType<typeof useGeoLookup>;
}) {
  return (
    <div
      tabIndex={0}
      role="region"
      aria-label="Sampled flows"
      className="max-h-72 overflow-auto rounded-lg border border-border bg-bg-panel"
    >
      <table className="w-full border-collapse text-left text-xs">
        <thead>
          <tr className="border-b border-border bg-bg-card text-[10px] font-semibold uppercase text-text-faint">
            <th scope="col" className="px-2.5 py-2 whitespace-nowrap">
              Time
            </th>
            <th scope="col" className="px-2.5 py-2 whitespace-nowrap">
              Source
            </th>
            <th scope="col" className="px-2.5 py-2 whitespace-nowrap">
              Destination
            </th>
            <th scope="col" className="px-2.5 py-2 whitespace-nowrap">
              Proto
            </th>
            <th scope="col" className="px-2.5 py-2 text-right whitespace-nowrap">
              Bytes
            </th>
            <th scope="col" className="px-2.5 py-2 text-right whitespace-nowrap">
              Pkts
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60 font-mono">
          {samples.map((f, idx) => (
            <tr key={f.id ?? idx}>
              <td className="px-2.5 py-1.5 whitespace-nowrap text-text-dim">
                {formatShortDateTime(f.timestamp)}
              </td>
              <td className="px-2.5 py-1.5 whitespace-nowrap text-text">
                <IpRef
                  ip={f.src_addr}
                  port={f.src_port}
                  country={f.src_country}
                  asn={f.src_asn}
                  asnOrg={f.src_asn_org}
                  geo={lookupGeoEntry(geoMap, f.src_addr)}
                  showAsnOrg="always"
                />
              </td>
              <td className="px-2.5 py-1.5 whitespace-nowrap text-text">
                <IpRef
                  ip={f.dst_addr}
                  port={f.dst_port}
                  country={f.dst_country}
                  asn={f.dst_asn}
                  asnOrg={f.dst_asn_org}
                  geo={lookupGeoEntry(geoMap, f.dst_addr)}
                  showAsnOrg="always"
                />
              </td>
              <td className="px-2.5 py-1.5 whitespace-nowrap text-text-dim">
                {protocolName(f.protocol) || '—'}
              </td>
              <td className="px-2.5 py-1.5 text-right whitespace-nowrap text-text tabular-nums">
                {formatBytes(f.bytes ?? 0)}
              </td>
              <td className="px-2.5 py-1.5 text-right whitespace-nowrap text-text-dim tabular-nums">
                {formatNumber(f.packets ?? 0)}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
