import { useMemo, useState } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { FlowSample } from '@/lib/flows';
import type { FlowSamplesState } from '@/lib/flow-samples-state';
import {
  categoryLabel,
  directionLabel,
  eventLabel,
  protocolName,
  sourceLabel,
} from '@/lib/flow-view';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import {
  formatBytes,
  formatDateTime,
  formatNumber,
  formatShortDateTime,
} from '@/lib/utils';
import { IpRef } from '@/components/ui/ip-ref';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';
import { SlideOverDrawer } from '@/components/ui/slide-over-drawer';
import { Spinner } from '@/components/ui/spinner';

export interface FlowSamplesProps {
  samplesState: FlowSamplesState;
  onLoadMore: () => void;
  onCancel: () => void;
  onRetry: () => void;
}

export function FlowSamples({
  samplesState,
  onLoadMore,
  onCancel,
  onRetry,
}: FlowSamplesProps) {
  const [selectedSample, setSelectedSample] = useState<FlowSample | null>(null);

  const addresses = useMemo(() => {
    const out: Array<string | undefined> = [];
    for (const s of samplesState.rows) {
      out.push(s.src_addr, s.dst_addr);
    }
    if (selectedSample) {
      out.push(selectedSample.src_addr, selectedSample.dst_addr);
    }
    return out;
  }, [samplesState.rows, selectedSample]);

  const geoMap = useGeoLookup(addresses);
  const isBusy =
    samplesState.status === 'loading' || samplesState.status === 'loadingMore';

  const columns = useMemo<ColumnDef<FlowSample, unknown>[]>(
    () => [
      {
        accessorKey: 'timestamp',
        header: 'Time',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap tabular-nums">
            {formatShortDateTime(row.original.timestamp)}
          </span>
        ),
      },
      {
        id: 'src',
        header: 'Src IP:Port',
        meta: {
          headerClassName: 'px-2 lg:w-1/2',
          cellClassName: 'px-2 lg:w-1/2 lg:max-w-0 lg:overflow-hidden',
        },
        cell: ({ row }) => {
          const f = row.original;
          return (
            <IpRef
              ip={f.src_addr}
              port={f.src_port}
              country={f.src_country}
              asn={f.src_asn}
              asnOrg={f.src_asn_org}
              geo={lookupGeoEntry(geoMap, f.src_addr)}
              showAsnOrg="2xl"
              className="w-full min-w-0"
            />
          );
        },
      },
      {
        id: 'arrow',
        header: '',
        meta: {
          headerClassName: 'w-px px-1',
          cellClassName: 'w-px px-1 whitespace-nowrap',
        },
        cell: () => (
          <span className="font-mono text-text-faint whitespace-nowrap" aria-hidden="true">
            →
          </span>
        ),
      },
      {
        id: 'dst',
        header: 'Dst IP:Port',
        meta: {
          headerClassName: 'px-2 lg:w-1/2',
          cellClassName: 'px-2 lg:w-1/2 lg:max-w-0 lg:overflow-hidden',
        },
        cell: ({ row }) => {
          const f = row.original;
          return (
            <IpRef
              ip={f.dst_addr}
              port={f.dst_port}
              country={f.dst_country}
              asn={f.dst_asn}
              asnOrg={f.dst_asn_org}
              geo={lookupGeoEntry(geoMap, f.dst_addr)}
              showAsnOrg="2xl"
              className="w-full min-w-0"
            />
          );
        },
      },
      {
        id: 'protocol',
        header: 'Protocol',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap">
            {protocolName(row.original.protocol) || '—'}
          </span>
        ),
      },
      {
        id: 'service',
        header: 'Service',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap tabular-nums">
            {row.original.service_port ? String(row.original.service_port) : '—'}
          </span>
        ),
      },
      {
        id: 'source',
        header: 'Source',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="text-xs text-text-dim whitespace-nowrap">
            {sourceLabel(row.original.flow_source ?? 0) || '—'}
          </span>
        ),
      },
      {
        id: 'event',
        header: 'Event',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => {
          const ev = row.original.firewall_event;
          return (
            <span className="text-xs text-text-dim whitespace-nowrap">
              {ev && Number(ev) !== 0 ? eventLabel(ev) : '—'}
            </span>
          );
        },
      },
      {
        accessorKey: 'bytes',
        header: 'Bytes',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text whitespace-nowrap tabular-nums">
            {formatBytes(row.original.bytes ?? 0)}
          </span>
        ),
      },
      {
        accessorKey: 'packets',
        header: 'Packets',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap tabular-nums">
            {formatNumber(row.original.packets ?? 0)}
          </span>
        ),
      },
      {
        id: 'rate',
        header: 'Rate',
        meta: {
          headerClassName: 'w-px px-2',
          cellClassName: 'w-px px-2 whitespace-nowrap',
        },
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim whitespace-nowrap tabular-nums">
            {row.original.sampling_rate ? `1:${row.original.sampling_rate}` : '—'}
          </span>
        ),
      },
    ],
    [geoMap],
  );

  const srcInspectorGeo = selectedSample
    ? lookupGeoEntry(geoMap, selectedSample.src_addr)
    : null;
  const dstInspectorGeo = selectedSample
    ? lookupGeoEntry(geoMap, selectedSample.dst_addr)
    : null;

  return (
    <div className="space-y-3">
      {isBusy ? (
        <div
          data-testid="flows-samples-loading"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim"
        >
          <span className="inline-flex items-center gap-2">
            <Spinner />
            <span role="status" aria-live="polite">
              {samplesState.status === 'loadingMore' ? 'Loading more…' : 'Loading…'}
            </span>
          </span>
          <button
            type="button"
            onMouseDown={(e) => e.preventDefault()}
            onClick={onCancel}
            className="min-h-6 rounded border border-border bg-bg-card px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Cancel
          </button>
        </div>
      ) : null}

      {samplesState.notice?.kind === 'error' ? (
        <div
          role="alert"
          data-testid="flows-samples-error"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <span>{samplesState.notice.message}</span>
          <button
            type="button"
            onClick={onRetry}
            className="min-h-6 rounded border border-border bg-bg-card px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {samplesState.notice?.kind === 'cancelled' ? (
        <div
          role="status"
          data-testid="flows-samples-cancelled"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-bg-panel px-3 py-2 text-xs text-text-dim"
        >
          <span>{samplesState.notice.message}</span>
          <button
            type="button"
            onClick={onRetry}
            className="min-h-6 rounded border border-border bg-bg-card px-2.5 py-0.5 text-xs font-medium text-text hover:bg-bg-hover"
          >
            Retry
          </button>
        </div>
      ) : null}

      {samplesState.rows.length > 0 ||
      (!isBusy &&
        samplesState.status !== 'cancelled' &&
        samplesState.status !== 'error') ? (
        <div
          className="relative"
          aria-busy={(isBusy && samplesState.rows.length > 0) || undefined}
        >
          {isBusy && samplesState.rows.length > 0 ? (
            <div
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 z-10 rounded-lg bg-bg/50 transition-opacity"
            />
          ) : null}
          <ResponsiveDataView
            data={samplesState.rows}
            columns={columns}
            isLoading={false}
            getRowId={(r, idx) => (r.id != null ? String(r.id) : `sample-${idx}`)}
            onRowClick={(row) => setSelectedSample(row)}
            rowLabel={(s) =>
              `Inspect sample ${s.src_addr ?? ''}${s.src_port ? `:${s.src_port}` : ''} to ${
                s.dst_addr ?? ''
              }${s.dst_port ? `:${s.dst_port}` : ''}`
            }
            emptyTitle="No flow samples match these filters"
            emptyDescription="Widen the time range or clear filters."
            renderMobileCard={(s) => (
              <div className="space-y-1 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <IpRef
                    ip={s.src_addr}
                    port={s.src_port}
                    country={s.src_country}
                    asn={s.src_asn}
                    asnOrg={s.src_asn_org}
                    geo={lookupGeoEntry(geoMap, s.src_addr)}
                    showAsnOrg="always"
                  />
                  <span className="text-text-faint" aria-hidden="true">
                    →
                  </span>
                  <IpRef
                    ip={s.dst_addr}
                    port={s.dst_port}
                    country={s.dst_country}
                    asn={s.dst_asn}
                    asnOrg={s.dst_asn_org}
                    geo={lookupGeoEntry(geoMap, s.dst_addr)}
                    showAsnOrg="always"
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-text-dim tabular-nums">
                  <span>
                    {formatShortDateTime(s.timestamp)} · {protocolName(s.protocol) || '—'}
                    {s.service_port ? ` · svc ${s.service_port}` : ''}
                    {s.firewall_event && Number(s.firewall_event) !== 0
                      ? ` · ${eventLabel(s.firewall_event)}`
                      : ''}
                  </span>
                  <span>
                    {formatBytes(s.bytes ?? 0)} · {formatNumber(s.packets ?? 0)} pkts
                    {s.sampling_rate ? ` · 1:${s.sampling_rate}` : ''}
                  </span>
                </div>
              </div>
            )}
          />
        </div>
      ) : null}

      {samplesState.rows.length > 0 ? (
        <div className="flex flex-wrap items-center gap-3 pt-1">
          {samplesState.hasMore ? (
            <button
              type="button"
              disabled={samplesState.status !== 'ready'}
              onClick={onLoadMore}
              className="min-h-7 rounded-md border border-border bg-bg-panel px-3 py-1 text-xs font-medium text-text hover:bg-bg-hover disabled:cursor-not-allowed disabled:opacity-50"
            >
              Load more
            </button>
          ) : null}
          <span className="text-xs text-text-faint tabular-nums">
            {samplesState.rows.length.toLocaleString()} loaded (recent samples only)
          </span>
        </div>
      ) : null}

      <SlideOverDrawer
        open={Boolean(selectedSample)}
        onOpenChange={(open) => {
          if (!open) setSelectedSample(null);
        }}
        title="Flow Sample Inspector"
        subtitle={selectedSample ? formatDateTime(selectedSample.timestamp) : undefined}
        size="lg"
      >
        {selectedSample ? (
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 sm:col-span-2">
                <div className="text-[10px] uppercase text-text-faint">Source</div>
                <div className="mt-0.5 text-xs text-text">
                  <IpRef
                    ip={selectedSample.src_addr}
                    port={selectedSample.src_port}
                    country={selectedSample.src_country}
                    asn={selectedSample.src_asn}
                    asnOrg={selectedSample.src_asn_org}
                    geo={srcInspectorGeo}
                    showAsnOrg="always"
                  />
                </div>
              </div>

              <div className="rounded-lg border border-border bg-bg-panel px-3 py-2 sm:col-span-2">
                <div className="text-[10px] uppercase text-text-faint">Destination</div>
                <div className="mt-0.5 text-xs text-text">
                  <IpRef
                    ip={selectedSample.dst_addr}
                    port={selectedSample.dst_port}
                    country={selectedSample.dst_country}
                    asn={selectedSample.dst_asn}
                    asnOrg={selectedSample.dst_asn_org}
                    geo={dstInspectorGeo}
                    showAsnOrg="always"
                  />
                </div>
              </div>

              {[
                ['Protocol', protocolName(selectedSample.protocol) || '—'],
                [
                  'Service port',
                  selectedSample.service_port ? String(selectedSample.service_port) : '—',
                ],
                ['Bytes', formatBytes(selectedSample.bytes ?? 0)],
                ['Packets', formatNumber(selectedSample.packets ?? 0)],
                [
                  'Sampling rate',
                  selectedSample.sampling_rate ? `1:${selectedSample.sampling_rate}` : '—',
                ],
                ['Exporter', sourceLabel(selectedSample.flow_source ?? 0) || '—'],
                [
                  'Firewall event',
                  selectedSample.firewall_event && Number(selectedSample.firewall_event) !== 0
                    ? eventLabel(selectedSample.firewall_event)
                    : '—',
                ],
                [
                  'Application',
                  selectedSample.app_category !== undefined
                    ? categoryLabel(selectedSample.app_category)
                    : '—',
                ],
                [
                  'Direction',
                  selectedSample.direction !== undefined
                    ? directionLabel(selectedSample.direction)
                    : '—',
                ],
                ['Device', selectedSample.device_id ? `#${selectedSample.device_id}` : '—'],
                ['Probe', selectedSample.probe_id ? `#${selectedSample.probe_id}` : '—'],
                ['Sampler', selectedSample.sampler_address || '—'],
                [
                  'TCP flags',
                  selectedSample.tcp_flags != null ? String(selectedSample.tcp_flags) : '—',
                ],
              ].map(([label, value]) => (
                <div
                  key={label}
                  className="rounded-lg border border-border bg-bg-panel px-2.5 py-2"
                >
                  <div className="text-[10px] uppercase text-text-faint">{label}</div>
                  <div className="font-mono text-xs text-text">{value}</div>
                </div>
              ))}
            </div>

            <details className="rounded-lg border border-border bg-bg-card p-3">
              <summary className="cursor-pointer text-xs font-semibold text-text">
                Raw sample JSON
              </summary>
              <pre className="mt-2 max-h-64 overflow-auto rounded border border-border bg-bg-panel p-2 font-mono text-[10px] text-text-dim">
                {JSON.stringify(selectedSample, null, 2)}
              </pre>
            </details>
          </div>
        ) : null}
      </SlideOverDrawer>
    </div>
  );
}
