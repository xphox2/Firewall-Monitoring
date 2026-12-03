import { useMemo, useRef, useState } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useChartLoad } from '@/lib/use-chart-load';
import { LoadingOverlay } from '@/components/ui/loading-overlay';
import { LoadNotice } from '@/components/ui/load-notice';
import { apiFetch } from '@/lib/api';
import { cn, formatBytes, formatNumber } from '@/lib/utils';
import {
  CONNECTION_FLOW_RANGES,
  flowAddressRows,
  flowAnalysisAddresses,
  flowProtocolRows,
  flowThroughputPoints,
  hasFlowSamples,
  parseConnectionFlowStats,
  type ConnectionFlowRangeHours,
  type ConnectionFlowStats,
} from '@/lib/connection-flows';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import { protocolName } from '@/lib/flow-view';
import { TimeSeriesChart } from '@/components/charts/time-series-chart';
import { BarList } from '@/components/ui/bar-list';
import { IpRef } from '@/components/ui/ip-ref';
import { Select } from '@/components/ui/input';

/**
 * The per-connection sFlow analysis.
 *
 * The legacy console's "Traffic Analysis" tab (web/admin/connection-detail.html:
 * 193-250, cmd/api/static/js/admin-connection-detail.js:711-844): a range
 * selector, three KPI tiles, a protocol split, a throughput chart, the top
 * sources and destinations, and the top conversations with GeoIP.
 *
 * The endpoint is `GET /admin/api/connections/:id/flows?hours=` -
 * `GetConnectionFlows` (internal/api/handlers/handlers_connections.go) over
 * `GetConnectionFlowStats` (internal/database/connection_detail.go). The
 * response shape is parsed in lib/connection-flows.ts.
 */
export interface ConnectionFlowAnalysisProps {
  connectionId: number;
  /**
   * Whether the connection has flow telemetry at all. False means sFlow is
   * not enabled for it, so the analysis is hidden and explained rather than
   * shown as an empty window.
   */
  hasFlowData?: boolean;
}

export function ConnectionFlowAnalysis({
  connectionId,
  hasFlowData,
}: ConnectionFlowAnalysisProps) {
  const [range, setRange] = useState<ConnectionFlowRangeHours>(24);
  const hours = CONNECTION_FLOW_RANGES.find((option) => option.hours === range)?.hours ?? 24;

  const flowsKey = ['connection-flows', connectionId, hours] as const;
  const flowsQuery = useQuery({
    queryKey: flowsKey,
    queryFn: ({ signal }) =>
      apiFetch<unknown>(`/admin/api/connections/${connectionId}/flows?hours=${hours}`, { signal }),
    // A new range keeps the previous analysis under the overlay (Cancel).
    placeholderData: keepPreviousData,
    // Not before the detail has said the connection HAS flow telemetry: the
    // drawer opens before the detail answers, and a connection without sFlow
    // would be asked for an analysis that is then hidden.
    enabled: hasFlowData === true,
    // Re-read with the rest of the open detail (30 s, paused while hidden).
    refetchInterval: 30_000,
  });
  const flowsLoad = useChartLoad({
    query: flowsQuery,
    queryKey: flowsKey,
    what: 'flow analysis',
    enabled: hasFlowData === true,
  });
  const data = flowsLoad.data;
  const { isFetching, refetch } = flowsQuery;
  const isLoading = flowsQuery.isLoading;
  // Nothing to show and the request failed: say so, with Retry.
  const isError = flowsQuery.isError && data === undefined;
  const firstLoadHostRef = useRef<HTMLDivElement | null>(null);

  const stats = useMemo<ConnectionFlowStats>(
    () => parseConnectionFlowStats(data),
    [data],
  );

  // The addresses the analysis mentions, for the shared GeoIP lookup.
  const addresses = useMemo(() => flowAnalysisAddresses(stats), [stats]);
  const geoMap = useGeoLookup(addresses);

  const throughput = useMemo(() => flowThroughputPoints(stats), [stats]);
  const hasSamples = hasFlowSamples(stats);

  // The connection detail has not answered yet (or failed - the drawer says
  // so); there is nothing to state about flow telemetry either way.
  if (hasFlowData === undefined) return null;

  if (hasFlowData === false) {
    return (
      <div className="rounded-xl border border-border bg-bg-card p-3.5">
        <h3 className="text-xs font-semibold text-text">sFlow traffic analysis</h3>
        <p className="mt-1.5 text-[11px] text-text-faint">
          Flow telemetry is not available for this connection: sFlow is not enabled on its
          endpoints, or it reports nothing for them. The bandwidth chart above is built from the
          tunnel and interface counters instead.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <label className="text-[11px] font-medium text-text-dim" htmlFor="conn-flow-range">
            Time range
          </label>
          <Select
            id="conn-flow-range"
            className="w-auto"
            value={String(hours)}
            onChange={(e) => {
              const next = CONNECTION_FLOW_RANGES.find(
                (option) => option.hours === Number(e.target.value),
              );
              if (next) setRange(next.hours);
            }}
          >
            {CONNECTION_FLOW_RANGES.map((option) => (
              <option key={option.hours} value={option.hours}>
                {option.label}
              </option>
            ))}
          </Select>
        </div>
        {isFetching && !isLoading && !flowsLoad.chartProps.isLoading ? (
          <span className="text-[11px] text-text-faint">Refreshing…</span>
        ) : null}
      </div>

      {isError ? (
        <div
          role="alert"
          className="rounded-lg border border-sig-crit/40 bg-sig-crit/10 px-3 py-2 text-xs text-sig-crit-text"
        >
          <p>Could not load the flow analysis for this connection.</p>
          <button
            type="button"
            onClick={() => void refetch()}
            className="mt-1.5 rounded border border-sig-crit/40 px-2 py-1 text-[11px] font-semibold text-sig-crit-text hover:bg-sig-crit/10"
          >
            Retry
          </button>
        </div>
      ) : isLoading ? (
        <div
          ref={firstLoadHostRef}
          className="fwmon-load-host rounded-xl border border-border bg-bg-card p-6 text-center text-xs text-text-dim"
        >
          Loading the flow analysis…
          <LoadingOverlay
            active
            label="Loading the flow analysis…"
            dim={false}
            hostRef={firstLoadHostRef}
            onCancel={flowsLoad.chartProps.onCancelLoad}
          />
        </div>
      ) : data === undefined ? (
        <LoadNotice notice={flowsLoad.chartProps.notice} />
      ) : !hasSamples ? (
        <div className="rounded-lg border border-accent/30 bg-accent/5 px-3 py-2.5 text-[11px] text-accent-text">
          sFlow is enabled but no traffic samples match this connection&rsquo;s tunnel interfaces
          in the selected window. Widen the range, or check that the endpoints are exporting
          flows.
        </div>
      ) : (
        <>
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
            <Kpi label="Total bytes" value={formatBytes(stats.total_bytes)} />
            <Kpi label="Total packets" value={formatNumber(stats.total_packets)} />
            <Kpi label="Total flows" value={formatNumber(stats.total_flows)} />
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <BarList
              title="Protocol distribution"
              subtitle="by flow records"
              rows={flowProtocolRows(stats)}
              limit={Number.POSITIVE_INFINITY}
              empty="No protocol records in this window."
            />

            <div className="rounded-xl border border-border bg-bg-card p-3.5">
              <TimeSeriesChart
                title="Throughput"
                timestamps={throughput.map((point) => point.ts)}
                series={[
                  {
                    label: 'Throughput',
                    color: 'var(--fwmon-series-1)',
                    values: throughput.map((point) => point.bps),
                  },
                ]}
                kind="bps"
                height={220}
                emptyMessage="No throughput in this window."
                {...flowsLoad.chartProps}
              />
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 xl:grid-cols-2">
            <BarList
              title="Top sources"
              subtitle="by bytes"
              rows={flowAddressRows(stats.top_sources)}
              bytes
              limit={Number.POSITIVE_INFINITY}
              empty="No source addresses in this window."
              renderLabel={(row) => (
                <IpRef ip={row.key} geo={lookupGeoEntry(geoMap, row.key)} />
              )}
            />
            <BarList
              title="Top destinations"
              subtitle="by bytes"
              rows={flowAddressRows(stats.top_destinations)}
              bytes
              limit={Number.POSITIVE_INFINITY}
              empty="No destination addresses in this window."
              renderLabel={(row) => (
                <IpRef ip={row.key} geo={lookupGeoEntry(geoMap, row.key)} />
              )}
            />
          </div>

          <div className="rounded-xl border border-border bg-bg-card p-3.5">
            <h3 className="mb-2 text-xs font-semibold text-text">Top conversations</h3>
            {stats.top_conversations.length === 0 ? (
              <p className="py-1 text-[11px] text-text-faint">No conversations in this window.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-[10px] uppercase tracking-wider text-text-faint">
                      <th scope="col" className="px-2 py-1.5">Source</th>
                      <th scope="col" className="px-2 py-1.5">Destination</th>
                      <th scope="col" className="px-2 py-1.5">Protocol</th>
                      <th scope="col" className="px-2 py-1.5 text-right">Bytes</th>
                      <th scope="col" className="px-2 py-1.5 text-right">Packets</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/60">
                    {stats.top_conversations.map((row, idx) => (
                      <tr key={`${row.src_addr}-${row.src_port}-${row.dst_addr}-${row.dst_port}-${idx}`}>
                        <td className="px-2 py-1.5">
                          <IpRef
                            ip={row.src_addr}
                            port={row.src_port}
                            geo={lookupGeoEntry(geoMap, row.src_addr)}
                            showAsnOrg="xl"
                          />
                        </td>
                        <td className="px-2 py-1.5">
                          <IpRef
                            ip={row.dst_addr}
                            port={row.dst_port}
                            geo={lookupGeoEntry(geoMap, row.dst_addr)}
                            showAsnOrg="xl"
                          />
                        </td>
                        <td className="px-2 py-1.5 font-mono text-[10px] text-text-dim">
                          {protocolName(row.protocol) || row.protocol || '—'}
                        </td>
                        <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text">
                          {formatBytes(row.bytes)}
                        </td>
                        <td className="px-2 py-1.5 text-right font-mono text-[10px] text-text-dim">
                          {formatNumber(row.packets)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function Kpi({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className="rounded-lg border border-border bg-bg-panel p-2.5">
      <div className="text-[10px] uppercase text-text-faint">{label}</div>
      <div className={cn('mt-0.5 font-mono text-sm font-bold', tone ?? 'text-text')}>{value}</div>
    </div>
  );
}
