import { useQuery } from '@tanstack/react-query';
import { apiFetch } from '@/lib/api';
import { formatBytes, formatDateTime, formatNumber } from '@/lib/utils';
import { protocolName } from '@/lib/flow-view';
import { buildDetectionSamplesQuery, type FlowSampleRow } from '@/lib/detection-samples';

export interface DetectionSamplesProps {
  srcAddr: string;
  dstAddr?: string;
  dstPort?: number;
}

/**
 * The sampled packets behind a detection.
 *
 * The detection's score is a number of sampled bytes or flows; this is the
 * rows it was computed from. It is fetched only when the operator opens it
 * (one request per detection), over the last 7 days, newest first.
 */
export function DetectionSamples({ srcAddr, dstAddr, dstPort }: DetectionSamplesProps) {
  const query = buildDetectionSamplesQuery({ srcAddr, dstAddr, dstPort });
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['detection-samples', query],
    queryFn: () => apiFetch<FlowSampleRow[] | null>(`/admin/api/flows?${query}`),
    staleTime: 60_000,
  });
  const rows = data ?? [];

  if (isLoading) {
    return <p className="py-1.5 text-[11px] text-text-dim">Loading sampled packets…</p>;
  }
  if (isError) {
    return (
      <div role="alert" className="flex flex-wrap items-center gap-2 py-1.5 text-[11px] text-sig-crit-text">
        <span>
          Could not load the sampled packets:{' '}
          {error instanceof Error ? error.message : 'request failed'}
        </span>
        <button
          type="button"
          onClick={() => void refetch()}
          className="rounded-md border border-border bg-bg-panel px-2 py-0.5 text-[11px] font-medium text-text hover:bg-bg-hover"
        >
          Retry
        </button>
      </div>
    );
  }
  if (rows.length === 0) {
    return (
      <p className="py-1.5 text-[11px] text-text-faint">
        No matching samples in the last 7 days.
      </p>
    );
  }
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left font-mono text-[10px]">
        <caption className="sr-only">Sampled packets for {srcAddr}</caption>
        <thead>
          <tr className="border-b border-border uppercase tracking-wider text-text-faint">
            <th scope="col" className="px-1.5 py-1">Time</th>
            <th scope="col" className="px-1.5 py-1">Source</th>
            <th scope="col" className="px-1.5 py-1">Destination</th>
            <th scope="col" className="px-1.5 py-1">Proto</th>
            <th scope="col" className="px-1.5 py-1 text-right">Bytes</th>
            <th scope="col" className="px-1.5 py-1 text-right">Pkts</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border/60">
          {rows.map((row) => (
            <tr key={row.id}>
              <td className="whitespace-nowrap px-1.5 py-1 text-text-dim">
                {formatDateTime(row.timestamp)}
              </td>
              <td className="whitespace-nowrap px-1.5 py-1 text-text">
                {row.src_addr}
                {row.src_port ? <span className="text-text-faint">:{row.src_port}</span> : null}
              </td>
              <td className="whitespace-nowrap px-1.5 py-1 text-text">
                {row.dst_addr}
                {row.dst_port ? <span className="text-text-faint">:{row.dst_port}</span> : null}
              </td>
              <td className="px-1.5 py-1 text-text-dim">{protocolName(row.protocol)}</td>
              <td className="px-1.5 py-1 text-right text-text-dim">{formatBytes(row.bytes)}</td>
              <td className="px-1.5 py-1 text-right text-text-dim">{formatNumber(row.packets)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
