import { useMemo } from 'react';
import type { ColumnDef } from '@tanstack/react-table';
import type { FlowConversation } from '@/lib/flows';
import { protocolName } from '@/lib/flow-view';
import { lookupGeoEntry, useGeoLookup } from '@/lib/use-geo-lookup';
import { formatBytes, formatNumber } from '@/lib/utils';
import { IpRef } from '@/components/ui/ip-ref';
import { ResponsiveDataView } from '@/components/ui/responsive-data-view';

export interface FlowConversationsProps {
  conversations: FlowConversation[];
  totalBytes: number;
  isFetching: boolean;
  onDrill: (conversation: FlowConversation) => void;
}

export function FlowConversations({
  conversations,
  totalBytes,
  isFetching,
  onDrill,
}: FlowConversationsProps) {
  const addresses = useMemo(() => {
    const out: string[] = [];
    for (const c of conversations) {
      if (c.src_addr) out.push(c.src_addr);
      if (c.dst_addr) out.push(c.dst_addr);
    }
    return out;
  }, [conversations]);

  const geoMap = useGeoLookup(addresses);
  const denom = totalBytes > 0 ? totalBytes : 1;

  const columns = useMemo<ColumnDef<FlowConversation, unknown>[]>(
    () => [
      {
        id: 'source',
        header: 'Source',
        cell: ({ row }) => (
          <IpRef
            ip={row.original.src_addr}
            geo={lookupGeoEntry(geoMap, row.original.src_addr)}
            showAsnOrg="xl"
          />
        ),
      },
      {
        id: 'arrow',
        header: '',
        cell: () => (
          <span className="font-mono text-text-faint" aria-hidden="true">
            →
          </span>
        ),
      },
      {
        id: 'destination',
        header: 'Destination',
        cell: ({ row }) => (
          <IpRef
            ip={row.original.dst_addr}
            port={row.original.dst_port}
            geo={lookupGeoEntry(geoMap, row.original.dst_addr)}
            showAsnOrg="xl"
          />
        ),
      },
      {
        id: 'protocol',
        header: 'Protocol',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim">
            {protocolName(row.original.protocol) || '—'}
          </span>
        ),
      },
      {
        accessorKey: 'bytes',
        header: 'Bytes',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text tabular-nums">
            {formatBytes(row.original.bytes ?? 0)}
          </span>
        ),
      },
      {
        accessorKey: 'packets',
        header: 'Packets',
        cell: ({ row }) => (
          <span className="font-mono text-xs text-text-dim tabular-nums">
            {formatNumber(row.original.packets ?? 0)}
          </span>
        ),
      },
      {
        id: 'pct',
        header: '%',
        cell: ({ row }) => {
          const pct = ((row.original.bytes ?? 0) / denom) * 100;
          return (
            <span className="font-mono text-xs text-text-dim tabular-nums">
              {pct.toFixed(1)}%
            </span>
          );
        },
      },
    ],
    [geoMap, denom],
  );

  const dimmed = isFetching && conversations.length > 0;

  return (
    <div className="relative" aria-busy={dimmed || undefined}>
      {dimmed ? (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-10 rounded-lg bg-bg/50 transition-opacity"
        />
      ) : null}
      <ResponsiveDataView
        data={conversations}
        columns={columns}
        isLoading={false}
        onRowClick={onDrill}
        rowLabel={(c) =>
          `Inspect flows from ${c.src_addr} to ${c.dst_addr}${
            c.dst_port && c.dst_port > 0 ? `:${c.dst_port}` : ''
          }`
        }
        emptyTitle="No conversations"
        emptyDescription="Widen the time range or clear filters."
        renderMobileCard={(c) => {
          const pct = (((c.bytes ?? 0) / denom) * 100).toFixed(1);
          return (
            <div className="space-y-1 text-xs">
              <div className="flex flex-wrap items-center gap-1.5">
                <IpRef
                  ip={c.src_addr}
                  geo={lookupGeoEntry(geoMap, c.src_addr)}
                  showAsnOrg="always"
                />
                <span className="text-text-faint" aria-hidden="true">
                  →
                </span>
                <IpRef
                  ip={c.dst_addr}
                  port={c.dst_port}
                  geo={lookupGeoEntry(geoMap, c.dst_addr)}
                  showAsnOrg="always"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-text-dim tabular-nums">
                <span>{protocolName(c.protocol) || '—'}</span>
                <span>
                  {formatBytes(c.bytes ?? 0)} · {formatNumber(c.packets ?? 0)} pkts · {pct}%
                </span>
              </div>
            </div>
          );
        }}
      />
    </div>
  );
}
