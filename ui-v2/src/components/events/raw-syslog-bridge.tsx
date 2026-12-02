import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { ApiError, apiFetch } from '@/lib/api';
import { ParsedSyslogFields } from '@/components/alerts/parsed-syslog-fields';

interface RawSyslogRow {
  id: number;
  timestamp?: string;
  hostname?: string;
  source_ip?: string;
  message?: string;
}

export interface RawSyslogBridgeProps {
  /** The id of the syslog row the event was normalized from. */
  rawId: number | null | undefined;
  /** That row's exact timestamp: it names the partition to read. */
  rawTs?: string | null;
}

/**
 * "View raw syslog": the original log line behind a normalized event.
 *
 * The line is fetched only when the operator asks for it. It is best effort:
 * the raw row may already be archived or past retention, and that is a quiet
 * note, not an error.
 */
export function RawSyslogBridge({ rawId, rawTs }: RawSyslogBridgeProps) {
  const [open, setOpen] = useState(false);
  const hasRaw = rawId !== null && rawId !== undefined;

  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ['event-raw-syslog', rawId, rawTs],
    queryFn: () =>
      apiFetch<RawSyslogRow | null>(
        `/admin/api/syslog/${encodeURIComponent(String(rawId))}${
          rawTs ? `?ts=${encodeURIComponent(rawTs)}` : ''
        }`,
      ),
    enabled: open && hasRaw,
    retry: false,
    staleTime: 300_000,
  });

  if (!hasRaw) return null;

  const gone = (isError && error instanceof ApiError && error.status === 404) || (open && !isLoading && !isError && !data);

  return (
    <section className="space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={() => setOpen((value) => !value)}
          aria-expanded={open}
          className="rounded-md border border-border bg-bg-panel px-2.5 py-1 text-[11px] font-medium text-text hover:bg-bg-hover"
        >
          {open ? 'Hide raw syslog' : 'View raw syslog'}
        </button>
        <span className="font-mono text-[10px] text-text-faint">syslog #{rawId}</span>
      </div>
      {open && isLoading && <p className="text-[11px] text-text-dim">Loading the raw line…</p>}
      {open && gone && (
        <p className="text-[11px] text-text-faint">
          The raw line is no longer available (archived or outside retention).
        </p>
      )}
      {open && isError && !gone && (
        <div role="alert" className="flex flex-wrap items-center gap-2 text-[11px] text-sig-crit-text">
          <span>
            The raw syslog line could not be loaded:{' '}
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
      )}
      {open && data && (
        <div className="space-y-2">
          {(data.source_ip || data.hostname) && (
            <p className="text-[11px] text-text-dim">
              {data.source_ip ? (
                <>
                  Source <span className="font-mono text-text">{data.source_ip}</span>
                </>
              ) : null}
              {data.source_ip && data.hostname ? ' · ' : null}
              {data.hostname ? (
                <>
                  Host <span className="font-mono text-text">{data.hostname}</span>
                </>
              ) : null}
            </p>
          )}
          <ParsedSyslogFields raw={data.message} />
          <pre className="max-h-60 overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-bg-panel p-3 font-mono text-[11px] text-text">
            {data.message || ''}
          </pre>
        </div>
      )}
    </section>
  );
}
