import { useCallback, useEffect, useRef, useState } from 'react';
import { hashKey, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { filterLoadMessage, type FilterLoadNotice } from './filter-load';

/** The parts of a `useQuery` result the chart load reads. */
export interface ChartLoadQuery<T> {
  data: T | undefined;
  isLoading: boolean;
  isError: boolean;
  isSuccess: boolean;
  isFetching: boolean;
  isPlaceholderData: boolean;
  errorUpdatedAt: number;
  refetch: () => Promise<unknown>;
}

export interface UseChartLoadOptions<T> {
  /**
   * The chart's query. For a range change to keep the previous chart it
   * uses `placeholderData: keepPreviousData`; for Cancel to really stop the
   * request its query function passes React Query's `signal` to `apiFetch`.
   */
  query: ChartLoadQuery<T>;
  queryKey: QueryKey;
  /** What the chart shows, for the notice: "chart", "syslog volume". */
  what?: string;
  /** The chart's own "nothing in this range" text. */
  emptyMessage?: string;
  /** False while the query is not meant to run (a hidden panel). */
  enabled?: boolean;
  /**
   * Called after the operator cancels. A chart whose range or zoom changed
   * puts the control back to the window that is on screen here, as V1 did,
   * so the pill never names a range the chart is not showing. It may run
   * more than once for one cancel (every overlay sharing the load answers
   * Escape), so it must set state, not toggle it.
   */
  onCancelled?: () => void;
}

/** Spread onto `<TimeSeriesChart>`. */
export interface ChartLoadProps {
  isLoading: boolean;
  onCancelLoad?: () => void;
  notice: FilterLoadNotice | null;
  emptyMessage?: string;
}

export interface ChartLoad<T> {
  /** The data to draw: the query's, or the last chart drawn while a load did not land. */
  data: T | undefined;
  chartProps: ChartLoadProps;
}

/**
 * The chart-load behaviour of the classic console (`chartLoad` +
 * `chartNotice`) for any chart fed by one query:
 *
 * - the first load and a range change show the overlay with Cancel (and
 *   Escape); a background poll does not;
 * - Cancel aborts the request and keeps the previous chart, saying
 *   "Cancelled — showing the previous results" with Retry and Dismiss;
 * - a failed load keeps the previous chart with "Could not load …" and
 *   Retry, and with no chart to keep it says so instead of "no data".
 */
export function useChartLoad<T>({
  query,
  queryKey,
  what = 'chart',
  emptyMessage,
  enabled = true,
  onCancelled,
}: UseChartLoadOptions<T>): ChartLoad<T> {
  const queryClient = useQueryClient();
  const hash = hashKey(queryKey);
  const [lastGood, setLastGood] = useState<T | undefined>(undefined);
  const [cancelledHash, setCancelledHash] = useState<string | null>(null);
  const [dismissed, setDismissed] = useState<string | null>(null);

  useEffect(() => {
    if (query.isSuccess && !query.isPlaceholderData && query.data !== undefined) setLastGood(query.data);
  }, [query.isSuccess, query.isPlaceholderData, query.data]);

  // A new fetch (a Retry, a poll, a new range) supersedes the cancel.
  useEffect(() => {
    if (query.isFetching) setCancelledHash(null);
  }, [query.isFetching]);

  const onCancelledRef = useRef(onCancelled);
  onCancelledRef.current = onCancelled;
  const cancel = useCallback(() => {
    void queryClient.cancelQueries({ queryKey, exact: true });
    setCancelledHash(hash);
    onCancelledRef.current?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryClient, hash]);

  const cancelled = cancelledHash === hash;
  const data = query.data ?? (query.isError || cancelled ? lastGood : undefined);
  const hasData = data !== undefined;
  const loading = enabled && (query.isLoading || (query.isFetching && query.isPlaceholderData));

  let notice: FilterLoadNotice | null = null;
  const errorTag = `e:${hash}:${query.errorUpdatedAt}`;
  const cancelTag = `c:${hash}`;
  if (cancelled && dismissed !== cancelTag) {
    notice = {
      message: filterLoadMessage('cancelled', hasData, what),
      onRetry: () => {
        setCancelledHash(null);
        void query.refetch();
      },
      onDismiss: () => setDismissed(cancelTag),
    };
  } else if (enabled && query.isError && !query.isFetching && dismissed !== errorTag) {
    notice = {
      message: filterLoadMessage('failed', hasData, what),
      onRetry: () => void query.refetch(),
      onDismiss: () => setDismissed(errorTag),
    };
  }

  // With nothing drawn, the empty text must not claim "no data in this range".
  const failedEmpty = !hasData && (cancelled || query.isError);
  const chartProps: ChartLoadProps = {
    isLoading: loading,
    onCancelLoad: loading ? cancel : undefined,
    notice,
  };
  // Only set when there is something to say, so a caller's own
  // `emptyMessage` written before the spread survives it.
  const empty = failedEmpty
    ? cancelled
      ? 'Load cancelled.'
      : `The ${what} could not be loaded.`
    : emptyMessage;
  if (empty !== undefined) chartProps.emptyMessage = empty;
  return { data, chartProps };
}
