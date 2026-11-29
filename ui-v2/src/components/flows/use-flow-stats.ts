import { useCallback, useMemo, useRef, useState } from 'react';
import {
  CancelledError,
  isCancelledError,
  useQuery,
  useQueryClient,
} from '@tanstack/react-query';
import { buildFlowQuery, type FlowFilters, type FlowStats } from '@/lib/flows';
import {
  flowStatsPlaceholder,
  runFlowStatsStream,
  type FlowStatsProgress,
} from '@/lib/flow-stats-stream';

export interface UseFlowStatsResult {
  query: string;
  attempt: number;
  displayStats: FlowStats | undefined;
  isFetching: boolean;
  isError: boolean;
  showError: boolean;
  errorMessage: string;
  isCancelled: boolean;
  progress: FlowStatsProgress | null;
  cancel: () => void;
  retry: () => void;
  clearCancelled: () => void;
}

/**
 * Single observer for `/admin/api/flows/stats/stream` (called once in `FlowsWorkspace`
 * and passed down as props so a second observer never restarts a cancelled report).
 */
export function useFlowStats(hours: number, filters: FlowFilters): UseFlowStatsResult {
  const queryClient = useQueryClient();
  const query = useMemo(() => buildFlowQuery(filters, hours), [filters, hours]);
  const queryKey = useMemo(() => ['flow-stats', query] as const, [query]);

  const failedSinceLastSuccessRef = useRef(false);
  const [attempt, setAttempt] = useState(0);
  const [progress, setProgress] = useState<FlowStatsProgress | null>(null);
  const [cancelledKey, setCancelledKey] = useState<string | null>(null);

  const queryResult = useQuery({
    queryKey,
    queryFn: async (context) => {
      // Read `context.signal` inside `queryFn` so react-query wires abort on
      // key changes, `cancelQueries`, and page unmount.
      const signal = context.signal;
      setCancelledKey(null);
      setProgress(null);
      setAttempt((n) => n + 1);
      try {
        const result = await runFlowStatsStream(query, {
          signal,
          onProgress: (p) => setProgress(p),
        });
        failedSinceLastSuccessRef.current = false;
        return result;
      } catch (err) {
        if (isCancelledError(err) || signal.aborted) {
          throw err instanceof CancelledError ? err : new CancelledError({ revert: true });
        }
        failedSinceLastSuccessRef.current = true;
        throw err;
      }
    },
    retry: false,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    gcTime: 0,
    placeholderData: (prev) => flowStatsPlaceholder(prev, failedSinceLastSuccessRef.current),
  });

  const cancel = useCallback(() => {
    if (!queryResult.isFetching) return;
    setCancelledKey(query);
    void queryClient.cancelQueries({ queryKey }, { revert: true });
  }, [queryResult.isFetching, query, queryClient, queryKey]);

  const retry = useCallback(() => {
    setCancelledKey(null);
    void queryResult.refetch();
  }, [queryResult]);

  const clearCancelled = useCallback(() => {
    setCancelledKey(null);
  }, []);

  const isCancelled = cancelledKey === query && !queryResult.isFetching;
  const displayStats = queryResult.isError ? undefined : queryResult.data;
  const showError = queryResult.isError && !queryResult.isFetching && !isCancelled;
  const errorMessage =
    queryResult.error instanceof Error && queryResult.error.message
      ? queryResult.error.message
      : 'Failed to load flow statistics.';

  return {
    query,
    attempt,
    displayStats,
    isFetching: queryResult.isFetching,
    isError: queryResult.isError,
    showError,
    errorMessage,
    isCancelled,
    progress,
    cancel,
    retry,
    clearCancelled,
  };
}
