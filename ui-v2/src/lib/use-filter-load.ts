import { useCallback, useEffect, useRef, useState } from 'react';
import { hashKey, useQueryClient, type QueryKey } from '@tanstack/react-query';
import { filterLoadMessage, shouldRestoreShown, type FilterLoadNotice } from './filter-load';

/** The parts of a `useQuery` result the filter load reads. */
export interface FilterLoadQuery<T> {
  data: T | undefined;
  isError: boolean;
  isSuccess: boolean;
  isFetching: boolean;
  isPlaceholderData: boolean;
  errorUpdatedAt: number;
  refetch: () => Promise<unknown>;
}

export interface UseFilterLoadOptions<F, T> {
  /**
   * The table's query. It must use `placeholderData: keepPreviousData` (so a
   * filter change keeps the previous rows) and pass React Query's `signal`
   * to `apiFetch` (so Cancel really aborts the request).
   */
  query: FilterLoadQuery<T>;
  queryKey: QueryKey;
  /** The query the controls ask for now (the filters and the page). */
  filters: F;
  /** Puts the controls (the URL) back to a query. */
  restore: (filters: F) => void;
  /** What the rows are, for the notice: "alerts", "syslog messages". */
  what?: string;
  /** The overlay text. */
  label?: string;
  /**
   * Put the controls back when a load FAILS (default true, as V1 did). A
   * page whose text box applies on every keystroke passes false: a failure
   * there would otherwise wipe what the operator is still typing. The rows
   * on screen and the notice stay either way.
   */
  restoreOnError?: boolean;
}

export interface FilterLoad<T> {
  /** The rows to show: the query's, or the shown ones while a load did not land. */
  data: T | undefined;
  /** No rows at all and the load failed: the page's own error state (with Retry). */
  showError: boolean;
  /** Spread onto `<LoadingOverlay>` (together with the page's `hostRef`). */
  overlay: { active: boolean; label: string; onCancel: () => void };
  /** A load that did not land, for `<LoadNotice>`. */
  notice: FilterLoadNotice | null;
}

interface Shown<F, T> {
  hash: string;
  filters: F;
  data: T;
}

interface Pending<F> {
  outcome: 'cancelled' | 'failed';
  hash: string;
  key: QueryKey;
  filters: F;
  hadResults: boolean;
}

/**
 * The filter-load behaviour of the classic console's tables.
 *
 * - A filter (or page) change keeps the previous rows on screen under the
 *   loading overlay, with Cancel and Escape — never a blank skeleton.
 * - Cancel aborts the request, puts the controls back to the query whose
 *   rows are on screen and says "Cancelled — showing the previous results",
 *   with Retry (which re-applies the cancelled query) and Dismiss.
 * - A failed load does the same with "Could not load …".
 * - A failed background refresh keeps the rows and says so, with Retry.
 * - A poll of the rows on screen shows no overlay.
 */
export function useFilterLoad<F, T>({
  query,
  queryKey,
  filters,
  restore,
  what = 'results',
  label = 'Loading…',
  restoreOnError = true,
}: UseFilterLoadOptions<F, T>): FilterLoad<T> {
  const queryClient = useQueryClient();
  const hash = hashKey(queryKey);

  const [shown, setShown] = useState<Shown<F, T> | null>(null);
  const [pending, setPending] = useState<Pending<F> | null>(null);
  const [dismissedRefresh, setDismissedRefresh] = useState<string | null>(null);

  // The latest values, for the stable callbacks below.
  const latest = useRef({ hash, queryKey, filters, restore, shown, pending, query });
  latest.current = { hash, queryKey, filters, restore, shown, pending, query };

  // The query a restore is putting back: reaching it is not the operator's
  // own filter change, so it does not clear the notice that explains it.
  const restoringTo = useRef<string | null>(null);
  const putBack = useCallback((target: { hash: string; filters: F }) => {
    restoringTo.current = target.hash;
    latest.current.restore(target.filters);
  }, []);

  // Record the query whose rows are on screen.
  useEffect(() => {
    if (query.isSuccess && !query.isPlaceholderData && query.data !== undefined) {
      setShown({ hash, filters: latest.current.filters, data: query.data });
    }
  }, [query.isSuccess, query.isPlaceholderData, query.data, hash]);

  // An operator's own filter change clears the notice of an earlier load.
  const lastHash = useRef(hash);
  useEffect(() => {
    if (lastHash.current === hash) return;
    lastHash.current = hash;
    const restoring = restoringTo.current === hash;
    restoringTo.current = null;
    if (!restoring) setPending(null);
  }, [hash]);

  // A new query that failed: back to the rows on screen, and say so. Only
  // a settled failure: a query that failed before and is being tried again
  // (the operator picked that filter again) is still loading.
  useEffect(() => {
    if (!query.isError || query.isFetching) return;
    const { shown: onScreen, queryKey: key, filters: wanted } = latest.current;
    if (!onScreen || !shouldRestoreShown(onScreen.hash, hash)) return;
    setPending({ outcome: 'failed', hash, key, filters: wanted, hadResults: true });
    if (restoreOnError) putBack(onScreen);
  }, [query.isError, query.isFetching, hash, putBack, restoreOnError]);

  const cancel = useCallback(() => {
    const { hash: now, queryKey: key, filters: wanted, shown: onScreen } = latest.current;
    void queryClient.cancelQueries({ queryKey: key, exact: true });
    setPending({ outcome: 'cancelled', hash: now, key, filters: wanted, hadResults: onScreen !== null });
    if (onScreen && shouldRestoreShown(onScreen.hash, now)) putBack(onScreen);
  }, [queryClient, putBack]);

  const retry = useCallback(() => {
    const { pending: last, hash: now, query: q } = latest.current;
    if (!last) return;
    setPending(null);
    if (last.hash === now) {
      void q.refetch();
      return;
    }
    // A fresh query, not the cancelled or failed one left in the cache.
    queryClient.removeQueries({ queryKey: last.key, exact: true });
    restoringTo.current = null;
    latest.current.restore(last.filters);
  }, [queryClient]);

  const refreshTag = `${hash}:${query.errorUpdatedAt}`;
  const refreshFailed =
    query.isError && query.data !== undefined && !query.isPlaceholderData && dismissedRefresh !== refreshTag;

  let notice: FilterLoadNotice | null = null;
  if (pending) {
    notice = {
      message: filterLoadMessage(pending.outcome, pending.hadResults, what),
      onRetry: retry,
      onDismiss: () => setPending(null),
    };
  } else if (refreshFailed) {
    notice = {
      message: filterLoadMessage('refresh-failed', true, what),
      onRetry: () => void query.refetch(),
      onDismiss: () => setDismissedRefresh(refreshTag),
    };
  }

  // Between a failure and the restore that answers it, the rows on screen
  // stay the shown ones rather than flashing an error.
  const data = query.data ?? (query.isError || pending ? shown?.data : undefined);

  return {
    data,
    showError: query.isError && data === undefined,
    overlay: {
      // A new query loading over the previous rows — including one that
      // failed before and is being tried again (it has no placeholder).
      active:
        query.isFetching &&
        (query.isPlaceholderData || (query.isError && query.data === undefined && shown !== null)),
      label,
      onCancel: cancel,
    },
    notice,
  };
}
