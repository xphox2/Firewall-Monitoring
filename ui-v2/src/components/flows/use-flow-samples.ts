import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '@/lib/api';
import { buildFlowQuery, parseFlowSamples, type FlowFilters } from '@/lib/flows';
import {
  FLOW_SAMPLES_PAGE_SIZE,
  createFlowSamplesState,
  reduceFlowSamples,
  type FlowSamplesEvent,
  type FlowSamplesState,
} from '@/lib/flow-samples-state';

export interface UseFlowSamplesResult {
  state: FlowSamplesState;
  loadMore: () => void;
  cancel: () => void;
  retry: () => void;
  reload: () => void;
}

/**
 * Thin imperative shell around `reduceFlowSamples` with one `AbortController`
 * and zero timers. Tab visibility never aborts an in-flight load.
 */
export function useFlowSamples(
  hours: number,
  filters: FlowFilters,
  tabShown: boolean,
): UseFlowSamplesResult {
  const query = useMemo(() => buildFlowQuery(filters, hours), [filters, hours]);
  const tabShownRef = useRef(tabShown);
  tabShownRef.current = tabShown;

  const [state, setState] = useState<FlowSamplesState>(() =>
    createFlowSamplesState(query, tabShown),
  );
  const stateRef = useRef<FlowSamplesState>(state);
  const abortRef = useRef<AbortController | null>(null);

  const abortInFlight = useCallback(() => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
  }, []);

  const dispatch = useCallback(
    (event: FlowSamplesEvent) => {
      const transition = reduceFlowSamples(stateRef.current, event);
      stateRef.current = transition.state;
      setState(transition.state);

      const effect = transition.effect;
      if (effect.type === 'abort') {
        abortInFlight();
        return;
      }
      if (effect.type === 'fetch') {
        abortInFlight();
        const controller = new AbortController();
        abortRef.current = controller;
        const offsetParam = effect.offset > 0 ? `&offset=${effect.offset}` : '';
        const url = `/admin/api/flows?${effect.key}&limit=${FLOW_SAMPLES_PAGE_SIZE}${offsetParam}`;

        void apiFetch<unknown>(url, { signal: controller.signal })
          .then((raw) => {
            if (controller.signal.aborted) return;
            if (abortRef.current === controller) abortRef.current = null;
            dispatch({
              type: 'response',
              gen: effect.gen,
              key: effect.key,
              append: effect.append,
              rawPage: parseFlowSamples(raw),
            });
          })
          .catch((err: unknown) => {
            if (
              controller.signal.aborted ||
              (err instanceof Error && err.name === 'AbortError')
            ) {
              return;
            }
            if (abortRef.current === controller) abortRef.current = null;
            dispatch({
              type: 'error',
              gen: effect.gen,
              key: effect.key,
            });
          });
      }
    },
    [abortInFlight],
  );

  useEffect(() => {
    dispatch({ type: 'keyChange', key: query, tabShown: tabShownRef.current });
  }, [query, dispatch]);

  useEffect(() => {
    if (tabShown) {
      dispatch({ type: 'tabShown' });
    } else {
      dispatch({ type: 'tabHidden' });
    }
  }, [tabShown, dispatch]);

  useEffect(() => {
    return () => {
      dispatch({ type: 'unmount' });
    };
  }, [dispatch]);

  const loadMore = useCallback(() => dispatch({ type: 'loadMore' }), [dispatch]);
  const cancel = useCallback(() => dispatch({ type: 'cancel' }), [dispatch]);
  const retry = useCallback(() => dispatch({ type: 'retry' }), [dispatch]);
  const reload = useCallback(() => dispatch({ type: 'refresh' }), [dispatch]);

  return {
    state,
    loadMore,
    cancel,
    retry,
    reload,
  };
}
