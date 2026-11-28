import { useCallback, useMemo, useState } from 'react';
import { useLocation, useSearchParams } from 'react-router';
import { EMPTY_FLOW_FILTERS, type FlowConversation, type FlowFilters } from '@/lib/flows';
import {
  parseFlowUrl,
  writeFlowUrl,
  type FlowUrlPatch,
  type FlowUrlState,
} from '@/lib/flow-url';
import { conversationDrill, toggleFilter } from '@/lib/flow-view';

export interface FlowUrlActions {
  search: string;
  clearSeq: number;
  toggle: (field: keyof FlowFilters, value: string) => void;
  drill: (conv: Pick<FlowConversation, 'src_addr' | 'dst_addr' | 'dst_port'>) => void;
  clearAll: () => void;
}

/**
 * URL-backed state hook for `/admin/v2/flows`.
 *
 * Every mutation builds its next search string from the LIVE `window.location.search`
 * rather than the render closure so a 400 ms input debounce timer never clobbers an
 * intervening ranking-row click or range pill change.
 */
export function useFlowUrlState(): readonly [
  FlowUrlState,
  (patch: FlowUrlPatch) => void,
  FlowUrlActions,
] {
  const location = useLocation();
  const [, setSearchParams] = useSearchParams();
  const [clearSeq, setClearSeq] = useState(0);

  const state = useMemo(() => parseFlowUrl(location.search), [location.search]);

  const patch = useCallback(
    (next: FlowUrlPatch) => {
      const nextSearch = writeFlowUrl(window.location.search, next);
      setSearchParams(nextSearch, { replace: true });
    },
    [setSearchParams],
  );

  const toggle = useCallback(
    (field: keyof FlowFilters, value: string) => {
      const live = parseFlowUrl(window.location.search);
      const nextFilters = toggleFilter(live.filters, field, value);
      const nextSearch = writeFlowUrl(window.location.search, { filters: nextFilters });
      setSearchParams(nextSearch, { replace: true });
    },
    [setSearchParams],
  );

  const drill = useCallback(
    (conv: Pick<FlowConversation, 'src_addr' | 'dst_addr' | 'dst_port'>) => {
      const live = parseFlowUrl(window.location.search);
      const next = conversationDrill(live.filters, conv);
      const nextSearch = writeFlowUrl(window.location.search, next);
      setSearchParams(nextSearch, { replace: true });
    },
    [setSearchParams],
  );

  const clearAll = useCallback(() => {
    setClearSeq((n) => n + 1);
    const nextSearch = writeFlowUrl(window.location.search, { filters: EMPTY_FLOW_FILTERS });
    setSearchParams(nextSearch, { replace: true });
  }, [setSearchParams]);

  const actions = useMemo<FlowUrlActions>(
    () => ({
      search: location.search,
      clearSeq,
      toggle,
      drill,
      clearAll,
    }),
    [location.search, clearSeq, toggle, drill, clearAll],
  );

  return [state, patch, actions] as const;
}
