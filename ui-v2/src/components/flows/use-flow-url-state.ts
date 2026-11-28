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

export type FlowFieldResetSeq = Record<keyof FlowFilters, number>;

const INITIAL_FIELD_RESET_SEQ: FlowFieldResetSeq = {
  deviceId: 0,
  probeId: 0,
  siteId: 0,
  protocol: 0,
  src: 0,
  dst: 0,
  dstPort: 0,
  servicePort: 0,
  appCategory: 0,
  direction: 0,
  dstCountry: 0,
  dstAsn: 0,
  flowSource: 0,
  firewallEvent: 0,
};

export interface FlowUrlActions {
  search: string;
  clearSeq: number;
  fieldResetSeq: FlowFieldResetSeq;
  toggle: (field: keyof FlowFilters, value: string) => void;
  drill: (conv: Pick<FlowConversation, 'src_addr' | 'dst_addr' | 'dst_port'>) => void;
  clearChip: (field: keyof FlowFilters) => void;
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
  const [fieldResetSeq, setFieldResetSeq] = useState<FlowFieldResetSeq>(INITIAL_FIELD_RESET_SEQ);

  const state = useMemo(() => parseFlowUrl(location.search), [location.search]);

  const bumpFieldReset = useCallback((fields: ReadonlyArray<keyof FlowFilters>) => {
    setFieldResetSeq((prev) => {
      const next = { ...prev };
      for (const f of fields) {
        next[f] = (prev[f] ?? 0) + 1;
      }
      return next;
    });
  }, []);

  const patch = useCallback(
    (next: FlowUrlPatch) => {
      const nextSearch = writeFlowUrl(window.location.search, next);
      setSearchParams(nextSearch, { replace: true });
    },
    [setSearchParams],
  );

  const toggle = useCallback(
    (field: keyof FlowFilters, value: string) => {
      bumpFieldReset([field]);
      const live = parseFlowUrl(window.location.search);
      const nextFilters = toggleFilter(live.filters, field, value);
      const nextSearch = writeFlowUrl(window.location.search, { filters: nextFilters });
      setSearchParams(nextSearch, { replace: true });
    },
    [bumpFieldReset, setSearchParams],
  );

  const drill = useCallback(
    (conv: Pick<FlowConversation, 'src_addr' | 'dst_addr' | 'dst_port'>) => {
      bumpFieldReset(['src', 'dst', 'dstPort']);
      const live = parseFlowUrl(window.location.search);
      const next = conversationDrill(live.filters, conv);
      const nextSearch = writeFlowUrl(window.location.search, next);
      setSearchParams(nextSearch, { replace: true });
    },
    [bumpFieldReset, setSearchParams],
  );

  const clearChip = useCallback(
    (field: keyof FlowFilters) => {
      bumpFieldReset([field]);
      const nextSearch = writeFlowUrl(window.location.search, { filters: { [field]: '' } });
      setSearchParams(nextSearch, { replace: true });
    },
    [bumpFieldReset, setSearchParams],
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
      fieldResetSeq,
      toggle,
      drill,
      clearChip,
      clearAll,
    }),
    [location.search, clearSeq, fieldResetSeq, toggle, drill, clearChip, clearAll],
  );

  return [state, patch, actions] as const;
}
