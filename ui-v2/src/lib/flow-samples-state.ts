import type { FlowSample } from './flows';

export const FLOW_SAMPLES_PAGE_SIZE = 100;

export type FlowSamplesStatus =
  | 'idle'
  | 'loading'
  | 'loadingMore'
  | 'ready'
  | 'cancelled'
  | 'error';

export type FlowSamplesActionKind = 'pageOne' | 'loadMore';

export interface FlowSamplesNotice {
  kind: 'cancelled' | 'error';
  message: string;
}

export interface FlowSamplesState {
  key: string;
  tabShown: boolean;
  gen: number;
  rows: FlowSample[];
  rowsKey: string | null;
  nextOffset: number;
  hasMore: boolean;
  status: FlowSamplesStatus;
  failedAction: FlowSamplesActionKind | null;
  notice: FlowSamplesNotice | null;
}

export type FlowSamplesEvent =
  | { type: 'keyChange'; key: string; tabShown: boolean }
  | { type: 'tabShown' }
  | { type: 'tabHidden' }
  | { type: 'response'; gen: number; key: string; append: boolean; rawPage: FlowSample[] }
  | { type: 'unmount' }
  | { type: 'loadMore' }
  | { type: 'cancel' }
  | { type: 'error'; gen: number; key: string }
  | { type: 'retry' }
  | { type: 'refresh' };

export type FlowSamplesEffect =
  | { type: 'none' }
  | { type: 'abort' }
  | { type: 'fetch'; gen: number; key: string; offset: number; append: boolean };

export interface FlowSamplesTransition {
  state: FlowSamplesState;
  effect: FlowSamplesEffect;
}

export function createFlowSamplesState(key: string, tabShown: boolean): FlowSamplesState {
  return {
    key,
    tabShown,
    gen: 0,
    rows: [],
    rowsKey: null,
    nextOffset: 0,
    hasMore: false,
    status: 'idle',
    failedAction: null,
    notice: null,
  };
}

function dedupeSamples(rows: FlowSample[]): FlowSample[] {
  const seenIds = new Set<number>();
  const out: FlowSample[] = [];
  for (const row of rows) {
    if (typeof row.id === 'number') {
      if (seenIds.has(row.id)) continue;
      seenIds.add(row.id);
    }
    out.push(row);
  }
  return out;
}

/**
 * Pure state machine for the Flow Samples tab (one rule per event).
 *
 * Invariant: `state.status === 'ready'` always implies `state.rowsKey === state.key`,
 * so `Load more` (enabled only in `ready`) can never mix pages across filters.
 */
export function reduceFlowSamples(
  state: FlowSamplesState,
  event: FlowSamplesEvent,
): FlowSamplesTransition {
  switch (event.type) {
    case 'keyChange': {
      if (event.key === state.key) {
        return {
          state: state.tabShown === event.tabShown ? state : { ...state, tabShown: event.tabShown },
          effect: { type: 'none' },
        };
      }
      const gen = state.gen + 1;
      const base: FlowSamplesState = {
        ...state,
        key: event.key,
        tabShown: event.tabShown,
        gen,
        failedAction: null,
        notice: null,
      };
      if (state.rowsKey === event.key) {
        return {
          state: { ...base, status: 'ready' },
          effect: { type: 'abort' },
        };
      }
      if (event.tabShown) {
        return {
          state: { ...base, status: 'loading' },
          effect: { type: 'fetch', gen, key: event.key, offset: 0, append: false },
        };
      }
      return {
        state: { ...base, status: 'idle' },
        effect: { type: 'abort' },
      };
    }

    case 'tabShown': {
      if (state.status === 'idle' && state.rowsKey !== state.key) {
        const gen = state.gen + 1;
        return {
          state: {
            ...state,
            tabShown: true,
            gen,
            status: 'loading',
            failedAction: null,
            notice: null,
          },
          effect: { type: 'fetch', gen, key: state.key, offset: 0, append: false },
        };
      }
      return {
        state: state.tabShown ? state : { ...state, tabShown: true },
        effect: { type: 'none' },
      };
    }

    case 'tabHidden': {
      return {
        state: state.tabShown ? { ...state, tabShown: false } : state,
        effect: { type: 'none' },
      };
    }

    case 'response': {
      if (event.gen !== state.gen || event.key !== state.key) {
        return { state, effect: { type: 'none' } };
      }
      const rawLen = event.rawPage.length;
      const hasMore = rawLen === FLOW_SAMPLES_PAGE_SIZE;
      if (event.append) {
        return {
          state: {
            ...state,
            rows: dedupeSamples([...state.rows, ...event.rawPage]),
            rowsKey: state.key,
            nextOffset: state.nextOffset + rawLen,
            hasMore,
            status: 'ready',
            failedAction: null,
            notice: null,
          },
          effect: { type: 'none' },
        };
      }
      return {
        state: {
          ...state,
          rows: dedupeSamples(event.rawPage),
          rowsKey: state.key,
          nextOffset: rawLen,
          hasMore,
          status: 'ready',
          failedAction: null,
          notice: null,
        },
        effect: { type: 'none' },
      };
    }

    case 'unmount': {
      const gen = state.gen + 1;
      return {
        state: {
          ...state,
          gen,
          status: state.rowsKey === state.key ? 'ready' : 'idle',
        },
        effect: { type: 'abort' },
      };
    }

    case 'loadMore': {
      if (state.status !== 'ready' || !state.hasMore) {
        return { state, effect: { type: 'none' } };
      }
      const gen = state.gen + 1;
      return {
        state: {
          ...state,
          gen,
          status: 'loadingMore',
          failedAction: null,
          notice: null,
        },
        effect: { type: 'fetch', gen, key: state.key, offset: state.nextOffset, append: true },
      };
    }

    case 'cancel': {
      if (state.status !== 'loading' && state.status !== 'loadingMore') {
        return { state, effect: { type: 'none' } };
      }
      const gen = state.gen + 1;
      const action: FlowSamplesActionKind =
        state.status === 'loadingMore' ? 'loadMore' : 'pageOne';

      if (state.rowsKey === state.key) {
        return {
          state: {
            ...state,
            gen,
            status: 'ready',
            failedAction: action,
            notice: { kind: 'cancelled', message: 'Cancelled' },
          },
          effect: { type: 'abort' },
        };
      }

      const message =
        state.rows.length > 0
          ? "Cancelled — the list still shows the previous filter's rows"
          : 'Cancelled';
      return {
        state: {
          ...state,
          gen,
          status: 'cancelled',
          failedAction: 'pageOne',
          notice: { kind: 'cancelled', message },
        },
        effect: { type: 'abort' },
      };
    }

    case 'error': {
      if (event.gen !== state.gen || event.key !== state.key) {
        return { state, effect: { type: 'none' } };
      }
      if (state.status !== 'loading' && state.status !== 'loadingMore') {
        return { state, effect: { type: 'none' } };
      }
      const action: FlowSamplesActionKind =
        state.status === 'loadingMore' ? 'loadMore' : 'pageOne';

      if (state.rowsKey === state.key) {
        return {
          state: {
            ...state,
            status: 'ready',
            failedAction: action,
            notice: { kind: 'error', message: 'Could not load' },
          },
          effect: { type: 'none' },
        };
      }

      const message =
        state.rows.length > 0
          ? "Could not load — the list still shows the previous filter's rows"
          : 'Could not load';
      return {
        state: {
          ...state,
          status: 'error',
          failedAction: 'pageOne',
          notice: { kind: 'error', message },
        },
        effect: { type: 'none' },
      };
    }

    case 'retry': {
      if (!state.failedAction && state.status !== 'cancelled' && state.status !== 'error') {
        return { state, effect: { type: 'none' } };
      }
      const gen = state.gen + 1;
      if (state.failedAction === 'loadMore' && state.rowsKey === state.key) {
        return {
          state: {
            ...state,
            gen,
            status: 'loadingMore',
            failedAction: null,
            notice: null,
          },
          effect: { type: 'fetch', gen, key: state.key, offset: state.nextOffset, append: true },
        };
      }
      return {
        state: {
          ...state,
          gen,
          status: 'loading',
          failedAction: null,
          notice: null,
        },
        effect: { type: 'fetch', gen, key: state.key, offset: 0, append: false },
      };
    }

    case 'refresh': {
      const gen = state.gen + 1;
      if (state.tabShown) {
        return {
          state: {
            ...state,
            gen,
            status: 'loading',
            failedAction: null,
            notice: null,
          },
          effect: { type: 'fetch', gen, key: state.key, offset: 0, append: false },
        };
      }
      return {
        state: {
          ...state,
          gen,
          rows: [],
          rowsKey: null,
          nextOffset: 0,
          hasMore: false,
          status: 'idle',
          failedAction: null,
          notice: null,
        },
        effect: { type: 'abort' },
      };
    }
  }
}
