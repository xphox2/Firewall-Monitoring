import { CancelledError, keepPreviousData } from '@tanstack/react-query';
import { apiFetch, unwrapEnvelope } from './api';
import { parseFlowStats, type FlowStats } from './flows';

export interface FlowStatsProgress {
  done: number;
  total: number;
  label: string;
  elapsed_ms?: number;
  percent: number;
}

export type StatsStreamPhase =
  | 'connecting'
  | 'streaming'
  | 'result'
  | 'fallback'
  | 'error'
  | 'aborted';

export interface StatsStreamState {
  gen: number;
  heard: boolean;
  phase: StatsStreamPhase;
  progress: FlowStatsProgress | null;
  result: FlowStats | null;
  errorMessage: string | null;
}

export type StatsStreamEvent =
  | { type: 'progress'; gen: number; data: string }
  | { type: 'result'; gen: number; data: string }
  | { type: 'fail'; gen: number; data: string }
  | { type: 'transport_error'; gen: number }
  | { type: 'abort'; gen: number };

export function createStatsStreamState(gen: number): StatsStreamState {
  return {
    gen,
    heard: false,
    phase: 'connecting',
    progress: null,
    result: null,
    errorMessage: null,
  };
}

function isTerminal(phase: StatsStreamPhase): boolean {
  return phase === 'result' || phase === 'fallback' || phase === 'error' || phase === 'aborted';
}

/**
 * Pure reducer over `/admin/api/flows/stats/stream` SSE events.
 * Stale generations and post-terminal events are ignored; a transport error
 * before any server event falls back to plain `/flows/stats`, while a drop
 * mid-report fails explicitly rather than re-running on a 20 s budget.
 */
export function reduceStatsStream(
  state: StatsStreamState,
  event: StatsStreamEvent,
): StatsStreamState {
  if (event.gen !== state.gen || isTerminal(state.phase)) {
    return state;
  }

  switch (event.type) {
    case 'progress': {
      let progress = state.progress;
      try {
        const raw = JSON.parse(event.data) as {
          done?: number;
          total?: number;
          label?: string;
          elapsed_ms?: number;
        };
        const done = Number(raw.done) || 0;
        const total = Number(raw.total) || 0;
        const percent = total > 0 ? Math.min(100, Math.round(((done + 1) / total) * 100)) : 0;
        progress = {
          done,
          total,
          label: typeof raw.label === 'string' ? raw.label : '',
          elapsed_ms: typeof raw.elapsed_ms === 'number' ? raw.elapsed_ms : undefined,
          percent,
        };
      } catch {
        // Keep `heard: true` even on a malformed progress frame so a mid-stream drop never falls back.
      }
      return { ...state, heard: true, phase: 'streaming', progress };
    }

    case 'result': {
      try {
        const parsed = JSON.parse(event.data) as unknown;
        const unwrapped =
          parsed && typeof parsed === 'object' && !Array.isArray(parsed) && 'data' in parsed
            ? unwrapEnvelope<unknown>(parsed as Record<string, unknown>)
            : parsed;
        return {
          ...state,
          heard: true,
          phase: 'result',
          result: parseFlowStats(unwrapped),
        };
      } catch {
        return {
          ...state,
          heard: true,
          phase: 'error',
          errorMessage: 'Failed to load flow statistics.',
        };
      }
    }

    case 'fail': {
      let msg = 'Failed to load flow statistics.';
      try {
        const parsed = JSON.parse(event.data) as { message?: unknown };
        if (typeof parsed.message === 'string' && parsed.message.trim() !== '') {
          msg = parsed.message;
        }
      } catch {
        // Keep default failure text.
      }
      return {
        ...state,
        heard: true,
        phase: 'error',
        errorMessage: msg,
      };
    }

    case 'transport_error': {
      if (!state.heard) {
        return { ...state, phase: 'fallback' };
      }
      return {
        ...state,
        phase: 'error',
        errorMessage: 'The connection was lost while the report was loading.',
      };
    }

    case 'abort':
      return { ...state, phase: 'aborted' };
  }
}

export interface EventSourceLike {
  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void): void;
  onerror: ((ev: Event) => void) | null;
  close(): void;
}

export interface RunFlowStatsStreamOptions {
  signal?: AbortSignal;
  onProgress?: (progress: FlowStatsProgress) => void;
  EventSourceImpl?: (new (url: string) => EventSourceLike) | null;
  fallbackFetch?: (path: string, signal?: AbortSignal) => Promise<unknown>;
}

let streamRunSeq = 0;

/**
 * Placeholder helper for the stats `useQuery`: suppresses stale placeholder
 * figures after any failed load until a load succeeds again.
 */
export function flowStatsPlaceholder(
  previousData: FlowStats | undefined,
  failedSinceLastSuccess: boolean,
): FlowStats | undefined {
  return failedSinceLastSuccess ? undefined : keepPreviousData(previousData);
}

/**
 * Streams `GET /admin/api/flows/stats/stream?${query}` and closes the
 * `EventSource` on every exit path (`result`, `fail`, `onerror`, `abort`, and
 * setup exceptions) so the browser never reconnects and re-runs a report.
 */
export async function runFlowStatsStream(
  query: string,
  options: RunFlowStatsStreamOptions = {},
): Promise<FlowStats> {
  const { signal, onProgress } = options;
  if (signal?.aborted) {
    throw new CancelledError({ revert: true });
  }

  const gen = ++streamRunSeq;
  const plainUrl = `/admin/api/flows/stats?${query}`;
  const streamUrl = `/admin/api/flows/stats/stream?${query}`;

  const runFallback = async (): Promise<FlowStats> => {
    if (signal?.aborted) {
      throw new CancelledError({ revert: true });
    }
    try {
      const fetcher =
        options.fallbackFetch ??
        ((path: string, sig?: AbortSignal) => apiFetch<unknown>(path, { signal: sig }));
      const res = await fetcher(plainUrl, signal);
      if (signal?.aborted) {
        throw new CancelledError({ revert: true });
      }
      return parseFlowStats(res);
    } catch (err) {
      if (
        err instanceof CancelledError ||
        signal?.aborted ||
        (err instanceof Error && err.name === 'AbortError')
      ) {
        throw new CancelledError({ revert: true });
      }
      throw err instanceof Error ? err : new Error('Failed to load flow statistics.');
    }
  };

  const ES =
    options.EventSourceImpl !== undefined
      ? options.EventSourceImpl
      : typeof EventSource !== 'undefined'
        ? (EventSource as unknown as new (url: string) => EventSourceLike)
        : null;

  if (!ES) {
    return runFallback();
  }

  return new Promise<FlowStats>((resolve, reject) => {
    let state = createStatsStreamState(gen);
    let es: EventSourceLike;
    try {
      es = new ES(streamUrl);
    } catch {
      runFallback().then(resolve, reject);
      return;
    }

    const onAbort = () => {
      es.close();
      state = reduceStatsStream(state, { type: 'abort', gen });
      reject(new CancelledError({ revert: true }));
    };

    if (signal) {
      if (signal.aborted) {
        onAbort();
        return;
      }
      signal.addEventListener('abort', onAbort, { once: true });
    }

    const cleanupAbort = () => {
      if (signal) signal.removeEventListener('abort', onAbort);
    };

    try {
      es.addEventListener('progress', (ev: MessageEvent<string>) => {
        state = reduceStatsStream(state, { type: 'progress', gen, data: ev.data });
        if (state.progress && onProgress) {
          onProgress(state.progress);
        }
      });

      es.addEventListener('result', (ev: MessageEvent<string>) => {
        es.close();
        cleanupAbort();
        state = reduceStatsStream(state, { type: 'result', gen, data: ev.data });
        if (state.phase === 'result' && state.result) {
          resolve(state.result);
        } else if (state.phase === 'error') {
          reject(new Error(state.errorMessage ?? 'Failed to load flow statistics.'));
        }
      });

      es.addEventListener('fail', (ev: MessageEvent<string>) => {
        es.close();
        cleanupAbort();
        state = reduceStatsStream(state, { type: 'fail', gen, data: ev.data });
        if (state.phase === 'error') {
          reject(new Error(state.errorMessage ?? 'Failed to load flow statistics.'));
        }
      });

      es.onerror = () => {
        es.close();
        cleanupAbort();
        state = reduceStatsStream(state, { type: 'transport_error', gen });
        if (state.phase === 'fallback') {
          runFallback().then(resolve, reject);
        } else if (state.phase === 'error') {
          reject(
            new Error(state.errorMessage ?? 'The connection was lost while the report was loading.'),
          );
        }
      };
    } catch (err) {
      es.close();
      cleanupAbort();
      reject(err);
    }
  });
}
