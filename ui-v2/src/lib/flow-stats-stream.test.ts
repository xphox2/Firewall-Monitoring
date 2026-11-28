import { CancelledError } from '@tanstack/react-query';
import { describe, expect, it, vi } from 'vitest';
import {
  createStatsStreamState,
  flowStatsPlaceholder,
  reduceStatsStream,
  runFlowStatsStream,
  type EventSourceLike,
} from './flow-stats-stream';

class FakeEventSource implements EventSourceLike {
  static instances: FakeEventSource[] = [];
  readonly url: string;
  closed = false;
  onerror: ((ev: Event) => void) | null = null;
  private listeners = new Map<string, Array<(ev: MessageEvent<string>) => void>>();

  constructor(url: string) {
    this.url = url;
    FakeEventSource.instances.push(this);
  }

  addEventListener(type: string, listener: (ev: MessageEvent<string>) => void) {
    const arr = this.listeners.get(type) ?? [];
    arr.push(listener);
    this.listeners.set(type, arr);
  }

  emit(type: string, data: string) {
    for (const fn of this.listeners.get(type) ?? []) {
      fn({ data } as MessageEvent<string>);
    }
  }

  triggerError() {
    this.onerror?.(new Event('error'));
  }

  close() {
    this.closed = true;
  }
}

describe('reduceStatsStream', () => {
  it('tracks progress, unwraps result envelope, and ignores stale or post-terminal events', () => {
    let s = createStatsStreamState(3);
    s = reduceStatsStream(s, {
      type: 'progress',
      gen: 2,
      data: JSON.stringify({ done: 0, total: 4, label: 'stale' }),
    });
    expect(s.heard).toBe(false);

    s = reduceStatsStream(s, {
      type: 'progress',
      gen: 3,
      data: JSON.stringify({ done: 1, total: 4, label: 'Scanning hourly tier' }),
    });
    expect(s.heard).toBe(true);
    expect(s.progress).toEqual({
      done: 1,
      total: 4,
      label: 'Scanning hourly tier',
      elapsed_ms: undefined,
      percent: 50,
    });

    s = reduceStatsStream(s, {
      type: 'result',
      gen: 3,
      data: JSON.stringify({ success: true, data: { total_flows: 42 } }),
    });
    expect(s.phase).toBe('result');
    expect(s.result?.total_flows).toBe(42);

    // Anything after result is ignored.
    const after = reduceStatsStream(s, {
      type: 'fail',
      gen: 3,
      data: JSON.stringify({ message: 'too late' }),
    });
    expect(after).toBe(s);
  });

  it('handles fail, error-before-event -> fallback, and error-after-progress -> lost', () => {
    const failed = reduceStatsStream(createStatsStreamState(1), {
      type: 'fail',
      gen: 1,
      data: JSON.stringify({ message: 'Another long Flows report is running — try again in a minute.' }),
    });
    expect(failed.phase).toBe('error');
    expect(failed.errorMessage).toContain('Another long Flows report is running');

    const fb = reduceStatsStream(createStatsStreamState(1), { type: 'transport_error', gen: 1 });
    expect(fb.phase).toBe('fallback');

    const progressed = reduceStatsStream(createStatsStreamState(1), {
      type: 'progress',
      gen: 1,
      data: JSON.stringify({ done: 0, total: 2, label: 'Step 1' }),
    });
    const lost = reduceStatsStream(progressed, { type: 'transport_error', gen: 1 });
    expect(lost.phase).toBe('error');
    expect(lost.errorMessage).toBe('The connection was lost while the report was loading.');
  });
});

describe('runFlowStatsStream', () => {
  it('closes EventSource on result, fail, transport fallback, mid-stream drop, and abort', async () => {
    FakeEventSource.instances = [];

    // 1. Result exit path
    const progressSpy = vi.fn();
    const p1 = runFlowStatsStream('hours=24', {
      EventSourceImpl: FakeEventSource,
      onProgress: progressSpy,
    });
    const es1 = FakeEventSource.instances.at(-1)!;
    expect(es1.url).toBe('/admin/api/flows/stats/stream?hours=24');
    es1.emit('progress', JSON.stringify({ done: 0, total: 2, label: 'Step 1' }));
    es1.emit('result', JSON.stringify({ success: true, data: { total_bytes: 1024 } }));
    await expect(p1).resolves.toEqual({ total_bytes: 1024 });
    expect(es1.closed).toBe(true);
    expect(progressSpy).toHaveBeenCalledTimes(1);

    // 2. Fail exit path
    const p2 = runFlowStatsStream('hours=720', { EventSourceImpl: FakeEventSource });
    const es2 = FakeEventSource.instances.at(-1)!;
    es2.emit('fail', JSON.stringify({ message: 'Server busy' }));
    await expect(p2).rejects.toThrow('Server busy');
    expect(es2.closed).toBe(true);

    // 3. Transport error before first event -> falls back to plain /flows/stats and closes stream
    const fallbackFetch = vi.fn().mockResolvedValue({ total_flows: 9 });
    const p3 = runFlowStatsStream('hours=6', {
      EventSourceImpl: FakeEventSource,
      fallbackFetch,
    });
    const es3 = FakeEventSource.instances.at(-1)!;
    es3.triggerError();
    await expect(p3).resolves.toEqual({ total_flows: 9 });
    expect(es3.closed).toBe(true);
    expect(fallbackFetch).toHaveBeenCalledWith('/admin/api/flows/stats?hours=6', undefined);

    // 4. Transport error after progress -> does NOT fall back, closes stream and errors
    const fallbackNever = vi.fn();
    const p4 = runFlowStatsStream('hours=720', {
      EventSourceImpl: FakeEventSource,
      fallbackFetch: fallbackNever,
    });
    const es4 = FakeEventSource.instances.at(-1)!;
    es4.emit('progress', JSON.stringify({ done: 0, total: 5, label: 'Halfway' }));
    es4.triggerError();
    await expect(p4).rejects.toThrow('The connection was lost while the report was loading.');
    expect(es4.closed).toBe(true);
    expect(fallbackNever).not.toHaveBeenCalled();

    // 5. Abort -> closes stream and rejects with CancelledError (never a plain Error)
    const ac = new AbortController();
    const p5 = runFlowStatsStream('hours=2160', {
      signal: ac.signal,
      EventSourceImpl: FakeEventSource,
    });
    const es5 = FakeEventSource.instances.at(-1)!;
    ac.abort();
    await expect(p5).rejects.toBeInstanceOf(CancelledError);
    expect(es5.closed).toBe(true);
  });

  it('suppresses placeholder figures after a failed load so old figures never bleed into a third filter', () => {
    const oldStats = { total_flows: 100 };
    expect(flowStatsPlaceholder(oldStats, false)).toEqual(oldStats);
    expect(flowStatsPlaceholder(oldStats, true)).toBeUndefined();
  });
});
