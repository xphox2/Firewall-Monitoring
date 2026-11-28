import { describe, expect, it } from 'vitest';
import type { FlowSample } from './flows';
import {
  createFlowSamplesState,
  reduceFlowSamples,
  type FlowSamplesEvent,
  type FlowSamplesState,
} from './flow-samples-state';

function step(state: FlowSamplesState, event: FlowSamplesEvent) {
  const transition = reduceFlowSamples(state, event);
  // Assert the core invariant on every single state transition.
  if (transition.state.status === 'ready') {
    expect(transition.state.rowsKey).toBe(transition.state.key);
  }
  return transition;
}

function makePage(startId: number, count: number): FlowSample[] {
  return Array.from({ length: count }, (_, i) => ({ id: startId + i, bytes: 100 }));
}

describe('flow-samples-state machine', () => {
  it('tab return after load, cancel, or error sends nothing', () => {
    let { state, effect } = step(createFlowSamplesState('A', true), { type: 'tabShown' });
    expect(effect).toEqual({ type: 'fetch', gen: 1, key: 'A', offset: 0, append: false });

    // Ready -> hide -> show: sends nothing.
    ({ state } = step(state, { type: 'response', gen: 1, key: 'A', append: false, rawPage: makePage(1, 5) }));
    expect(state.status).toBe('ready');
    ({ state, effect } = step(state, { type: 'tabHidden' }));
    expect(effect.type).toBe('none');
    ({ state, effect } = step(state, { type: 'tabShown' }));
    expect(effect.type).toBe('none');

    // Cancelled -> hide -> show: sends nothing, keeps notice.
    let c = step(createFlowSamplesState('B', true), { type: 'tabShown' }).state;
    c = step(c, { type: 'cancel' }).state;
    expect(c.status).toBe('cancelled');
    expect(c.notice?.message).toBe('Cancelled');
    c = step(c, { type: 'tabHidden' }).state;
    const cReturn = step(c, { type: 'tabShown' });
    expect(cReturn.effect.type).toBe('none');
    expect(cReturn.state.status).toBe('cancelled');
    expect(cReturn.state.notice?.message).toBe('Cancelled');

    // Error -> hide -> show: sends nothing, keeps notice.
    let e = step(createFlowSamplesState('C', true), { type: 'tabShown' }).state;
    const gen = e.gen;
    e = step(e, { type: 'error', gen, key: 'C' }).state;
    expect(e.status).toBe('error');
    e = step(e, { type: 'tabHidden' }).state;
    const eReturn = step(e, { type: 'tabShown' });
    expect(eReturn.effect.type).toBe('none');
    expect(eReturn.state.status).toBe('error');
  });

  it('computes hasMore and nextOffset from the raw page while deduplicating rows by id', () => {
    let { state } = step(createFlowSamplesState('A', true), { type: 'tabShown' });
    // Page 1 has 100 raw items, with two duplicate IDs -> 98 unique rows, but nextOffset=100 and hasMore=true.
    const raw1 = makePage(1, 98).concat([{ id: 1 }, { id: 2 }]);
    expect(raw1).toHaveLength(100);
    ({ state } = step(state, { type: 'response', gen: state.gen, key: 'A', append: false, rawPage: raw1 }));
    expect(state.rows).toHaveLength(98);
    expect(state.nextOffset).toBe(100);
    expect(state.hasMore).toBe(true);

    // Load more uses raw nextOffset=100.
    const lm = step(state, { type: 'loadMore' });
    expect(lm.effect).toEqual({ type: 'fetch', gen: lm.state.gen, key: 'A', offset: 100, append: true });
  });

  it('blocks Load more while another filter loads, retries Load more on failure, and returns to ready on Load more cancel', () => {
    let { state } = step(createFlowSamplesState('A', true), { type: 'tabShown' });
    ({ state } = step(state, { type: 'response', gen: state.gen, key: 'A', append: false, rawPage: makePage(1, 100) }));

    // Switch to B: status becomes loading, previous rows kept, Load more blocked.
    const toB = step(state, { type: 'keyChange', key: 'B', tabShown: true });
    expect(toB.state.status).toBe('loading');
    expect(toB.state.rows).toHaveLength(100);
    expect(step(toB.state, { type: 'loadMore' }).effect.type).toBe('none');

    // Back on A: Load more failure keeps ready status and retries offset 100.
    const lmStart = step(state, { type: 'loadMore' });
    const lmFail = step(lmStart.state, { type: 'error', gen: lmStart.state.gen, key: 'A' });
    expect(lmFail.state.status).toBe('ready');
    expect(lmFail.state.notice?.message).toBe('Could not load');
    const lmRetry = step(lmFail.state, { type: 'retry' });
    expect(lmRetry.effect).toEqual({
      type: 'fetch',
      gen: lmRetry.state.gen,
      key: 'A',
      offset: 100,
      append: true,
    });
    expect(lmRetry.state.notice).toBeNull();

    // Cancel of Load more returns to ready with plain Cancelled + Retry for loadMore.
    const lmCancel = step(lmRetry.state, { type: 'cancel' });
    expect(lmCancel.state.status).toBe('ready');
    expect(lmCancel.state.notice?.message).toBe('Cancelled');
    expect(lmCancel.state.failedAction).toBe('loadMore');
    const lmRetryAfterCancel = step(lmCancel.state, { type: 'retry' });
    expect(lmRetryAfterCancel.effect).toEqual({
      type: 'fetch',
      gen: lmRetryAfterCancel.state.gen,
      key: 'A',
      offset: 100,
      append: true,
    });
  });

  it('A ready -> B loading -> A discards B response, stays ready with no request (including when Load more was in flight on A)', () => {
    let { state } = step(createFlowSamplesState('A', true), { type: 'tabShown' });
    ({ state } = step(state, { type: 'response', gen: state.gen, key: 'A', append: false, rawPage: makePage(1, 100) }));

    // Also test starting from Load more in flight on A.
    const aLoadingMore = step(state, { type: 'loadMore' }).state;
    const bLoading = step(aLoadingMore, { type: 'keyChange', key: 'B', tabShown: true });
    const bGen = bLoading.state.gen;
    const backToA = step(bLoading.state, { type: 'keyChange', key: 'A', tabShown: true });
    expect(backToA.effect).toEqual({ type: 'abort' });
    expect(backToA.state.status).toBe('ready');
    expect(backToA.state.rowsKey).toBe('A');

    // Late response from B is discarded.
    const afterLateB = step(backToA.state, {
      type: 'response',
      gen: bGen,
      key: 'B',
      append: false,
      rawPage: makePage(500, 10),
    });
    expect(afterLateB.state.rows[0]?.id).toBe(1);
    expect(afterLateB.state.rowsKey).toBe('A');
  });

  it('tab hidden during first page, Load more, or Refresh -> tab shown sends no second request and enables Load more on landing', () => {
    // 1. First page
    let s1 = step(createFlowSamplesState('A', true), { type: 'tabShown' }).state;
    const g1 = s1.gen;
    s1 = step(s1, { type: 'tabHidden' }).state;
    const show1 = step(s1, { type: 'tabShown' });
    expect(show1.effect.type).toBe('none');
    s1 = step(show1.state, { type: 'response', gen: g1, key: 'A', append: false, rawPage: makePage(1, 100) }).state;
    expect(s1.status).toBe('ready');
    expect(s1.hasMore).toBe(true);

    // 2. Load more
    let s2 = step(s1, { type: 'loadMore' }).state;
    const g2 = s2.gen;
    s2 = step(s2, { type: 'tabHidden' }).state;
    expect(step(s2, { type: 'tabShown' }).effect.type).toBe('none');
    s2 = step(s2, { type: 'response', gen: g2, key: 'A', append: true, rawPage: makePage(101, 100) }).state;
    expect(s2.status).toBe('ready');
    expect(s2.nextOffset).toBe(200);

    // 3. Refresh started while shown, then hidden, then shown
    let s3 = step(s2, { type: 'tabShown' }).state;
    s3 = step(s3, { type: 'refresh' }).state;
    const g3 = s3.gen;
    s3 = step(s3, { type: 'tabHidden' }).state;
    expect(step(s3, { type: 'tabShown' }).effect.type).toBe('none');
    s3 = step(s3, { type: 'response', gen: g3, key: 'A', append: false, rawPage: makePage(1, 100) }).state;
    expect(s3.status).toBe('ready');
  });

  it('handles Refresh, failed Refresh keeping rows, A ready -> B fails -> Refresh -> Cancel/Error without violating invariant, key change clearing notices, and hidden Refresh', () => {
    let { state } = step(createFlowSamplesState('A', true), { type: 'tabShown' });
    ({ state } = step(state, { type: 'response', gen: state.gen, key: 'A', append: false, rawPage: makePage(1, 100) }));

    // Failed Refresh on A keeps rows and ready status.
    const refA = step(state, { type: 'refresh' });
    expect(refA.effect).toEqual({ type: 'fetch', gen: refA.state.gen, key: 'A', offset: 0, append: false });
    const refAFail = step(refA.state, { type: 'error', gen: refA.state.gen, key: 'A' });
    expect(refAFail.state.status).toBe('ready');
    expect(refAFail.state.rows).toHaveLength(100);
    expect(refAFail.state.notice?.message).toBe('Could not load');

    // Successful request clears an earlier failure notice.
    const refAOk = step(refAFail.state, { type: 'refresh' });
    expect(refAOk.state.notice).toBeNull();
    ({ state } = step(refAOk.state, {
      type: 'response',
      gen: refAOk.state.gen,
      key: 'A',
      append: false,
      rawPage: makePage(1, 100),
    }));
    expect(state.notice).toBeNull();

    // A ready -> B fails: keeps A's rows, status error, Load more disabled.
    const bLoad = step(state, { type: 'keyChange', key: 'B', tabShown: true });
    const bFail = step(bLoad.state, { type: 'error', gen: bLoad.state.gen, key: 'B' });
    expect(bFail.state.status).toBe('error');
    expect(bFail.state.rowsKey).toBe('A');
    expect(bFail.state.notice?.message).toBe("Could not load — the list still shows the previous filter's rows");
    expect(step(bFail.state, { type: 'loadMore' }).effect.type).toBe('none');

    // A ready -> B fails -> Refresh -> Cancel: status cancelled (NOT ready!), Load more disabled.
    const bRef = step(bFail.state, { type: 'refresh' });
    const bRefCancel = step(bRef.state, { type: 'cancel' });
    expect(bRefCancel.state.status).toBe('cancelled');
    expect(bRefCancel.state.notice?.message).toBe("Cancelled — the list still shows the previous filter's rows");
    expect(step(bRefCancel.state, { type: 'loadMore' }).effect.type).toBe('none');

    // A ready -> B fails -> Refresh fails: status stays error, Load more disabled.
    const bRef2 = step(bFail.state, { type: 'refresh' });
    const bRefFail = step(bRef2.state, { type: 'error', gen: bRef2.state.gen, key: 'B' });
    expect(bRefFail.state.status).toBe('error');
    expect(step(bRefFail.state, { type: 'loadMore' }).effect.type).toBe('none');

    // Key change clears an old notice.
    const toC = step(bRefFail.state, { type: 'keyChange', key: 'C', tabShown: false });
    expect(toC.state.notice).toBeNull();
    expect(toC.state.failedAction).toBeNull();
    expect(toC.state.status).toBe('idle');

    // Hidden Refresh clears rows/rowsKey to idle, then tabShown loads once.
    let hidden = step(state, { type: 'tabHidden' }).state;
    const hiddenRef = step(hidden, { type: 'refresh' });
    expect(hiddenRef.effect.type).toBe('abort');
    expect(hiddenRef.state.status).toBe('idle');
    expect(hiddenRef.state.rows).toHaveLength(0);
    expect(hiddenRef.state.rowsKey).toBeNull();
    const afterHiddenShow = step(hiddenRef.state, { type: 'tabShown' });
    expect(afterHiddenShow.effect).toEqual({
      type: 'fetch',
      gen: afterHiddenShow.state.gen,
      key: 'A',
      offset: 0,
      append: false,
    });
  });
});
