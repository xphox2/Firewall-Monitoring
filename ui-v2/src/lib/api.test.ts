import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  TRANSIENT_MAX_ATTEMPTS,
  apiFetch,
  isIdempotentMethod,
  isTransientStatus,
  setSuppressAuthRedirect,
  transientRetryDelayMs,
  unwrapEnvelope,
  withAuthRedirectHold,
} from './api';

describe('unwrapEnvelope', () => {
  it('keeps the sibling keys the old unwrap dropped', () => {
    // The backfill status endpoint puts `history`, `resumable` and `hint`
    // BESIDE `data`. The old unwrap returned `data` alone, so the panel
    // could never show them.
    const out = unwrapEnvelope<Record<string, unknown>>({
      success: true,
      data: { status: 'running', rows_scanned: 100 },
      history: [{ id: 1 }],
      resumable: true,
      hint: 'resume where it stopped',
    });
    expect(out.status).toBe('running');
    expect(out.rows_scanned).toBe(100);
    expect(out.history).toEqual([{ id: 1 }]);
    expect(out.resumable).toBe(true);
    expect(out.hint).toBe('resume where it stopped');
  });

  it('keeps the estimate the backfill and restore confirmations need', () => {
    const out = unwrapEnvelope<Record<string, unknown>>({
      success: true,
      data: { id: 7 },
      estimate: { rows: 1000, bytes: 4096 },
    });
    expect(out.id).toBe(7);
    expect(out.estimate).toEqual({ rows: 1000, bytes: 4096 });
  });

  it('drops the envelope keys themselves', () => {
    // `success`, `error` and `message` are the envelope's, not the
    // payload's — they must not leak into the unwrapped object.
    const out = unwrapEnvelope<Record<string, unknown>>({
      success: true,
      error: null,
      message: null,
      data: { a: 1 },
    });
    expect(out).toEqual({ a: 1 });
    expect('success' in out).toBe(false);
    expect('error' in out).toBe(false);
    expect('message' in out).toBe(false);
  });

  it('returns an ARRAY data untouched', () => {
    // The traps and flows endpoints return a bare array. There is nothing
    // to merge into, and the callers expect an array.
    const out = unwrapEnvelope<unknown[]>({ success: true, data: [1, 2, 3] });
    expect(Array.isArray(out)).toBe(true);
    expect(out).toEqual([1, 2, 3]);
  });

  it('returns a scalar data untouched', () => {
    expect(unwrapEnvelope<string>({ success: true, data: 'ok' })).toBe('ok');
    expect(unwrapEnvelope<number>({ success: true, data: 42 })).toBe(42);
  });

  it('returns null data untouched', () => {
    expect(unwrapEnvelope<null>({ success: true, data: null })).toBeNull();
  });
});

describe('apiFetch transient retry', () => {
  const jsonResponse = (status: number, body: unknown = {}) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'content-type': 'application/json' },
    });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('retries a GET up to three attempts in all, then succeeds', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(502))
      .mockResolvedValueOnce(jsonResponse(503))
      .mockResolvedValueOnce(jsonResponse(200, { ok: 1 }));
    vi.stubGlobal('fetch', fetchMock);
    const pending = apiFetch<{ ok: number }>('/api/thing');
    await vi.advanceTimersByTimeAsync(2_000);
    await expect(pending).resolves.toEqual({ ok: 1 });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it('gives up after the third attempt and surfaces the error', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponse(504, { error: 'gateway' }));
    vi.stubGlobal('fetch', fetchMock);
    const pending = apiFetch('/api/thing').catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(2_000);
    const err = await pending;
    expect(err).toBeInstanceOf(ApiError);
    expect((err as ApiError).status).toBe(504);
    expect(fetchMock).toHaveBeenCalledTimes(TRANSIENT_MAX_ATTEMPTS);
  });

  it('never repeats a POST', async () => {
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponse(502, { error: 'bad gateway' }));
    vi.stubGlobal('fetch', fetchMock);
    // A path outside /admin needs no CSRF token.
    await expect(apiFetch('/api/thing', { method: 'POST', body: {} })).rejects.toBeInstanceOf(ApiError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('treats a 404 on a retried DELETE as the first attempt having succeeded', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(jsonResponse(502))
      .mockResolvedValueOnce(jsonResponse(404, { error: 'not found' }));
    vi.stubGlobal('fetch', fetchMock);
    const pending = apiFetch('/api/thing/7', { method: 'DELETE' });
    await vi.advanceTimersByTimeAsync(2_000);
    await expect(pending).resolves.toBeUndefined();
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('still reports a 404 on a DELETE that was not retried', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(jsonResponse(404, { error: 'not found' }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(apiFetch('/api/thing/7', { method: 'DELETE' })).rejects.toBeInstanceOf(ApiError);
  });

  it('stops waiting when the request is cancelled', async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn().mockImplementation(async () => jsonResponse(503));
    vi.stubGlobal('fetch', fetchMock);
    const controller = new AbortController();
    const pending = apiFetch('/api/thing', { signal: controller.signal }).catch((e: unknown) => e);
    await vi.advanceTimersByTimeAsync(10);
    controller.abort();
    const err = await pending;
    expect((err as Error).name).toBe('AbortError');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('retry helpers', () => {
  it('only idempotent methods are retried', () => {
    expect(isIdempotentMethod('get')).toBe(true);
    expect(isIdempotentMethod('PUT')).toBe(true);
    expect(isIdempotentMethod('DELETE')).toBe(true);
    expect(isIdempotentMethod('POST')).toBe(false);
    expect(isIdempotentMethod('PATCH')).toBe(false);
  });

  it('treats only the gateway errors as transient', () => {
    expect([500, 501, 502, 503, 504, 429].map(isTransientStatus)).toEqual([
      false,
      false,
      true,
      true,
      true,
      false,
    ]);
  });

  it('backs off exponentially with bounded jitter', () => {
    expect(transientRetryDelayMs(1, () => 0)).toBe(200);
    expect(transientRetryDelayMs(2, () => 0)).toBe(400);
    expect(transientRetryDelayMs(2, () => 0.999)).toBe(549);
  });
});

describe('withAuthRedirectHold', () => {
  // A tab on the Users page. The redirect writes `location.href`, so the
  // test reads it back to see whether the tab was sent to the sign-in page.
  const fakeWindow = () => {
    const location = { pathname: '/admin/v2/configuration/system', search: '', hash: '', href: '' };
    vi.stubGlobal('window', { top: null, location });
    return location;
  };
  const unauthorized = () =>
    vi.fn().mockImplementation(
      async () =>
        new Response(JSON.stringify({ success: false, error: 'unauthorized' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        }),
    );

  afterEach(() => {
    setSuppressAuthRedirect(false);
    vi.unstubAllGlobals();
  });

  it('keeps the tab on the page when a poll is refused while your own passkeys are removed', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    // The background poll lands between the token bump and the new cookie.
    await withAuthRedirectHold(async () => {
      await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toMatchObject({ status: 401 });
    });
    expect(location.href).toBe('');
  });

  it('sends the tab to the sign-in page again once the call has settled', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    await withAuthRedirectHold(async () => 'done');
    await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toBeInstanceOf(ApiError);
    expect(location.href).toBe('/admin/login?next=%2Fadmin%2Fv2%2Fconfiguration%2Fsystem');
  });

  it('releases the hold when the call fails', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    await expect(
      withAuthRedirectHold(async () => {
        throw new ApiError('wrong password', 400);
      }),
    ).rejects.toThrow('wrong password');
    await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toBeInstanceOf(ApiError);
    expect(location.href).not.toBe('');
  });

  it('keeps a hold that was already in place', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    // The recovery-code screen holds the redirect for as long as it is open.
    setSuppressAuthRedirect(true);
    await withAuthRedirectHold(async () => 'done');
    await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toBeInstanceOf(ApiError);
    expect(location.href).toBe('');
  });

  it('keeps redirects off until the last of two overlapping holds settles', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    let releaseFirst!: () => void;
    const first = withAuthRedirectHold(() => new Promise<void>((r) => (releaseFirst = r)));
    await withAuthRedirectHold(async () => {
      // The first hold settles while the second is still running.
      releaseFirst();
      await first;
      await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toMatchObject({ status: 401 });
    });
    expect(location.href).toBe('');
  });

  it('keeps a setSuppressAuthRedirect made while a hold is running', async () => {
    const location = fakeWindow();
    vi.stubGlobal('fetch', unauthorized());
    await withAuthRedirectHold(async () => {
      setSuppressAuthRedirect(true);
    });
    await expect(apiFetch('/admin/api/dashboard/summary')).rejects.toBeInstanceOf(ApiError);
    expect(location.href).toBe('');
  });
});
