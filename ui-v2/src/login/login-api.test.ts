import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/lib/api';
import {
  CONNECTION_ERROR,
  loginErrorMessage,
  passkeyNoticesOf,
  postPasswordLogin,
  preauthCSRFToken,
} from './login-api';

describe('preauthCSRFToken', () => {
  it('reads the pre-auth cookie among others', () => {
    expect(preauthCSRFToken('a=1; preauth_csrf=abc123; b=2')).toBe('abc123');
    expect(preauthCSRFToken('preauth_csrf=x%2By')).toBe('x+y');
  });

  it('is empty without it, and does not match a longer cookie name', () => {
    expect(preauthCSRFToken('')).toBe('');
    expect(preauthCSRFToken('not_preauth_csrf=abc')).toBe('');
  });
});

describe('loginErrorMessage', () => {
  it("shows the server's own message, word for word", () => {
    const locked = 'Account temporarily locked due to too many failed attempts';
    expect(loginErrorMessage(new ApiError(locked, 429, undefined, { error: locked }), 'Invalid credentials')).toBe(
      locked,
    );
    const csrf = 'CSRF token missing or invalid';
    expect(loginErrorMessage(new ApiError(csrf, 403, undefined, { error: csrf }), 'Invalid credentials')).toBe(csrf);
  });

  it("falls back to the step's text when the server said nothing", () => {
    expect(loginErrorMessage(new ApiError('Request failed (401)', 401, undefined, {}), 'Invalid code')).toBe(
      'Invalid code',
    );
  });

  it('is a connection error for a non-JSON answer or no answer', () => {
    expect(loginErrorMessage(new ApiError('Request failed (502)', 502, undefined, '<html>'), 'x')).toBe(
      CONNECTION_ERROR,
    );
    expect(loginErrorMessage(new TypeError('Failed to fetch'), 'x')).toBe(CONNECTION_ERROR);
  });
});

describe('passkeyNoticesOf', () => {
  it('reads the notices, and nothing from a payload without them', () => {
    expect(passkeyNoticesOf({ passkey_notices: [{ name: 'Laptop' }] })).toEqual([{ name: 'Laptop' }]);
    expect(passkeyNoticesOf({})).toEqual([]);
    expect(passkeyNoticesOf({ passkey_notices: 'x' as never })).toEqual([]);
    expect(passkeyNoticesOf(undefined)).toEqual([]);
  });
});

describe('postPasswordLogin', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('echoes the pre-auth cookie as X-CSRF-Token and never redirects on 401', async () => {
    vi.stubGlobal('document', { cookie: 'preauth_csrf=tok123' });
    const hrefs: string[] = [];
    vi.stubGlobal('window', {
      get location() {
        return {
          set href(v: string) {
            hrefs.push(v);
          },
        };
      },
    });
    const fetchMock = vi.fn(async (_url: string, _init: RequestInit) =>
      new Response(JSON.stringify({ success: false, error: 'Invalid credentials' }), {
        status: 401,
        headers: { 'Content-Type': 'application/json' },
      }),
    );
    vi.stubGlobal('fetch', fetchMock);

    await expect(postPasswordLogin('e2e-admin', 'example-password')).rejects.toMatchObject({
      status: 401,
      message: 'Invalid credentials',
    });
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe('/api/auth/login');
    expect(new Headers(init.headers).get('X-CSRF-Token')).toBe('tok123');
    expect(JSON.parse(String(init.body))).toEqual({ username: 'e2e-admin', password: 'example-password' });
    expect(hrefs).toEqual([]);
  });

  function answer(status: number, contentType: string, body: string) {
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', vi.fn(async () => new Response(body, { status, headers: { 'Content-Type': contentType } })));
  }

  it('a 2xx envelope that says it failed is a refusal, even when it carries data', async () => {
    // `data` beside `success: false` is the case the console's envelope
    // unwrap used to hide: it returned the data and dropped `success`.
    answer(200, 'application/json', JSON.stringify({ success: false, error: 'Nope', data: { totp_required: true } }));
    await expect(postPasswordLogin('a', 'b')).rejects.toSatisfy(
      (err: unknown) => loginErrorMessage(err, 'Invalid credentials') === 'Nope',
    );
  });

  it("a 2xx envelope without success: true is a refusal with the step's text", async () => {
    answer(200, 'application/json', JSON.stringify({ data: { message: 'Login successful' } }));
    await expect(postPasswordLogin('a', 'b')).rejects.toSatisfy(
      (err: unknown) => loginErrorMessage(err, 'Invalid credentials') === 'Invalid credentials',
    );
  });

  it("a 200 that is not the server's JSON (a proxy's HTML page) is a connection error, not a sign-in", async () => {
    for (const [type, body] of [
      ['text/html', '<html>Welcome to the captive portal</html>'],
      ['text/plain', 'OK'],
      ['application/json', 'not json'],
      ['application/json', JSON.stringify([1, 2])],
      ['application/json', 'null'],
      ['application/json', JSON.stringify({ success: true })],
      ['application/json', JSON.stringify({ success: true, data: 'ok' })],
    ] as const) {
      answer(200, type, body);
      await expect(postPasswordLogin('a', 'b'), `${type} ${body}`).rejects.toSatisfy(
        (err: unknown) => loginErrorMessage(err, 'Invalid credentials') === CONNECTION_ERROR,
      );
    }
  });

  it('returns the data of a success envelope', async () => {
    answer(200, 'application/json; charset=utf-8', JSON.stringify({ success: true, data: { totp_required: true } }));
    await expect(postPasswordLogin('a', 'b')).resolves.toEqual({ totp_required: true });
  });
});
