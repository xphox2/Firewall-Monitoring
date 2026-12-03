import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  PASSKEY_BLOCKED,
  PASSKEY_FAILED,
  PREFETCH_MAX_AGE_MS,
  browserPasskeyLoginDeps,
  createPasskeyLogin,
  type PasskeyLoginDeps,
} from './passkey-login';

const bytes = (...b: number[]) => new Uint8Array(b).buffer;

const ASSERTION = {
  id: 'cred-1',
  rawId: bytes(1),
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: { clientDataJSON: bytes(2), authenticatorData: bytes(3), signature: bytes(4), userHandle: null },
} as unknown as Credential;

function cancelled() {
  return Object.assign(new Error('The operation was cancelled.'), { name: 'NotAllowedError' });
}

function harness(overrides: Partial<PasskeyLoginDeps> = {}) {
  let clock = 1_000_000;
  const deps: PasskeyLoginDeps = {
    begin: vi.fn(async () => ({ challenge: 'AQID' })),
    finish: vi.fn(async () => ({ message: 'Login successful' }) as never),
    get: vi.fn(async () => ASSERTION),
    now: () => clock,
    ...overrides,
  };
  return { deps, login: createPasskeyLogin(deps), advance: (ms: number) => (clock += ms) };
}

describe('createPasskeyLogin', () => {
  it('with prefetched options, calls get() synchronously inside the click', async () => {
    const { deps, login } = harness();
    await login.prefetch();
    const attempt = login.signIn();
    // Nothing was awaited before get(): it ran before signIn returned.
    expect(deps.get).toHaveBeenCalledTimes(1);
    expect(deps.begin).toHaveBeenCalledTimes(1);
    await expect(attempt).resolves.toEqual({ kind: 'success', result: { message: 'Login successful' } });
    expect(deps.finish).toHaveBeenCalledWith(expect.objectContaining({ id: 'cred-1', type: 'public-key' }));
  });

  it('decodes the options before handing them to get()', async () => {
    const { deps, login } = harness();
    await login.prefetch();
    await login.signIn();
    const options = vi.mocked(deps.get).mock.calls[0]![0];
    expect(new Uint8Array(options.publicKey!.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]));
  });

  it('keeps one begin in flight', async () => {
    let release!: (v: Record<string, unknown>) => void;
    const { deps, login } = harness({
      begin: vi.fn(() => new Promise<Record<string, unknown>>((r) => (release = r))),
    });
    const a = login.prefetch();
    const b = login.prefetch();
    expect(a).toBe(b);
    expect(deps.begin).toHaveBeenCalledTimes(1);
    release({ challenge: 'AQID' });
    await a;
  });

  it('uses options once: a second click fetches again', async () => {
    const { deps, login } = harness();
    await login.prefetch();
    await login.signIn();
    const second = login.signIn();
    expect(deps.get).toHaveBeenCalledTimes(1); // not yet: it fetches first
    await second;
    expect(deps.begin).toHaveBeenCalledTimes(2);
    expect(deps.get).toHaveBeenCalledTimes(2);
  });

  it('throws away options older than four minutes', async () => {
    const { deps, login, advance } = harness();
    await login.prefetch();
    advance(PREFETCH_MAX_AGE_MS);
    const attempt = login.signIn();
    expect(deps.get).not.toHaveBeenCalled();
    await attempt;
    expect(deps.begin).toHaveBeenCalledTimes(2);
  });

  it('a dismissed prompt in the click is silent', async () => {
    const { deps, login } = harness({ get: vi.fn(async () => Promise.reject(cancelled())) });
    await login.prefetch();
    await expect(login.signIn()).resolves.toEqual({ kind: 'cancelled' });
    expect(deps.finish).not.toHaveBeenCalled();
  });

  it('a refusal after a fetch is reported as a blocked prompt', async () => {
    const { login } = harness({ get: vi.fn(async () => Promise.reject(cancelled())) });
    await expect(login.signIn()).resolves.toEqual({ kind: 'failed', message: PASSKEY_BLOCKED });
  });

  it('a get() that throws synchronously is a failure, not an exception', async () => {
    const { login } = harness({
      get: vi.fn(() => {
        throw new TypeError('bad options');
      }),
    });
    await login.prefetch();
    await expect(login.signIn()).resolves.toEqual({ kind: 'failed', message: PASSKEY_FAILED });
  });

  it('every other failure is one generic message, never the server reason', async () => {
    const refused = harness({
      finish: vi.fn(async () => {
        throw new Error('credential 7 belongs to a disabled account');
      }),
    });
    await refused.login.prefetch();
    await expect(refused.login.signIn()).resolves.toEqual({ kind: 'failed', message: PASSKEY_FAILED });

    const noOptions = harness({ begin: vi.fn(async () => Promise.reject(new Error('404'))) });
    await expect(noOptions.login.signIn()).resolves.toEqual({ kind: 'failed', message: PASSKEY_FAILED });

    const noCredential = harness({ get: vi.fn(async () => null) });
    await noCredential.login.prefetch();
    await expect(noCredential.login.signIn()).resolves.toEqual({ kind: 'failed', message: PASSKEY_FAILED });
  });
});

describe('browserPasskeyLoginDeps', () => {
  afterEach(() => vi.unstubAllGlobals());

  function answer(status: number, contentType: string, body: string) {
    const fetchMock = vi.fn(
      async (_url: string, _init: RequestInit) =>
        new Response(body, { status, headers: { 'Content-Type': contentType } }),
    );
    vi.stubGlobal('fetch', fetchMock);
    return fetchMock;
  }

  it("a 200 finish that is not the server's JSON is a failed sign-in, shown as the generic message", async () => {
    answer(200, 'text/html', '<html>proxy</html>');
    const deps = browserPasskeyLoginDeps();
    await expect(deps.finish({ id: 'cred-1' })).rejects.toBeInstanceOf(Error);

    const login = createPasskeyLogin({
      ...deps,
      begin: async () => ({ challenge: 'AQID' }),
      get: async () => ASSERTION,
    });
    await login.prefetch();
    expect(await login.signIn()).toEqual({ kind: 'failed', message: PASSKEY_FAILED });
  });

  it('a finish envelope that is not success: true is a failure', async () => {
    answer(200, 'application/json', JSON.stringify({ success: false, error: 'x', data: { message: 'y' } }));
    await expect(browserPasskeyLoginDeps().finish({})).rejects.toThrow();
  });

  it('finish returns the success data; begin returns the publicKey or null', async () => {
    const fetchMock = answer(200, 'application/json', JSON.stringify({ success: true, data: { message: 'ok' } }));
    await expect(browserPasskeyLoginDeps().finish({ id: 'c' })).resolves.toEqual({ message: 'ok' });
    expect(fetchMock.mock.calls[0]![0]).toBe('/api/auth/passkey/login/finish');

    answer(200, 'application/json', JSON.stringify({ success: true, data: { publicKey: { challenge: 'AQID' } } }));
    await expect(browserPasskeyLoginDeps().begin()).resolves.toEqual({ challenge: 'AQID' });
    answer(200, 'application/json', JSON.stringify({ success: true, data: { publicKey: 'x' } }));
    await expect(browserPasskeyLoginDeps().begin()).resolves.toBeNull();
    answer(200, 'text/html', '<html></html>');
    await expect(browserPasskeyLoginDeps().begin()).rejects.toBeInstanceOf(Error);
  });
});
