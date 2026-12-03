import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  fetchPasskeyLoginConfig,
  passkeyAvailability,
  passkeyLoginUsable,
  passkeyCreateError,
  passkeyOriginAllowed,
  passkeySyncLabel,
} from './passkey-config';

describe('passkeyAvailability', () => {
  it('reads the server answer', () => {
    expect(passkeyAvailability({ enabled: true }, false)).toBe('enabled');
    expect(passkeyAvailability({ enabled: false }, false)).toBe('disabled');
  });

  it('is unknown without an answer', () => {
    expect(passkeyAvailability(undefined, false)).toBe('unknown');
    expect(passkeyAvailability(undefined, true)).toBe('unknown');
    expect(passkeyAvailability({} as never, false)).toBe('unknown');
  });
});

describe('passkeyOriginAllowed', () => {
  const config = { enabled: true, origins: ['https://fw.example.com'] };
  it('matches the configured origins', () => {
    expect(passkeyOriginAllowed(config, 'https://fw.example.com')).toBe(true);
    expect(passkeyOriginAllowed(config, 'https://FW.example.com/')).toBe(true);
    expect(passkeyOriginAllowed(config, 'https://198.51.100.7')).toBe(false);
  });

  it('does not refuse when the server names no origins', () => {
    expect(passkeyOriginAllowed({ enabled: true, origins: null }, 'https://x.example')).toBe(true);
    expect(passkeyOriginAllowed(undefined, 'https://x.example')).toBe(true);
  });
});

describe('passkeyCreateError', () => {
  it('treats a cancelled prompt as silent', () => {
    expect(passkeyCreateError({ name: 'NotAllowedError' }).silent).toBe(true);
    expect(passkeyCreateError({ name: 'AbortError' }).silent).toBe(true);
  });

  it('explains a duplicate authenticator', () => {
    expect(passkeyCreateError({ name: 'InvalidStateError' })).toEqual({
      silent: false,
      message: 'This authenticator already holds a passkey for your account.',
    });
  });

  it('passes other messages through', () => {
    expect(passkeyCreateError(new Error('boom')).message).toBe('boom');
    expect(passkeyCreateError(null).message).toBe('Passkey registration failed');
  });
});

describe('passkeySyncLabel', () => {
  it('has three states', () => {
    expect(passkeySyncLabel({ backup_eligible: true, backup_state: true })).toBe('Synced');
    expect(passkeySyncLabel({ backup_eligible: true })).toBe('Can sync (not backed up yet)');
    expect(passkeySyncLabel({})).toBe('This device only');
  });
});

describe('passkeyLoginUsable', () => {
  const env = {
    origin: 'https://fwmon.example.com',
    isSecureContext: true,
    hasPublicKeyCredential: true,
    hasCredentialsGet: true,
  };
  const config = { enabled: true, origins: ['https://fwmon.example.com'] };

  it('offers the button when every condition holds', () => {
    expect(passkeyLoginUsable(config, env)).toBe(true);
  });

  it('hides it when the server names no origins (stricter than passkeyOriginAllowed)', () => {
    expect(passkeyLoginUsable({ enabled: true, origins: [] }, env)).toBe(false);
    expect(passkeyLoginUsable({ enabled: true, origins: null }, env)).toBe(false);
    expect(passkeyLoginUsable({ enabled: true }, env)).toBe(false);
  });

  it('hides it when passkeys are off or the config is missing', () => {
    expect(passkeyLoginUsable({ ...config, enabled: false }, env)).toBe(false);
    expect(passkeyLoginUsable(undefined, env)).toBe(false);
    expect(passkeyLoginUsable(null, env)).toBe(false);
  });

  it('hides it on another origin, an insecure page, or a browser without WebAuthn', () => {
    expect(passkeyLoginUsable(config, { ...env, origin: 'https://198.51.100.7' })).toBe(false);
    expect(passkeyLoginUsable(config, { ...env, isSecureContext: false })).toBe(false);
    expect(passkeyLoginUsable(config, { ...env, hasPublicKeyCredential: false })).toBe(false);
    expect(passkeyLoginUsable(config, { ...env, hasCredentialsGet: false })).toBe(false);
  });

  it('matches the origin exactly, as the classic page did (no case or slash folding)', () => {
    for (const listed of ['https://FWMON.example.com', 'https://fwmon.example.com/', 'https://fwmon.example.com//']) {
      const folded = { enabled: true, origins: [listed] };
      // The profile's lenient check accepts it; the sign-in button does not.
      expect(passkeyOriginAllowed(folded, env.origin)).toBe(true);
      expect(passkeyLoginUsable(folded, env)).toBe(false);
    }
    expect(passkeyLoginUsable({ enabled: true, origins: ['https://other.example', env.origin] }, env)).toBe(true);
  });
});

describe('fetchPasskeyLoginConfig', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  const answer = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const disabled = { enabled: false, origins: [] };

  it('reads an enabled config', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        answer({ success: true, data: { enabled: true, rp_id: 'fwmon.example.com', origins: ['https://fwmon.example.com'] } }),
      ),
    );
    await expect(fetchPasskeyLoginConfig()).resolves.toEqual({
      enabled: true,
      rp_id: 'fwmon.example.com',
      origins: ['https://fwmon.example.com'],
    });
  });

  it('treats an error answer, a network failure and an odd body as disabled', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => answer({ error: 'nope' }, 500)));
    await expect(fetchPasskeyLoginConfig()).resolves.toEqual(disabled);
    vi.stubGlobal('fetch', vi.fn(async () => Promise.reject(new TypeError('offline'))));
    await expect(fetchPasskeyLoginConfig()).resolves.toEqual(disabled);
    vi.stubGlobal('fetch', vi.fn(async () => answer({ success: true, data: { enabled: 'yes' } })));
    await expect(fetchPasskeyLoginConfig()).resolves.toEqual(disabled);
  });

  it('gives up after five seconds instead of waiting on a hung request', async () => {
    vi.useFakeTimers();
    vi.stubGlobal(
      'fetch',
      vi.fn(
        (_url: string, init: RequestInit) =>
          new Promise((_resolve, reject) => {
            init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
          }),
      ),
    );
    let settled: unknown = 'pending';
    void fetchPasskeyLoginConfig().then((v) => (settled = v));
    await vi.advanceTimersByTimeAsync(4_900);
    expect(settled).toBe('pending');
    await vi.advanceTimersByTimeAsync(200);
    expect(settled).toEqual(disabled);
  });
});
