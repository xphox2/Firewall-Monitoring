import { assertionJSON, isCancel, requestOptions } from '@/lib/webauthn';
import { postAuthJSON, type LoginResult } from './login-api';

/**
 * Passkey sign-in.
 *
 * Every failure shows ONE generic message (the server's reason is never
 * shown: it would tell a visitor which passkeys exist); a prompt the
 * operator dismissed stays silent.
 *
 * The user gesture (Safari/WebKit): `navigator.credentials.get` must run
 * INSIDE the click, not after an awaited fetch, or WebKit refuses it with
 * NotAllowedError. So the begin options are fetched AHEAD of the click (when
 * the button appears, and again after each attempt), and the click calls
 * `get` synchronously with them. Only when no fresh options are at hand does
 * it fetch first and then call `get`; a refusal on that path is the browser
 * blocking a prompt that was not a direct click, so it is reported as such
 * rather than staying silent.
 *
 * This is plain code, not a React hook or a mutation, for the same reason:
 * a mutation awaits before it calls its function, and the gesture is lost.
 */

export const PASSKEY_FAILED = 'Passkey sign-in failed. Try again, or sign in with your password.';
export const PASSKEY_BLOCKED =
  'Your browser blocked the passkey prompt — click "Sign in with a passkey" to try again.';

/**
 * Options older than this are fetched again. The server's ceremony lives
 * five minutes; a minute of slack covers the clock and the prompt itself.
 */
export const PREFETCH_MAX_AGE_MS = 4 * 60 * 1000;

export type PasskeyOutcome =
  | { kind: 'success'; result: LoginResult }
  | { kind: 'cancelled' }
  | { kind: 'failed'; message: string };

export interface PasskeyLoginDeps {
  /** POST /login/begin → the `publicKey` options, or null. */
  begin: () => Promise<Record<string, any> | null>;
  /** POST /login/finish with the encoded assertion → the session payload. */
  finish: (body: unknown) => Promise<LoginResult>;
  /** navigator.credentials.get. */
  get: (options: CredentialRequestOptions) => Promise<Credential | null>;
  now: () => number;
}

interface Prefetched {
  publicKey: Record<string, any>;
  at: number;
}

export interface PasskeyLogin {
  /** Fetches fresh options (shares the request already in flight). */
  prefetch: () => Promise<Prefetched | null>;
  /**
   * Runs one sign-in. Call it FIRST in the click handler: with fresh
   * options it calls `get` before returning.
   */
  signIn: () => Promise<PasskeyOutcome>;
}

export function createPasskeyLogin(deps: PasskeyLoginDeps): PasskeyLogin {
  // At most one begin in flight: each begin replaces the server's ceremony
  // cookie, so the options used must come from the LAST begin.
  let prefetched: Prefetched | null = null;
  let inflight: Promise<Prefetched | null> | null = null;

  function prefetch(): Promise<Prefetched | null> {
    if (inflight) return inflight;
    inflight = deps
      .begin()
      .then((publicKey) => {
        if (!publicKey || typeof publicKey !== 'object') return null;
        prefetched = { publicKey, at: deps.now() };
        return prefetched;
      })
      .catch(() => null)
      .finally(() => {
        inflight = null;
      });
    return inflight;
  }

  // Options are used once: the server's ceremony accepts one assertion.
  function takeFresh(): Prefetched | null {
    const p = prefetched;
    prefetched = null;
    if (!inflight && p && deps.now() - p.at < PREFETCH_MAX_AGE_MS) return p;
    return null;
  }

  function callGet(publicKey: Record<string, any>): Promise<Credential | null> {
    try {
      return deps.get({ publicKey: requestOptions(publicKey) });
    } catch (err) {
      return Promise.reject(err);
    }
  }

  async function finish(
    credential: Promise<Credential | null>,
    viaGesture: boolean,
  ): Promise<PasskeyOutcome> {
    try {
      const cred = await credential;
      if (!cred) throw new Error('no credential');
      const result = await deps.finish(assertionJSON(cred as PublicKeyCredential));
      return { kind: 'success', result };
    } catch (err) {
      if (isCancel(err)) {
        // Inside a direct click this is the operator closing the prompt.
        // After an awaited fetch it may be the browser refusing a call that
        // no longer counts as a click.
        return viaGesture ? { kind: 'cancelled' } : { kind: 'failed', message: PASSKEY_BLOCKED };
      }
      return { kind: 'failed', message: PASSKEY_FAILED };
    }
  }

  function signIn(): Promise<PasskeyOutcome> {
    const fresh = takeFresh();
    if (fresh) {
      // The gesture path: get() is the first thing the click does.
      return finish(callGet(fresh.publicKey), true);
    }
    return prefetch().then((opts) => {
      prefetched = null;
      if (!opts) return { kind: 'failed', message: PASSKEY_FAILED } as const;
      return finish(callGet(opts.publicKey), false);
    });
  }

  return { prefetch, signIn };
}

/**
 * The browser and the server routes, for the sign-in page.
 *
 * Both routes go through `postAuthJSON`: only the server's own success
 * envelope counts, so a proxy page answering 200 to the finish is a failed
 * sign-in (the generic message), not a navigation to `next` without a
 * session. Neither route checks the pre-auth CSRF token (the ceremony's own
 * challenge cookie binds them), as before.
 */
export function browserPasskeyLoginDeps(): PasskeyLoginDeps {
  return {
    begin: async () => {
      const data = await postAuthJSON<{ publicKey?: unknown }>('/api/auth/passkey/login/begin', {});
      const publicKey = data.publicKey;
      return publicKey && typeof publicKey === 'object' && !Array.isArray(publicKey)
        ? (publicKey as Record<string, any>)
        : null;
    },
    finish: (body) => postAuthJSON<LoginResult>('/api/auth/passkey/login/finish', body),
    get: (options) => navigator.credentials.get(options),
    now: () => Date.now(),
  };
}
