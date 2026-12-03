import { ApiError } from '@/lib/api';

/**
 * The sign-in page's calls to the pre-session auth routes.
 *
 * They go through `postAuthJSON`, never the console's `apiFetch`: a 401 here
 * is a refused sign-in to show on this page, and only the server's own
 * success envelope counts as a sign-in.
 */

/** A passkey added since the account last acknowledged the notice. */
export interface PasskeyNotice {
  name?: string;
  created_at?: string;
}

/** The success payload of the login, TOTP and passkey-finish routes. */
export interface LoginResult {
  /** The password was right and the account has 2FA: the code step follows. */
  totp_required?: boolean;
  must_change_password?: boolean;
  passkey_notices?: PasskeyNotice[];
}

/** Shown when the server's answer could not be read at all. */
export const CONNECTION_ERROR = 'Connection error. Please try again.';

/**
 * The pre-auth CSRF token (M-4).
 *
 * `GET /admin/login` sets the `preauth_csrf` cookie, readable by script on
 * purpose, and the login and TOTP POSTs must echo it as `X-CSRF-Token`. A
 * cross-site page can neither read the cookie nor set the header, so a
 * forged sign-in (logging the victim into the attacker's account) is
 * refused.
 */
export function preauthCSRFToken(cookie: string = document.cookie): string {
  try {
    const match = /(?:^|;\s*)preauth_csrf=([^;]+)/.exec(cookie);
    return match ? decodeURIComponent(match[1]!) : '';
  } catch {
    return '';
  }
}

/**
 * POSTs to a pre-session auth route and returns the `data` of its envelope.
 *
 * A raw fetch, not `apiFetch`, because sign-in needs the WHOLE answer:
 *
 * - Success is `{success: true, data: {...}}` and nothing else. `apiFetch`
 *   hands back a non-JSON 2xx body (a proxy's or captive portal's HTML page)
 *   as text and unwraps the envelope dropping `success`, so a page that was
 *   never the server's answer read as a sign-in, sent the operator to
 *   `next` with no session, and bounced them straight back here in silence.
 * - Anything else that IS the server's JSON (`success` not true, at any
 *   status) is a refusal: an `ApiError` carrying the body, so
 *   `loginErrorMessage` shows the server's words.
 * - Anything that is not the server's JSON envelope at all (no answer, a
 *   non-JSON body, JSON that is not an object, a success without an object
 *   `data`) is a plain `Error`, which `loginErrorMessage` shows as the
 *   connection error.
 *
 * Nothing here redirects on a 401: on this page that is a refused sign-in,
 * not a lost session. The routes are outside `/admin/`, so no session CSRF
 * token applies; the pre-auth one is passed in `headers` where the route
 * checks it.
 */
export async function postAuthJSON<T extends object>(
  path: string,
  body: unknown,
  headers: Record<string, string> = {},
): Promise<T> {
  const res = await fetch(path, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...headers },
    body: JSON.stringify(body),
    credentials: 'same-origin',
  });
  if (!(res.headers.get('content-type') || '').includes('application/json')) {
    throw new Error(`not the server's answer (${res.status})`);
  }
  let envelope: unknown;
  try {
    envelope = await res.json();
  } catch {
    throw new Error(`unreadable answer (${res.status})`);
  }
  if (!isPlainObject(envelope)) {
    throw new Error(`not the server's answer (${res.status})`);
  }
  if (envelope.success !== true || !res.ok) {
    const said = typeof envelope.error === 'string' ? envelope.error : '';
    const code = typeof envelope.code === 'string' ? envelope.code : undefined;
    throw new ApiError(said || `Request failed (${res.status})`, res.status, code, envelope);
  }
  if (!isPlainObject(envelope.data)) {
    throw new Error(`no payload in the answer (${res.status})`);
  }
  return envelope.data as T;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function postAuth(path: string, body: unknown): Promise<LoginResult> {
  return postAuthJSON<LoginResult>(path, body, { 'X-CSRF-Token': preauthCSRFToken() });
}

export function postPasswordLogin(username: string, password: string): Promise<LoginResult> {
  return postAuth('/api/auth/login', { username, password });
}

export function postTotpCode(code: string): Promise<LoginResult> {
  return postAuth('/api/auth/totp', { code });
}

/**
 * What a refused password or code step says to the operator.
 *
 * The server's own message, word for word: it is what tells a locked-out
 * account, a rate limit and a stale CSRF cookie apart from a wrong password.
 * An answer with no message gets the step's generic text; an answer that is
 * not the server's JSON at all (a proxy error page, no network) is a
 * connection error.
 */
export function loginErrorMessage(err: unknown, fallback: string): string {
  if (err instanceof ApiError && err.details && typeof err.details === 'object') {
    const said = (err.details as { error?: unknown }).error;
    return typeof said === 'string' && said ? said : fallback;
  }
  return CONNECTION_ERROR;
}

/** The passkey notices in a success payload (none when absent or malformed). */
export function passkeyNoticesOf(result: LoginResult | null | undefined): PasskeyNotice[] {
  const notices = result?.passkey_notices;
  return Array.isArray(notices) ? notices : [];
}
