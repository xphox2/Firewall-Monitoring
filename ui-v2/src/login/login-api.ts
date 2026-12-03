import { ApiError, apiFetch } from '@/lib/api';

/**
 * The sign-in page's calls to the pre-session auth routes.
 *
 * Every call passes `skipAuthRedirect`: a 401 here is a refused sign-in to
 * show on this page, not a lost session to redirect away from.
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

async function postAuth(path: string, body: unknown, csrf: boolean): Promise<LoginResult> {
  const result = await apiFetch<LoginResult & { success?: boolean; error?: string }>(path, {
    method: 'POST',
    body,
    headers: csrf ? { 'X-CSRF-Token': preauthCSRFToken() } : undefined,
    skipAuthRedirect: true,
  });
  // A 2xx envelope that still says it failed: the server's own words.
  if (result && typeof result === 'object' && result.success === false) {
    throw new ApiError(result.error || '', 200, undefined, result);
  }
  return result && typeof result === 'object' ? result : {};
}

export function postPasswordLogin(username: string, password: string): Promise<LoginResult> {
  return postAuth('/api/auth/login', { username, password }, true);
}

export function postTotpCode(code: string): Promise<LoginResult> {
  return postAuth('/api/auth/totp', { code }, true);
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
