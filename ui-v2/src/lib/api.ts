import { loginUrlFor } from './login-next';

export class ApiError extends Error {
  status: number;
  code?: string;
  details?: unknown;

  constructor(message: string, status: number, code?: string, details?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

let cachedCsrfToken: string | null = null;
let csrfInflight: Promise<string> | null = null;

// While the 2FA enrollment screen shows one-time recovery codes the session has
// already been revoked (token_version bump). The shell's background poller
// would otherwise 401 and hard-redirect before the operator can save them.
let suppressAuthRedirect = false;
// Active withAuthRedirectHold calls; redirects stay off while any is running.
let authRedirectHolds = 0;

export function setSuppressAuthRedirect(suppress: boolean) {
  suppressAuthRedirect = suppress;
}

function authRedirectSuppressed(): boolean {
  return suppressAuthRedirect || authRedirectHolds > 0;
}

/**
 * Runs a call that re-issues THIS session, with the 401 redirect held.
 *
 * Removing your own passkeys bumps your token version: the server signs out
 * every session and re-issues this one in the same response. A background
 * poll that lands between the bump and the new cookie sees a 401, and
 * without the hold it would send the tab to the sign-in page in the middle
 * of a change that keeps the operator signed in. The hold is released when
 * the call settles, success or failure; another hold, or the recovery-code
 * screen's setSuppressAuthRedirect, stays in force.
 */
export async function withAuthRedirectHold<T>(call: () => Promise<T>): Promise<T> {
  // A counter, not a saved flag: overlapping holds (or a
  // setSuppressAuthRedirect made while one is running) must not be undone
  // when an earlier hold settles.
  authRedirectHolds += 1;
  try {
    return await call();
  } finally {
    authRedirectHolds -= 1;
  }
}

/**
 * A lost session sends the whole tab to the sign-in page, carrying the page
 * on screen as `next` so signing in lands back on it.
 *
 * The TOP frame navigates: a 401 inside an embedded frame (a report preview)
 * must not render the sign-in page inside that frame. Its address is the one
 * worth returning to; a top frame this page may not read (another origin
 * embedding it) falls back to this frame's own address.
 */
function redirectToLogin() {
  const target = window.top ?? window;
  let here: Location = window.location;
  try {
    here = target.location;
    void here.pathname;
  } catch {
    here = window.location;
  }
  target.location.href = loginUrlFor(here);
}

async function getCsrfToken(forceRefresh = false): Promise<string> {
  if (cachedCsrfToken && !forceRefresh) {
    return cachedCsrfToken;
  }
  if (csrfInflight && !forceRefresh) {
    return csrfInflight;
  }
  csrfInflight = (async () => {
    const res = await fetch('/admin/api/csrf-token', {
      credentials: 'same-origin',
      headers: { Accept: 'application/json' },
    });
    if (res.status === 401) {
      if (!authRedirectSuppressed()) redirectToLogin();
      throw new ApiError('Authentication required', 401);
    }
    if (!res.ok) {
      throw new ApiError('Failed to fetch CSRF token', res.status);
    }
    const body = (await res.json()) as { csrf_token?: string };
    cachedCsrfToken = body.csrf_token || '';
    return cachedCsrfToken;
  })();

  try {
    return await csrfInflight;
  } finally {
    csrfInflight = null;
  }
}

export function clearCsrfToken() {
  cachedCsrfToken = null;
}

const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

/** Total attempts (the first one included) for a transient gateway error. */
export const TRANSIENT_MAX_ATTEMPTS = 3;

// RFC 9110 §9.2.2: repeating one of these has the same effect as sending it
// once, so a retry after an ambiguous gateway failure is safe.
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'PUT', 'DELETE']);

export function isIdempotentMethod(method: string): boolean {
  return IDEMPOTENT_METHODS.has(method.toUpperCase());
}

export function isTransientStatus(status: number): boolean {
  return status === 502 || status === 503 || status === 504;
}

/**
 * The wait before retry number `attempt` (1-based): 200 ms, 400 ms, … plus
 * up to 150 ms of jitter so many tabs do not come back in lock-step.
 */
export function transientRetryDelayMs(attempt: number, random: () => number = Math.random): number {
  return Math.pow(2, attempt - 1) * 200 + Math.floor(random() * 150);
}

/** A sleep that ends early (rejecting) when the request is cancelled. */
function abortableDelay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException('Aborted', 'AbortError'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal?.reason ?? new DOMException('Aborted', 'AbortError'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export interface ApiFetchOptions extends Omit<RequestInit, 'body'> {
  body?: unknown;
  skipAuthRedirect?: boolean;
}

export async function apiFetch<T = unknown>(
  path: string,
  options: ApiFetchOptions = {},
): Promise<T> {
  const method = (options.method || 'GET').toUpperCase();
  const headers = new Headers(options.headers || {});
  headers.set('Accept', 'application/json');

  let serializedBody: BodyInit | undefined;
  if (options.body !== undefined) {
    if (
      typeof options.body === 'string' ||
      options.body instanceof FormData ||
      options.body instanceof URLSearchParams
    ) {
      serializedBody = options.body;
    } else {
      headers.set('Content-Type', 'application/json');
      serializedBody = JSON.stringify(options.body);
    }
  }

  if (MUTATION_METHODS.has(method) && path.startsWith('/admin/')) {
    const token = await getCsrfToken();
    if (token) {
      headers.set('X-CSRF-Token', token);
    }
  }

  const execute = async (): Promise<Response> =>
    fetch(path, {
      ...options,
      method,
      headers,
      body: serializedBody,
      credentials: 'same-origin',
    });

  let res = await execute();

  // Retry once on CSRF mismatch in case session rotated
  if (res.status === 403 && MUTATION_METHODS.has(method) && path.startsWith('/admin/')) {
    const clone = res.clone();
    try {
      const errJson = (await clone.json()) as { error?: string; code?: string };
      if (errJson.error && errJson.error.toLowerCase().includes('csrf')) {
        const freshToken = await getCsrfToken(true);
        headers.set('X-CSRF-Token', freshToken);
        res = await execute();
      }
    } catch {
      // Ignore parse error and handle below
    }
  }

  // A proxy hiccup or a rolling restart answers 502/503/504 for a moment.
  // Retried with exponential backoff and jitter (3 attempts in all), but
  // only for an idempotent method: a POST
  // the gateway did forward before failing must not run twice.
  let retried = false;
  for (let attempt = 1; isTransientStatus(res.status) && attempt < TRANSIENT_MAX_ATTEMPTS; attempt++) {
    if (!isIdempotentMethod(method)) break;
    await abortableDelay(transientRetryDelayMs(attempt), options.signal ?? undefined);
    res = await execute();
    retried = true;
  }

  // The gateway can fail AFTER the server finished a DELETE; the retry then
  // finds nothing to delete. That 404 means the first attempt succeeded.
  if (retried && method === 'DELETE' && res.status === 404) {
    return undefined as T;
  }

  if (res.status === 401 && !options.skipAuthRedirect && !authRedirectSuppressed()) {
    redirectToLogin();
    throw new ApiError('Authentication required', 401);
  }

  const contentType = res.headers.get('content-type') || '';
  const isJson = contentType.includes('application/json');
  const payload = isJson ? await res.json() : await res.text();

  if (!res.ok) {
    const errObj = typeof payload === 'object' && payload !== null ? (payload as Record<string, unknown>) : {};
    const code = typeof errObj.code === 'string' ? errObj.code : undefined;
    const msg =
      (typeof errObj.error === 'string' && errObj.error) ||
      (typeof errObj.message === 'string' && errObj.message) ||
      `Request failed (${res.status})`;

    if (res.status === 403 && code === 'password_change_required') {
      window.dispatchEvent(new CustomEvent('fwmon:password-change-required'));
    }

    throw new ApiError(msg, res.status, code, payload);
  }

  // Unwrap standard `{ success: true, data: ... }` envelope when present,
  // unless caller expects raw envelope or pagination fields sit alongside `data`.
  if (
    typeof payload === 'object' &&
    payload !== null &&
    'data' in payload &&
    !('total' in payload) &&
    !('page' in payload) &&
    !('items' in payload)
  ) {
    return unwrapEnvelope<T>(payload as Record<string, unknown>);
  }

  return payload as T;
}

/**
 * `apiFetch` with a client-side deadline.
 *
 * A stalled connection otherwise leaves a poll outstanding indefinitely and
 * the panel sits on its spinner. The deadline aborts the request; the
 * caller's own signal (a query cancellation) still aborts it too.
 */
export async function apiFetchWithDeadline<T = unknown>(
  path: string,
  timeoutMs: number,
  options: ApiFetchOptions = {},
): Promise<T> {
  const controller = new AbortController();
  const outer = options.signal ?? null;
  const onOuterAbort = () => controller.abort(outer?.reason);
  if (outer) {
    if (outer.aborted) controller.abort(outer.reason);
    else outer.addEventListener('abort', onOuterAbort, { once: true });
  }
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  try {
    return await apiFetch<T>(path, { ...options, signal: controller.signal });
  } catch (err) {
    if (timedOut) {
      throw new ApiError(`The server did not answer within ${Math.round(timeoutMs / 1000)} seconds`, 0, 'timeout');
    }
    throw err;
  } finally {
    clearTimeout(timer);
    outer?.removeEventListener('abort', onOuterAbort);
  }
}

/**
 * Unwrap the `{ success, data, ... }` envelope, KEEPING the sibling keys.
 *
 * Four handlers put metadata BESIDE `data` rather than inside it, and the
 * old unwrap dropped it on the floor:
 *
 *   - `GET /admin/api/normalize/backfill/status` → `history`, `resumable`,
 *     `hint`;
 *   - `POST /admin/api/normalize/backfill` → `estimate`;
 *   - `POST /admin/api/archive/restores` → `estimate`;
 *   - `GET /admin/api/display-settings` → `is_admin`.
 *
 * So the backfill panel could not show its history or its resume hint, and
 * the backfill and restore confirmations lost their row/disk estimate.
 *
 * The siblings are MERGED INTO the unwrapped `data` when `data` is a plain
 * object. An array `data` (traps, flows, the settings list) is returned
 * untouched: there is nothing to merge into, and the siblings of those
 * endpoints are not part of any contract.
 */
export function unwrapEnvelope<T>(payload: Record<string, unknown>): T {
  const { success, error, message, data, ...siblings } = payload;
  void success;
  void error;
  void message;
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    return { ...(data as Record<string, unknown>), ...siblings } as T;
  }
  return data as T;
}

// --- Core Shared API Types ---

export interface SystemSetting {
  key: string;
  value: string;
  label?: string;
  category?: string;
  type?: string;
  is_secret?: boolean;
}

export type AdminRole = 'viewer' | 'operator' | 'admin';

export interface MeResponse {
  id: number;
  username: string;
  role: AdminRole;
  totp_enabled: boolean;
  email: string;
  full_name: string;
  created_at?: string;
  must_change_password: boolean;
  mfa_prompt_dismissed: boolean;
}

export function hasMinRole(userRole: AdminRole | undefined, minRole: AdminRole): boolean {
  const rank: Record<AdminRole, number> = {
    viewer: 1,
    operator: 2,
    admin: 3,
  };
  const current = userRole ? rank[userRole] || 0 : 0;
  return current >= rank[minRole];
}
