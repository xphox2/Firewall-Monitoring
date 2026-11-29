import type { Page, Request, Route } from '@playwright/test';

export const ME = {
  id: 1,
  username: 'e2e-admin',
  role: 'admin',
  totp_enabled: false,
  email: 'e2e@example.test',
  full_name: 'E2E Admin',
  created_at: '2026-01-01T00:00:00Z',
  must_change_password: false,
  mfa_prompt_dismissed: true,
};

export interface RawResponse {
  status?: number;
  contentType: string;
  body: string;
}

export interface ApiHandler {
  match: (url: URL) => boolean;
  method?: string;
  /** Static JSON data body, wrapped in `{ success, data }`. */
  body?: unknown;
  /** Request callback returning JSON data (wrapped in `{ success, data }`), may be async. */
  onRequest?: (request: Request) => unknown | Promise<unknown>;
  /** Raw wire response (e.g. `text/event-stream`), bypassing the JSON envelope. */
  raw?: RawResponse | ((request: Request) => RawResponse | Promise<RawResponse>);
  status?: number;
}

export interface InstallApiMocksOptions {
  /**
   * When true, any unmocked GET under `/admin/api/**` fails with 404 instead of
   * falling through to the shared `[]` catch-all, while mutations still get `{ ok: true }`.
   */
  strict?: boolean;
}

function fulfill(route: Route, data: unknown, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    body: JSON.stringify({ success: status < 400, data }),
  });
}

/**
 * Mock the admin API. Unknown GETs return an empty array (the shape most list
 * screens expect) unless `options.strict` is enabled; unknown mutations return
 * `{ ok: true }`. Specs add precise handlers for object-shaped endpoints and
 * assertions.
 */
export async function installApiMocks(
  page: Page,
  handlers: ApiHandler[] = [],
  options: InstallApiMocksOptions = {},
) {
  await page.route('**/admin/api/**', async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();

    if (method === 'GET' && url.pathname === '/admin/api/me') {
      return fulfill(route, ME);
    }
    if (url.pathname === '/admin/api/csrf-token') {
      return fulfill(route, { csrf_token: 'e2e-csrf-token' });
    }
    // A doubled prefix is never a real route. The catch-all below answers any
    // unknown GET with [] and any mutation with {ok:true}, which is exactly
    // how `/admin/api/admin/api/...` once passed this suite while every
    // alert-override request 404ed in production.
    if (url.pathname.startsWith('/admin/api/admin/')) {
      return fulfill(route, { error: `no such route: ${url.pathname}` }, 404);
    }
    for (const handler of handlers) {
      if (handler.method && handler.method !== method) continue;
      if (!handler.match(url)) continue;
      try {
        if (handler.raw) {
          const rawRes =
            typeof handler.raw === 'function' ? await handler.raw(request) : handler.raw;
          return await route.fulfill({
            status: rawRes.status ?? handler.status ?? 200,
            contentType: rawRes.contentType,
            headers: { 'Cache-Control': 'no-cache' },
            body: rawRes.body,
          });
        }
        const data = handler.onRequest ? await handler.onRequest(request) : handler.body;
        return await fulfill(route, data, handler.status);
      } catch {
        // Request or page closed while an async mock was intentionally held open.
        return;
      }
    }
    if (method !== 'GET') return fulfill(route, { ok: true });
    if (options.strict) {
      return fulfill(route, { error: `strict mock: unmocked GET ${url.pathname}` }, 404);
    }
    return fulfill(route, []);
  });
  await page.route('**/api/version', (route) => fulfill(route, { version: '0.11.467-e2e' }));
}
