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

export interface MeOverrides {
  role?: 'viewer' | 'operator' | 'admin';
  username?: string;
}

/**
 * The `/admin/api/display-settings` payload.
 *
 * The server answers with the settings MAP (the API client unwraps the
 * `{ success, data }` envelope), so `display_timezone` sits at the top
 * level next to the other display keys.
 */
export const DISPLAY_SETTINGS = {
  display_timezone: 'America/New_York',
  public_show_vpn: 'false',
  public_show_connections: 'false',
  public_refresh_interval: '30',
  public_interfaces: '{}',
};

/** An empty fleet, in the shape `computeDashboardSummary` publishes. */
export const DASHBOARD_SUMMARY = {
  generated_at: '2026-01-01T00:00:00Z',
  age_seconds: 0,
  device_counts: { total: 0, online: 0, offline: 0 },
  devices: [],
  probe_count_active: 0,
  probe_count_pending: 0,
  probe_count_stale: 0,
  syslog_24h: 0,
  trap_24h: 0,
};

/** An empty but REAL system-health composite, as `computeDashboardHealth` publishes it. */
export const DASHBOARD_HEALTH = {
  generated_at: '2026-01-01T00:00:00Z',
  age_seconds: 0,
  partial: false,
  platform: {
    version: '0.11.471-e2e',
    uptime_seconds: 3600,
    runtime: { goroutines: 42, heap_alloc_mb: 64, heap_sys_mb: 128 },
    db: { reachable: true, size_bytes: 1048576, pool: { open: 2, in_use: 1, idle: 1, max_open: 25, wait_count: 0 } },
    host: { cpu_percent: 5, mem_percent: 20, disk_percent: 30, load1: 0.1 },
  },
  fleet: { total: 0, online: 0, offline: 0 },
  ingestion: { syslog: 0, traps: 0, flows: 0, pings: 0, approx: false },
  collectors: { online: 0, offline: 0, pending: 0, probes: [] },
  alerts: { open_total: 0, open_by_severity: {} },
  data_quality: { stale: [], noisy: [] },
  services: [
    { name: 'API', status: 'up' },
    { name: 'Database', status: 'up' },
  ],
  threat_feeds: { enabled: false },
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
  /**
   * The role `/admin/api/me` reports.
   *
   * The console gates its controls on the caller's role (the server's
   * RequireRole maps), so a spec that checks the gating needs a role other
   * than the default admin.
   */
  me?: MeOverrides;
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
      return fulfill(route, { ...ME, ...(options.me ?? {}) });
    }
    // The console-wide display timezone. The shell hydrates it for EVERY
    // role before the pages render their timestamps, so it has to answer
    // with the settings MAP - the catch-all below answers unknown GETs
    // with [], which carries no `display_timezone` at all.
    if (method === 'GET' && url.pathname === '/admin/api/display-settings') {
      return fulfill(route, DISPLAY_SETTINGS);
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
    // The shell reads this on every page. The catch-all [] is not a snapshot,
    // and the console (correctly) reports a non-snapshot as unavailable, so
    // specs that do not care get an empty but REAL snapshot. A spec's own
    // handler above still wins.
    if (!options.strict && url.pathname === '/admin/api/dashboard/summary') {
      return fulfill(route, DASHBOARD_SUMMARY);
    }
    // Same for the Overview's health composite: [] is not a snapshot.
    if (!options.strict && url.pathname === '/admin/api/dashboard/health') {
      return fulfill(route, DASHBOARD_HEALTH);
    }
    if (options.strict) {
      return fulfill(route, { error: `strict mock: unmocked GET ${url.pathname}` }, 404);
    }
    return fulfill(route, []);
  });
  await page.route('**/api/version', (route) => fulfill(route, { version: '0.11.471-e2e' }));
}
