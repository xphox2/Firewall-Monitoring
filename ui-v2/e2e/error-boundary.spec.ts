import { expect, test, type Request } from '@playwright/test';
import { installApiMocks } from './mocks';

/*
 * A render crash inside the router reaches the console's own error boundary.
 *
 * A data router (createBrowserRouter) wraps its first route in an error
 * boundary of its own, which shows react-router's bare "Unexpected
 * Application Error!" page. That boundary sat between every page and the
 * console's ErrorBoundary, so a crash lost the server-side report
 * (`POST /api/client-error`), the reload-once recovery for a stale chunk and
 * the console's own screen. The route's errorElement now rethrows, and this
 * spec holds that in place.
 *
 * The crash is forced through the API, not a test-only hook in the bundle:
 * a health snapshot whose `services` is not a list makes the Overview's
 * services tile throw while rendering (`services.map is not a function`).
 */
test('a page that throws while rendering shows the console error screen and reports it', async ({ page }) => {
  const reports: Request[] = [];
  await page.route('**/api/client-error', (route) => {
    reports.push(route.request());
    return route.fulfill({ status: 204, body: '' });
  });
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === '/admin/api/dashboard/health',
      body: {
        generated_at: '2026-01-01T00:00:00Z',
        age_seconds: 0,
        partial: false,
        fleet: { total: 0, online: 0, offline: 0 },
        services: 'not-a-list',
      },
    },
  ]);

  await page.goto('/admin/v2/overview');

  await expect(page.getByText('This workspace failed to render')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Reload console' })).toBeVisible();
  await expect(page.getByText('Unexpected Application Error')).toHaveCount(0);

  await expect.poll(() => reports.length).toBeGreaterThan(0);
  const body = reports.map((r) => r.postData() ?? '').join('\n');
  expect(body).toContain('render: ');
  expect(body).toContain('is not a function');
});
