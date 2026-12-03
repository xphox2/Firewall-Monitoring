import { expect, test, type Request } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow } from './helpers';

// "Test connection" in the collector drawers: the server dials the
// collector's listen address. It refuses private addresses with a 400, and
// the drawer shows that refusal as the server worded it.

const PROBE = {
  id: 5,
  name: 'edge-probe',
  status: 'online',
  approval_status: 'approved',
  last_seen: '2026-10-04T07:00:00Z',
  listen_address: '203.0.113.20',
  listen_port: 9443,
};

function mocks(tests: unknown[], answer: ApiHandler['onRequest'], refusal?: string): ApiHandler[] {
  return [
    { match: (url) => url.pathname === '/admin/api/probes', method: 'GET', body: [PROBE] },
    { match: (url) => url.pathname === '/admin/api/probes/stats/global', method: 'GET', body: {} },
    { match: (url) => url.pathname === '/admin/api/sites', method: 'GET', body: [] },
    refusal
      ? {
          // The server's own error envelope: `{ success: false, error }`.
          match: (url) => url.pathname === '/admin/api/probes/test',
          method: 'POST',
          raw: (request: Request) => {
            tests.push(request.postDataJSON());
            return {
              status: 400,
              contentType: 'application/json',
              body: JSON.stringify({ success: false, error: refusal }),
            };
          },
        }
      : {
          match: (url) => url.pathname === '/admin/api/probes/test',
          method: 'POST',
          onRequest: async (request: Request) => {
            tests.push(request.postDataJSON());
            return answer ? answer(request) : undefined;
          },
        },
  ];
}

test('the edit drawer tests the registered address and shows a reached collector', async ({ page }) => {
  const tests: unknown[] = [];
  await installApiMocks(page, mocks(tests, () => ({ success: true, message: 'Connected successfully', online: true })));
  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Edit collector edge-probe' }).click();
  const section = page.getByTestId('probe-connection-test');
  await section.getByRole('button', { name: 'Test connection' }).click();
  await expect.poll(() => tests).toEqual([{ listen_address: '203.0.113.20', listen_port: 9443 }]);
  await expect(section.getByTestId('probe-test-outcome')).toContainText('Reachable');
});

test('a private address is refused by the server and the drawer says so plainly', async ({ page }) => {
  const tests: unknown[] = [];
  await installApiMocks(
    page,
    mocks(tests, undefined, 'Invalid or disallowed listen address'),
  );
  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  const section = page.getByTestId('probe-connection-test');
  await section.getByPlaceholder('203.0.113.10').fill('192.0.2.50');
  await section.getByRole('button', { name: 'Test connection' }).click();
  const outcome = section.getByTestId('probe-test-outcome');
  await expect(outcome).toContainText('Invalid or disallowed listen address');
  await expect(outcome).toContainText(/private/);
  expect(tests).toEqual([{ listen_address: '192.0.2.50', listen_port: 9443 }]);
});

test('a viewer cannot run the test', async ({ page }) => {
  const tests: unknown[] = [];
  await installApiMocks(page, mocks(tests, () => ({})), { me: { role: 'viewer' } });
  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await expect(page.getByTestId('probe-connection-test').getByRole('button', { name: 'Test connection' })).toBeDisabled();
});

test('an answer that arrives after the address was edited is not shown as the new address\'s', async ({ page }) => {
  const tests: unknown[] = [];
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  let answered = false;
  await installApiMocks(
    page,
    mocks(tests, async () => {
      await held;
      answered = true;
      return { success: true, message: 'Connected successfully', online: true };
    }),
  );
  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Edit collector edge-probe' }).click();
  const section = page.getByTestId('probe-connection-test');
  await section.getByRole('button', { name: 'Test connection' }).click();
  await expect.poll(() => tests.length).toBe(1);
  await expect(section.getByRole('button', { name: 'Testing…' })).toBeVisible();

  // The operator edits the address while the old test is still in flight.
  await section.getByPlaceholder('203.0.113.10').fill('198.51.100.7');
  await expect(section.getByRole('button', { name: 'Test connection' })).toBeEnabled();
  release();
  await expect.poll(() => answered).toBe(true);
  // Give the dropped answer time to (wrongly) render before asserting it did not.
  await page.waitForTimeout(300);
  await expect(section.getByTestId('probe-test-outcome')).toHaveCount(0);
});
