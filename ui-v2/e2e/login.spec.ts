import { expect, test, type Page, type Request, type Route } from '@playwright/test';
import { installApiMocks } from './mocks';

/*
 * The sign-in page (`/admin/login`), served by e2e/serve.mjs the way the Go
 * binary serves it: the V2 shell under the server's CSP with a fresh nonce,
 * plus the pre-auth CSRF cookie. The auth routes are mocked here.
 */

const LOCKED = 'Account temporarily locked due to too many failed attempts';
const RATE_LIMITED = 'Too many login attempts, please try again later';
const CSRF_REFUSED = 'CSRF token missing or invalid';

function json(route: Route, status: number, body: unknown) {
  return route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
}

const ok = (data: unknown) => ({ success: true, data });
const fail = (error: string) => ({ success: false, error });

interface AuthMocks {
  login?: (request: Request) => [number, unknown];
  totp?: (request: Request) => [number, unknown];
  passkeyConfig?: unknown;
  finish?: [number, unknown];
}

/** Records every auth call, with the CSRF header it carried. */
async function mockAuth(page: Page, mocks: AuthMocks) {
  const calls: Array<{ path: string; csrf: string | undefined; body: unknown }> = [];
  await page.route('**/api/auth/**', async (route) => {
    const request = route.request();
    const path = new URL(request.url()).pathname;
    const body = request.postDataJSON?.() ?? null;
    calls.push({ path, csrf: request.headers()['x-csrf-token'], body });
    if (path === '/api/auth/login' && mocks.login) return json(route, ...mocks.login(request));
    if (path === '/api/auth/totp' && mocks.totp) return json(route, ...mocks.totp(request));
    if (path === '/api/auth/passkey/config') {
      return json(route, 200, ok(mocks.passkeyConfig ?? { enabled: false }));
    }
    if (path === '/api/auth/passkey/login/begin') {
      return json(
        route,
        200,
        ok({ publicKey: { challenge: 'AQIDBA', rpId: '127.0.0.1', userVerification: 'required', timeout: 60000 } }),
      );
    }
    if (path === '/api/auth/passkey/login/finish') {
      return json(route, ...(mocks.finish ?? [200, ok({ message: 'Login successful' })]));
    }
    return json(route, 404, fail(`unmocked ${path}`));
  });
  return calls;
}

/** Collects every CSP violation the page reports, from either source. */
function watchCsp(page: Page) {
  const violations: string[] = [];
  page.on('console', (message) => {
    if (/Content Security Policy/i.test(message.text())) violations.push(message.text());
  });
  page.on('pageerror', (error) => {
    if (/Content Security Policy/i.test(error.message)) violations.push(error.message);
  });
  return violations;
}

async function preauthCookie(page: Page): Promise<string> {
  const cookies = await page.context().cookies();
  return cookies.find((c) => c.name === 'preauth_csrf')?.value ?? '';
}

async function signIn(page: Page, username = 'e2e-admin', password = 'example-password') {
  await page.locator('#username').fill(username);
  await page.locator('#password').fill(password);
  await page.locator('#login-btn').click();
}

/** A fake WebAuthn: credentials.get resolves with a canned assertion, or rejects. */
async function fakeWebAuthn(page: Page, outcome: 'assert' | 'cancel') {
  await page.addInitScript((mode) => {
    const buf = (...bytes: number[]) => new Uint8Array(bytes).buffer;
    const w = window as unknown as { __pkGets: number };
    w.__pkGets = 0;
    Object.defineProperty(navigator.credentials, 'get', {
      configurable: true,
      value: (options: CredentialRequestOptions) => {
        w.__pkGets += 1;
        if (!(options.publicKey?.challenge instanceof ArrayBuffer)) {
          return Promise.reject(new TypeError('challenge was not decoded'));
        }
        if (mode === 'cancel') {
          return Promise.reject(new DOMException('The operation was cancelled.', 'NotAllowedError'));
        }
        return Promise.resolve({
          id: 'cred-1',
          rawId: buf(1, 2, 3),
          type: 'public-key',
          authenticatorAttachment: 'platform',
          getClientExtensionResults: () => ({}),
          response: {
            clientDataJSON: buf(4, 5),
            authenticatorData: buf(6, 7),
            signature: buf(8, 9),
            userHandle: buf(10),
          },
        });
      },
    });
  }, outcome);
}

const PASSKEYS_ON = { enabled: true, rp_id: '127.0.0.1', origins: ['http://127.0.0.1:4173'] };

test.describe('sign-in page', () => {
  test.beforeEach(async ({ page }) => {
    // The console the sign-in lands on.
    await installApiMocks(page);
  });

  test('renders under the server CSP, loads none of the console, and signs in to next', async ({ page }) => {
    const violations = watchCsp(page);
    const scripts: string[] = [];
    const apiCalls: string[] = [];
    page.on('request', (request) => {
      const url = new URL(request.url());
      if (url.pathname.endsWith('.js')) scripts.push(url.pathname);
      if (url.pathname.startsWith('/admin/api/')) apiCalls.push(url.pathname);
    });
    const calls = await mockAuth(page, { login: () => [200, ok({ message: 'Login successful' })] });

    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Fdevices%3Fq%3Dfw%26site%3D2');
    await expect(page.locator('#username')).toBeVisible();
    await expect(page).toHaveTitle('Sign in - Firewall Monitor');
    // #error is there from the start, and empty.
    await expect(page.locator('#error')).toHaveText('');
    // The form a password manager recognises.
    await expect(page.locator('#username')).toHaveAttribute('autocomplete', 'username');
    await expect(page.locator('#password')).toHaveAttribute('autocomplete', 'current-password');
    await expect(page.locator('form#login-form')).toHaveCount(1);
    // With passkeys off there is no passkey button.
    await expect(page.locator('#passkey-btn')).toHaveCount(0);
    await expect(page.getByRole('link', { name: /Back to Dashboard/ })).toHaveAttribute('href', '/');

    // The sign-in page fetched none of the console's code or data: exactly
    // the entry, React, its own chunk and the chunk it shares with the
    // console. No icons, no query library, no App or topology chunk.
    const chunks = [...new Set(scripts.map((s) => /\/static\/v2\/(?:chunks\/)?([^./]+)\./.exec(s)?.[1] ?? s))].sort();
    expect(chunks).toEqual(['LoginApp', 'v2', 'vendor', 'webauthn']);
    expect(apiCalls).toEqual([]);

    const cookie = await preauthCookie(page);
    expect(cookie).toMatch(/^[0-9a-f]{64}$/);
    await signIn(page);
    await page.waitForURL('**/admin/v2/devices?q=fw&site=2');

    const login = calls.find((c) => c.path === '/api/auth/login');
    expect(login?.csrf).toBe(cookie);
    expect(login?.body).toEqual({ username: 'e2e-admin', password: 'example-password' });
    expect(violations).toEqual([]);
  });

  test('a sign-in clears the 2FA offer flag of the previous session', async ({ page }) => {
    await mockAuth(page, { login: () => [200, ok({ message: 'Login successful' })] });
    await page.goto('/admin/login');
    await page.evaluate(() => sessionStorage.setItem('fwmon:mfa-wizard-offered', '1'));
    await signIn(page);
    await page.waitForURL(/\/admin\/v2(\/|$)/);
    expect(await page.evaluate(() => sessionStorage.getItem('fwmon:mfa-wizard-offered'))).toBeNull();
  });

  for (const [label, status, message] of [
    ['lockout', 429, LOCKED],
    ['rate limit', 429, RATE_LIMITED],
    ['CSRF refusal', 403, CSRF_REFUSED],
    ['wrong password', 401, 'Invalid credentials'],
  ] as const) {
    test(`shows the server's ${label} message as-is`, async ({ page }) => {
      await mockAuth(page, { login: () => [status, fail(message)] });
      await page.goto('/admin/login');
      await signIn(page);
      await expect(page.locator('#error')).toHaveText(message);
      await expect(page).toHaveURL(/\/admin\/login$/);
      await expect(page.locator('#login-btn')).toBeEnabled();
    });
  }

  test('a non-JSON answer is a connection error', async ({ page }) => {
    await page.route('**/api/auth/**', (route) =>
      new URL(route.request().url()).pathname === '/api/auth/login'
        ? route.fulfill({ status: 502, contentType: 'text/html', body: '<html>Bad gateway</html>' })
        : json(route, 200, ok({ enabled: false })),
    );
    await page.goto('/admin/login');
    await signIn(page);
    await expect(page.locator('#error')).toHaveText('Connection error. Please try again.');
  });

  test("a 200 that is not the server's JSON (a proxy page) is a connection error, not a sign-in", async ({
    page,
  }) => {
    await page.route('**/api/auth/**', (route) =>
      new URL(route.request().url()).pathname === '/api/auth/login'
        ? route.fulfill({ status: 200, contentType: 'text/html', body: '<html>Captive portal</html>' })
        : json(route, 200, ok({ enabled: false })),
    );
    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Fdevices');
    await signIn(page);
    await expect(page.locator('#error')).toHaveText('Connection error. Please try again.');
    await expect(page).toHaveURL(/\/admin\/login\?next=%2Fadmin%2Fv2%2Fdevices$/);
    await expect(page.locator('#login-btn')).toBeEnabled();
  });

  test("passkey: a 200 finish that is not the server's JSON fails and stays on the page", async ({ page }) => {
    await fakeWebAuthn(page, 'assert');
    const calls = await mockAuth(page, { passkeyConfig: PASSKEYS_ON });
    // Registered after mockAuth, so it answers the finish first.
    await page.route('**/api/auth/passkey/login/finish', (route) =>
      route.fulfill({ status: 200, contentType: 'text/html', body: '<html>Captive portal</html>' }),
    );
    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Ftopology');
    await expect.poll(() => calls.filter((c) => c.path === '/api/auth/passkey/login/begin').length).toBe(1);
    await page.locator('#passkey-btn').click();
    await expect(page.locator('#error')).toHaveText(
      'Passkey sign-in failed. Try again, or sign in with your password.',
    );
    await expect(page).toHaveURL(/\/admin\/login\?next=%2Fadmin%2Fv2%2Ftopology$/);
  });

  test('the TOTP step: code form, server message on a bad code, Start over keeps next, then lands', async ({ page }) => {
    let attempts = 0;
    const calls = await mockAuth(page, {
      login: () => [200, ok({ totp_required: true })],
      totp: () => {
        attempts += 1;
        return attempts === 1 ? [401, fail('Invalid authentication code')] : [200, ok({ message: 'Login successful' })];
      },
    });
    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Falerts');
    await signIn(page);

    const code = page.locator('#totp-code');
    await expect(code).toBeVisible();
    await expect(code).toBeFocused();
    await expect(code).toHaveAttribute('inputmode', 'numeric');
    await expect(code).toHaveAttribute('autocomplete', 'one-time-code');
    await expect(page.locator('#login-form')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Start over' })).toHaveAttribute(
      'href',
      '/admin/login?next=%2Fadmin%2Fv2%2Falerts',
    );

    await code.fill('000000');
    await page.locator('#totp-btn').click();
    await expect(page.locator('#error')).toHaveText('Invalid authentication code');
    await expect(code).toHaveValue('');
    await expect(code).toBeFocused();

    await code.fill(' 123456 ');
    await page.locator('#totp-btn').click();
    await page.waitForURL('**/admin/v2/alerts');
    const totp = calls.filter((c) => c.path === '/api/auth/totp');
    expect(totp.at(-1)?.body).toEqual({ code: '123456' });
    expect(totp.at(-1)?.csrf).toBe(await preauthCookie(page));
  });

  test('next pointing off the console lands on /admin/v2', async ({ page }) => {
    await mockAuth(page, { login: () => [200, ok({ message: 'Login successful' })] });
    await page.goto('/admin/login?next=%2F%2Fexample.com%2Fadmin%2Fv2');
    await signIn(page);
    await page.waitForURL((url) => url.origin === 'http://127.0.0.1:4173' && url.pathname.startsWith('/admin/v2'));
    expect(new URL(page.url()).pathname).toMatch(/^\/admin\/v2(\/|$)/);
  });

  test('an old #alert/<id> link survives the sign-in', async ({ page }) => {
    await mockAuth(page, { login: () => [200, ok({ message: 'Login successful' })] });
    await page.goto('/admin/login?next=%2Fadmin%2Fv2#alert/42');
    await expect(page).toHaveURL(/\/admin\/login\?next=%2Fadmin%2Fv2%2Falerts%3Falert%3D42$/);
    await signIn(page);
    await page.waitForURL('**/admin/v2/alerts?alert=42');
  });

  test('passkey sign-in: button behind the config gate, assertion posted, lands on next', async ({ page }) => {
    const violations = watchCsp(page);
    await fakeWebAuthn(page, 'assert');
    const calls = await mockAuth(page, { passkeyConfig: PASSKEYS_ON });
    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Ftopology');

    const button = page.locator('#passkey-btn');
    await expect(button).toBeVisible();
    // The options are fetched before the click.
    await expect.poll(() => calls.filter((c) => c.path === '/api/auth/passkey/login/begin').length).toBe(1);
    await button.click();
    await page.waitForURL('**/admin/v2/topology');

    const finish = calls.find((c) => c.path === '/api/auth/passkey/login/finish');
    expect(finish?.body).toMatchObject({
      id: 'cred-1',
      rawId: 'AQID',
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response: { clientDataJSON: 'BAU', authenticatorData: 'Bgc', signature: 'CAk', userHandle: 'Cg' },
    });
    expect(violations).toEqual([]);
  });

  test('passkey: a dismissed prompt stays silent and the button comes back', async ({ page }) => {
    await fakeWebAuthn(page, 'cancel');
    const calls = await mockAuth(page, { passkeyConfig: PASSKEYS_ON });
    await page.goto('/admin/login');
    const button = page.locator('#passkey-btn');
    await expect.poll(() => calls.filter((c) => c.path === '/api/auth/passkey/login/begin').length).toBe(1);
    await button.click();
    await expect(button).toHaveText('Sign in with a passkey');
    await expect(button).toBeEnabled();
    await expect(page.locator('#error')).toHaveText('');
    expect(await page.evaluate(() => (window as unknown as { __pkGets: number }).__pkGets)).toBe(1);
    // Fresh options are fetched for the next click.
    await expect.poll(() => calls.filter((c) => c.path === '/api/auth/passkey/login/begin').length).toBe(2);
    expect(calls.some((c) => c.path === '/api/auth/passkey/login/finish')).toBe(false);
  });

  test('passkey: a refused assertion shows one generic message', async ({ page }) => {
    await fakeWebAuthn(page, 'assert');
    await mockAuth(page, {
      passkeyConfig: PASSKEYS_ON,
      finish: [401, fail('Passkey sign-in failed: credential 7 belongs to a disabled account')],
    });
    await page.goto('/admin/login');
    await page.locator('#passkey-btn').click();
    await expect(page.locator('#error')).toHaveText(
      'Passkey sign-in failed. Try again, or sign in with your password.',
    );
  });

  test('passkey button stays hidden when this origin is not listed', async ({ page }) => {
    await fakeWebAuthn(page, 'assert');
    const calls = await mockAuth(page, {
      passkeyConfig: { enabled: true, rp_id: 'example.com', origins: ['https://fwmon.example.com'] },
    });
    await page.goto('/admin/login');
    await expect.poll(() => calls.some((c) => c.path === '/api/auth/passkey/config')).toBe(true);
    await expect(page.locator('#username')).toBeVisible();
    await expect(page.locator('#passkey-btn')).toHaveCount(0);
    expect(calls.some((c) => c.path === '/api/auth/passkey/login/begin')).toBe(false);
  });

  test('new-passkey notices: names as text, Review goes to Profile, Continue to next', async ({ page }) => {
    await mockAuth(page, {
      login: () => [
        200,
        ok({
          message: 'Login successful',
          passkey_notices: [
            { name: '<b>Laptop</b>', created_at: '2026-12-01T10:00:00Z' },
            { name: 'Phone', created_at: '2026-12-02T10:00:00Z' },
          ],
        }),
      ],
    });
    await page.goto('/admin/login?next=%2Fadmin%2Fv2%2Fflows');
    await signIn(page);

    const notice = page.locator('#passkey-notice');
    await expect(notice).toBeVisible();
    await expect(notice.getByText('<b>Laptop</b>', { exact: false })).toBeVisible();
    await expect(notice.locator('b')).toHaveCount(0);
    await expect(page.locator('#login-form')).toHaveCount(0);
    await expect(page.locator('#error')).toHaveCount(0);
    await expect(page.getByRole('link', { name: 'Review passkeys' })).toHaveAttribute(
      'href',
      '/admin/v2/configuration/system?tab=profile',
    );
    const cont = page.getByRole('link', { name: 'Continue' });
    await expect(cont).toHaveAttribute('href', '/admin/v2/flows');
    await expect(cont).toBeFocused();
    await cont.click();
    await page.waitForURL('**/admin/v2/flows');
  });
});

test('a lost session in the console returns to the sign-in page with next', async ({ page }) => {
  await page.route('**/admin/api/**', (route) => json(route, 401, { error: 'Authentication required' }));
  await page.route('**/api/version', (route) => json(route, 200, ok({ version: 'e2e' })));
  await page.route('**/api/auth/passkey/config', (route) => json(route, 200, ok({ enabled: false })));
  await page.goto('/admin/v2/devices?site=3');
  await expect(page).toHaveURL(/\/admin\/login\?next=/);
  const next = new URL(page.url()).searchParams.get('next');
  expect(next).toBe('/admin/v2/devices?site=3');
  await expect(page.locator('#username')).toBeVisible();
});
