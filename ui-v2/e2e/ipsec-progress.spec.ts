import { readFileSync } from 'node:fs';
import { expect, test, type Page, type Request } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';

// The V2 IPSec tab used to answer Preflight / Deploy / Recheck / Rollback with a
// toast and nothing else: the preflight result was never read, a deploy was
// never polled (so it sat at "deploying" until somebody opened the legacy
// console), and the rollback polled silently. These specs pin the progress
// panel that replaced the toasts, frame by frame, against the shapes the
// server sends — including the frames a reader only sees when SOMEBODY ELSE
// (the background advancer, another tab) won the transition.
//
// The panel polls every 3 s. The page clock is installed so each step can be
// fast-forwarded instead of waited for.

const LONG_A = 'FW-HQ-PRIMARY-CLUSTER-NODE-WITH-A-VERY-LONG-HOSTNAME-THAT-MUST-WRAP-01';
const LONG_B = 'OPNSENSE-BRANCH-OFFICE-WAREHOUSE-EDGE-ROUTER-WITH-LONG-NAME-02';

const DEVICES = [
  { id: 1, name: LONG_A, vendor: 'fortigate', uuid: '11111111-1111-1111-1111-111111111111', status: 'up' },
  { id: 2, name: LONG_B, vendor: 'opnsense', uuid: '22222222-2222-2222-2222-222222222222', status: 'up' },
];

function tunnel(status: string) {
  return {
    id: 7,
    name: 'fwm-e2e',
    status,
    a_device_id: 1,
    b_device_id: 2,
    a_vendor: 'fortigate',
    b_vendor: 'opnsense',
    editable: status === 'draft' || status === 'rolled_back',
    deletable: status === 'draft' || status === 'rolled_back',
  };
}

const GOOD_APPLY = {
  op: 'apply',
  applied: true,
  verified: true,
  aborted: false,
  conflict: false,
  collisions: [],
  steps_ok: 6,
  steps_total: 6,
  steps: [],
};
const FAILED_APPLY = {
  op: 'apply',
  applied: false,
  verified: false,
  aborted: false,
  conflict: false,
  collisions: null,
  steps_ok: 2,
  steps_total: 6,
  steps: [{ op: 'apply', path: '/api/ipsec/connections/addGateway', status: 400, ok: false, note: 'gateway is invalid' }],
  error: 'apply failed',
};

// The REAL server frames, recorded by TestIPSecFramesGolden
// (internal/api/handlers/ipsec_frames_golden_test.go): the scenarios below that
// replay a deploy or a rollback use what the server actually sends. Loaded with
// readFileSync — this package is ESM and Playwright's loader has no JSON import.
// The golden tunnel is `fwm-t7` (id 7), its devices 1 and 2.
const golden = JSON.parse(
  readFileSync(new URL('../src/lib/__fixtures__/ipsec-frames.golden.json', import.meta.url), 'utf8'),
) as Record<string, Record<string, unknown>>;

const DEPLOY_GET = (url: URL) => url.pathname === '/admin/api/ipsec/tunnels/7/deploy';
const PREFLIGHT_GET = (url: URL) => url.pathname === '/admin/api/ipsec/tunnels/7/preflight';

/** Serve `frames` one per GET, repeating the last one. */
function sequence(frames: unknown[]) {
  let i = 0;
  return () => {
    const frame = frames[Math.min(i, frames.length - 1)];
    i += 1;
    return frame;
  };
}

interface Counter {
  gets: number;
  posts: Record<string, number>;
}

async function setup(
  page: Page,
  status: string,
  handlers: ApiHandler[],
  list: () => unknown[] = () => [tunnel(status)],
): Promise<{ counter: Counter; errors: string[] }> {
  const errors: string[] = [];
  page.on('pageerror', (error) => errors.push(error.message));
  const counter: Counter = { gets: 0, posts: {} };
  page.on('request', (req: Request) => {
    const url = new URL(req.url());
    if (!url.pathname.startsWith('/admin/api/ipsec/tunnels/7/')) return;
    if (req.method() === 'GET' && (url.pathname.endsWith('/deploy') || url.pathname.endsWith('/preflight'))) {
      counter.gets += 1;
    }
    if (req.method() === 'POST') {
      const op = url.pathname.replace('/admin/api/ipsec/tunnels/7/', '');
      counter.posts[op] = (counter.posts[op] ?? 0) + 1;
    }
  });
  await page.clock.install();
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices', body: DEVICES },
    { match: (url) => url.pathname === '/admin/api/ipsec/tunnels', method: 'GET', onRequest: () => list() },
    ...handlers,
  ]);
  await page.goto('/admin/v2/topology?tab=ipsec');
  await expect(page.getByRole('button', { name: 'Preflight' })).toBeVisible();
  return { counter, errors };
}

/** Let one poll interval pass. */
async function tick(page: Page, times = 1) {
  for (let i = 0; i < times; i += 1) {
    await page.clock.fastForward(3_100);
  }
}

function panel(page: Page) {
  return page.getByTestId('ipsec-op-panel');
}

async function expectNoCrash(page: Page, errors: string[]) {
  await expect(page.getByText('This workspace failed to render')).toHaveCount(0);
  expect(errors).toEqual([]);
}

test.describe.configure({ timeout: 60_000 });

test('1 · preflight: pending then a report with an advisory and a failed check', async ({ page }) => {
  const { errors } = await setup(page, 'draft', [
    {
      match: PREFLIGHT_GET,
      method: 'GET',
      onRequest: sequence([
        { tunnel_id: 7, ends: [{ end: 0, device_id: 1, status: 'pending', report: null }, { end: 1, device_id: 2, status: 'dispatched', report: null }] },
        {
          tunnel_id: 7,
          ends: [
            {
              end: 0,
              device_id: 1,
              status: 'succeeded',
              report: {
                reachable: true,
                auth_ok: true,
                os_version: 'v7.4.3',
                conflict: false,
                indeterminate: false,
                checks: [
                  { check: 'phase1 name free', status_code: 404, ok: true },
                  { check: 'route lookup', status_code: 500, ok: false, note: 'monitor endpoint failed' },
                ],
              },
              advisories: [{ title: 'A static route outranks the tunnel', detail: '10.0.0.0/8 via wan1', remedy: 'Lower its priority' }],
            },
            { end: 1, device_id: 2, status: 'succeeded', report: { reachable: true, auth_ok: true, checks: [] }, advisories: null },
          ],
        },
      ]),
    },
  ]);

  await page.getByRole('button', { name: 'Preflight' }).click();
  await expect(page.getByRole('dialog').getByText('Deploy preflight: fwm-e2e')).toBeVisible();
  await expect(panel(page).getByText('Waiting for the collector to run this check…').first()).toBeVisible();
  await tick(page);
  await expect(panel(page).getByText('Preflight finished with problems — read each end below')).toBeVisible();
  const endA = panel(page).getByTestId('ipsec-op-end-0');
  await expect(endA.getByText('reachable')).toBeVisible();
  await expect(endA.getByText('auth ok')).toBeVisible();
  await expect(endA.getByText('no collision')).toBeVisible();
  await expect(endA.getByText('version: v7.4.3')).toBeVisible();
  await expect(endA.getByText(/✗ route lookup \(HTTP 500\) — monitor endpoint failed/)).toBeVisible();
  await expect(endA.getByText(/this does not block the deploy/)).toBeVisible();
  await expect(endA.getByText('A static route outranks the tunnel')).toBeVisible();
  await expect(endA.getByText(LONG_A)).toBeVisible();
  await expectNoCrash(page, errors);
});

test('2 · preflight: every end "none" stops at once with "not recorded"', async ({ page }) => {
  const { counter, errors } = await setup(page, 'draft', [
    {
      match: PREFLIGHT_GET,
      method: 'GET',
      body: { tunnel_id: 7, ends: [{ end: 0, device_id: 1, status: 'none', report: null }, { end: 1, device_id: 2, status: 'none', report: null }] },
    },
  ]);
  await page.getByRole('button', { name: 'Preflight' }).click();
  await expect(panel(page).getByText('The preflight was not recorded — run it again')).toBeVisible();
  const after = counter.gets;
  await tick(page, 3);
  expect(counter.gets).toBe(after);
  await expectNoCrash(page, errors);
});

test('3 · deploy: deploying → verifying SA → up, then the poll stops; one POST per click', async ({ page }) => {
  const { counter, errors } = await setup(page, 'draft', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      // The server's own frames: pending → degraded (SA probes in flight) →
      // the SA transition frame (no apply report) → the settled up frame.
      onRequest: sequence([golden.deploy_pending, golden.deploy_sa_pending, golden.deploy_up_transition, golden.deploy_up]),
    },
  ]);

  await page.getByRole('button', { name: 'Deploy', exact: true }).click();
  await page.getByRole('button', { name: 'Deploy tunnel' }).click();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Deploying…' })).toBeVisible();
  await tick(page);
  await expect(panel(page).getByRole('status').filter({ hasText: 'Verifying SA liveness…' })).toBeVisible();
  await expect(panel(page).getByTestId('ipsec-op-end-0').getByText('applied')).toBeVisible();
  await tick(page);
  await expect(panel(page).getByText(/Tunnel up/)).toBeVisible();
  // The apply report survives the SA frame, which carries none.
  await expect(panel(page).getByTestId('ipsec-op-end-1').getByText('verified')).toBeVisible();
  await expect(panel(page).getByTestId('ipsec-op-end-1').getByText('SA up')).toBeVisible();
  const settled = counter.gets;
  await tick(page, 3);
  expect(counter.gets).toBe(settled);
  expect(counter.posts['deploy']).toBe(1);
  await expectNoCrash(page, errors);
});

// 4a: the real server frames of an automatic rollback after a collision —
// rolling_back (auto, apply_ends, collision evidence), then the cleared
// rolled_back frame.
test('4a · deploy failure through the real automatic-rollback frames', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  const { errors } = await setup(page, 'draft', [
    { match: DEPLOY_GET, method: 'GET', onRequest: sequence([golden.auto_rollback_collision, golden.cleared_rolled_back]) },
  ]);
  await page.getByRole('button', { name: 'Deploy', exact: true }).click();
  await page.getByRole('button', { name: 'Deploy tunnel' }).click();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Rolling back automatically…' })).toBeVisible();
  await expect(panel(page).getByTestId('ipsec-op-collision-evidence')).toContainText('phase1-interface/fwm-t7');
  await tick(page, 2);
  await expect(panel(page).getByText('Deploy failed — automatically rolled back')).toBeVisible();
  await expect(panel(page).getByText('automatic rollback', { exact: true })).toBeVisible();
  const reason = panel(page).getByTestId('ipsec-op-reason');
  // The apply failure from apply_ends, and the server's own terminal note.
  await expect(reason).toContainText('one or more objects already exist on the device');
  await expect(reason).toContainText('rolled back — verify failed');
  await expect(panel(page).getByTestId('ipsec-op-end-0').getByText('removed')).toBeVisible();
  await panel(page).getByRole('button', { name: 'Copy' }).click();
  await expect(page.getByText('Reason copied')).toBeVisible();
  const copied = await page.evaluate(() => navigator.clipboard.readText());
  expect(copied).toContain('one or more objects already exist');
  await expectNoCrash(page, errors);
});

for (const variant of [
  {
    // The transition frame (classify `ends` WITH the rollback context) is only
    // served when the poll itself makes the transition, so the golden set —
    // recorded with the advancer winning — has no copy of it; this one stays
    // hand-written in the server's shape.
    name: '4c · deploy failure: the transition frame carrying ends, then the automatic rollback',
    frames: [
      {
        tunnel_id: 7,
        status: 'rolling_back',
        note: 'automatic rollback: a deploy end failed — reversing the tunnel',
        conflict: false,
        collisions: [],
        sa_pending: false,
        op: 'rollback',
        auto: true,
        ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }, { end: 1, device_id: 2, status: 'succeeded', report: FAILED_APPLY }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'pending', skipped: false }, { end: 1, device_id: 2, status: 'pending', skipped: false }],
      },
      {
        tunnel_id: 7,
        status: 'rolling_back',
        op: 'rollback',
        auto: true,
        note: '',
        apply_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }, { end: 1, device_id: 2, status: 'succeeded', report: FAILED_APPLY }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'dispatched', skipped: false }, { end: 1, device_id: 2, status: 'pending', skipped: false }],
      },
      { tunnel_id: 7, status: 'rolled_back', ends: [], note: 'rolled back — apply failed [apply /api/ipsec/connections/addGateway — gateway is invalid]' },
    ],
  },
  {
    // The background advancer won deploying → rolling_back: this reader never
    // sees the frame that carried the failed apply in `ends`.
    name: '4b · deploy failure seen only through apply_ends (the advancer won)',
    frames: [
      {
        tunnel_id: 7,
        status: 'rolling_back',
        op: 'rollback',
        auto: true,
        note: 'automatic rollback: a deploy end failed — reversing the tunnel',
        apply_ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }, { end: 1, device_id: 2, status: 'succeeded', report: FAILED_APPLY }],
        rollback_ends: [{ end: 0, device_id: 1, status: 'pending', skipped: false }, { end: 1, device_id: 2, status: 'pending', skipped: false }],
      },
      { tunnel_id: 7, status: 'rolled_back', ends: [], note: 'rolled back' },
    ],
  },
]) {
  test(variant.name, async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const { errors } = await setup(page, 'draft', [{ match: DEPLOY_GET, method: 'GET', onRequest: sequence(variant.frames) }]);
    await page.getByRole('button', { name: 'Deploy', exact: true }).click();
    await page.getByRole('button', { name: 'Deploy tunnel' }).click();
    await expect(panel(page).getByRole('status').filter({ hasText: 'Rolling back automatically…' })).toBeVisible();
    await tick(page, variant.frames.length);
    await expect(panel(page).getByText('Deploy failed — automatically rolled back')).toBeVisible();
    await expect(panel(page).getByText('automatic rollback', { exact: true })).toBeVisible();
    const reason = panel(page).getByTestId('ipsec-op-reason');
    await expect(reason).toContainText('End B · apply /api/ipsec/connections/addGateway (HTTP 400) — gateway is invalid');
    // The cleared frame has no rollback report: rolled_back proves each end was removed.
    await expect(panel(page).getByTestId('ipsec-op-end-0').getByText('removed')).toBeVisible();
    await panel(page).getByRole('button', { name: 'Copy' }).click();
    await expect(page.getByText('Reason copied')).toBeVisible();
    const copied = await page.evaluate(() => navigator.clipboard.readText());
    expect(copied).toContain('addGateway');
    await expectNoCrash(page, errors);
  });
}

test('5 · operator rollback → rollback_failed, then Reset from the panel', async ({ page }) => {
  const { counter, errors } = await setup(page, 'up', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      onRequest: sequence([
        { tunnel_id: 7, status: 'rolling_back', op: 'rollback', auto: false, note: '', rollback_ends: [{ end: 0, device_id: 1, status: 'pending', skipped: false }, { end: 1, device_id: 2, status: 'pending', skipped: false }] },
        {
          tunnel_id: 7,
          status: 'rollback_failed',
          op: 'rollback',
          auto: false,
          note: 'end B: the remove did not complete — verify the device',
          conflict: false,
          collisions: [],
          sa_pending: false,
          ends: [{ end: 0, device_id: 1, status: 'succeeded', report: GOOD_APPLY }, { end: 1, device_id: 2, status: 'succeeded', report: GOOD_APPLY }],
          rollback_ends: [
            { end: 0, device_id: 1, status: 'succeeded', report: { op: 'remove', applied: true, steps: [] }, skipped: false },
            { end: 1, device_id: 2, status: 'succeeded', report: { op: 'remove', applied: false, error: 'delete refused', steps: null }, skipped: false, fail_reason: 'the device refused the delete' },
          ],
        },
      ]),
    },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/tunnels/7/deploy/reset',
      method: 'POST',
      body: { tunnel_id: 7, status: 'draft', warning: 'the device may still hold objects — clean them by hand' },
    },
  ]);
  await page.getByRole('button', { name: 'Rollback' }).click();
  await page.getByRole('button', { name: 'Roll back tunnel' }).click();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Rolling back…' })).toBeVisible();
  await tick(page);
  await expect(panel(page).getByText('Rollback did not complete — the device may still hold objects')).toBeVisible();
  await expect(panel(page).getByText('automatic rollback', { exact: true })).toHaveCount(0);
  await expect(panel(page).getByTestId('ipsec-op-end-1').getByText('the device refused the delete')).toBeVisible();
  // An operator rollback's kept record still lists the ORIGINAL applies; they
  // are not the rollback's outcome and are not shown as such.
  await expect(panel(page).getByTestId('ipsec-op-end-0').getByText('verified')).toHaveCount(0);
  await panel(page).getByRole('button', { name: 'Reset…' }).click();
  await page.getByRole('button', { name: 'Reset tunnel' }).click();
  await expect(page.getByText('Tunnel reset to draft: fwm-e2e')).toBeVisible();
  expect(counter.posts['deploy/reset']).toBe(1);
  expect(counter.posts['rollback']).toBe(1);
  await expect(panel(page)).toHaveCount(0);
  await expectNoCrash(page, errors);
});

test('6 · a refused deploy POST shows the error in the panel and never polls', async ({ page }) => {
  const { counter, errors } = await setup(page, 'draft', [
    {
      match: DEPLOY_GET,
      method: 'POST',
      raw: { status: 409, contentType: 'application/json', body: JSON.stringify({ success: false, error: 'tunnel has blocking validation findings' }) },
    },
  ]);
  await page.getByRole('button', { name: 'Deploy', exact: true }).click();
  await page.getByRole('button', { name: 'Deploy tunnel' }).click();
  await expect(panel(page).getByText('The deploy could not be started')).toBeVisible();
  await expect(panel(page).getByText('tunnel has blocking validation findings')).toBeVisible();
  await tick(page, 2);
  expect(counter.gets).toBe(0);
  await expectNoCrash(page, errors);
});

test('7 · View progress on a deploying row polls without a POST', async ({ page }) => {
  const { counter, errors } = await setup(page, 'deploying', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      body: { tunnel_id: 7, status: 'deploying', note: '', conflict: false, collisions: [], sa_pending: false, ends: [{ end: 0, device_id: 1, status: 'dispatched' }, { end: 1, device_id: 2, status: 'pending' }] },
    },
  ]);
  // A deploy record exists: Deploy is offered disabled, with the reason.
  await expect(page.getByRole('button', { name: 'Deploy', exact: true })).toBeDisabled();
  await page.getByRole('button', { name: 'View progress' }).click();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Deploying…' })).toBeVisible();
  await tick(page);
  await expect.poll(() => counter.gets).toBeGreaterThanOrEqual(2);
  expect(counter.posts).toEqual({});
  await expectNoCrash(page, errors);
});

test('8 · closing the panel mid-poll stops the reads', async ({ page }) => {
  const { counter, errors } = await setup(page, 'deploying', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      body: { tunnel_id: 7, status: 'deploying', note: '', conflict: false, collisions: [], sa_pending: false, ends: [{ end: 0, device_id: 1, status: 'pending' }] },
    },
  ]);
  await page.getByRole('button', { name: 'View progress' }).click();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Deploying…' })).toBeVisible();
  await page.getByRole('button', { name: 'Close drawer' }).click();
  await expect(panel(page)).toHaveCount(0);
  const closed = counter.gets;
  await tick(page, 3);
  expect(counter.gets).toBe(closed);
  await expectNoCrash(page, errors);
});

test('9 · null lists everywhere do not crash the panel', async ({ page }) => {
  const { errors } = await setup(page, 'draft', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      onRequest: sequence([
        { tunnel_id: 7, status: 'deploying', note: '', conflict: false, collisions: null, sa_pending: false, ends: null, apply_ends: null, rollback_ends: null },
        { tunnel_id: 7, status: 'error', note: 'deploy aborted before any write', conflict: true, collisions: null, sa_pending: false, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { op: 'apply', applied: false, aborted: true, steps: null, collisions: null } }] },
      ]),
    },
    {
      match: PREFLIGHT_GET,
      method: 'GET',
      body: { tunnel_id: 7, ends: [{ end: 0, device_id: 1, status: 'succeeded', report: { reachable: true, auth_ok: true, checks: null }, advisories: null }, { end: 1, device_id: 2, status: 'failed', report: null, raw_result: 'collector timeout' }] },
    },
  ]);
  await page.getByRole('button', { name: 'Preflight' }).click();
  await expect(panel(page).getByText('collector timeout')).toBeVisible();
  await page.getByRole('button', { name: 'Close drawer' }).click();
  await page.getByRole('button', { name: 'Deploy', exact: true }).click();
  await page.getByRole('button', { name: 'Deploy tunnel' }).click();
  await tick(page);
  await expect(panel(page).getByText('Deploy failed', { exact: true })).toBeVisible();
  await expect(panel(page).getByText('aborted', { exact: true })).toBeVisible();
  await expectNoCrash(page, errors);
});

test('10 · geometry: neither the panel nor the action row scrolls sideways', async ({ page }) => {
  const { errors } = await setup(page, 'deploying', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      body: {
        tunnel_id: 7,
        status: 'deploying',
        note: '',
        conflict: true,
        collisions: ['/api/ipsec/connections/fwm-e2e-a-very-long-object-name-that-does-not-break-on-its-own'],
        sa_pending: false,
        ends: [
          { end: 0, device_id: 1, status: 'succeeded', report: { ...FAILED_APPLY, steps: [{ op: 'apply', path: '/api/ipsec/connections/addGatewayWithAnExtremelyLongPathSegmentThatWouldOverflow', status: 400, ok: false, note: 'x' }] } },
          { end: 1, device_id: 2, status: 'pending' },
        ],
      },
    },
  ]);
  // The page itself: nine row actions must wrap on a phone.
  const pageOverflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  expect(pageOverflow).toBeLessThanOrEqual(0);
  await page.getByRole('button', { name: 'View progress' }).click();
  await expect(panel(page).getByTestId('ipsec-op-end-0').getByText(LONG_A)).toBeVisible();
  await expect(panel(page).getByTestId('ipsec-op-end-1').getByText(LONG_B)).toBeVisible();
  const overflow = await page.getByTestId('slide-over-drawer').evaluate((el) => {
    const body = el.querySelector('.overflow-y-auto') as HTMLElement | null;
    return body ? body.scrollWidth - body.clientWidth : -1;
  });
  expect(overflow).toBeLessThanOrEqual(0);
  await expectNoCrash(page, errors);
});

for (const variant of [
  {
    // The advancer wrote deploying → error before this panel's first read; the
    // reason comes from last_error on the re-poll, not from a transition frame.
    name: '12a · the background writer won: the first read is already error',
    status: 'draft',
    start: async (page: Page) => {
      await page.getByRole('button', { name: 'Deploy', exact: true }).click();
      await page.getByRole('button', { name: 'Deploy tunnel' }).click();
    },
    frame: golden.deploy_lost_result,
    title: 'Deploy failed',
    expectText: 'no longer available',
  },
  {
    name: '12b · the background writer won: the first read is already rollback_failed',
    status: 'up',
    start: async (page: Page) => {
      await page.getByRole('button', { name: 'Rollback' }).click();
      await page.getByRole('button', { name: 'Roll back tunnel' }).click();
    },
    frame: golden.rollback_failed_kept,
    title: 'Rollback did not complete — the device may still hold objects',
    expectText: 'object in use',
  },
]) {
  test(variant.name, async ({ page }) => {
    const { errors } = await setup(page, variant.status, [{ match: DEPLOY_GET, method: 'GET', body: variant.frame }]);
    await variant.start(page);
    await expect(panel(page).getByText(variant.title, { exact: true })).toBeVisible();
    await expect(panel(page).getByTestId('ipsec-op-reason')).toContainText(variant.expectText);
    await expect(panel(page).getByRole('button', { name: 'Rollback' })).toBeVisible();
    await expect(panel(page).getByRole('button', { name: 'Reset…' })).toBeVisible();
    await expect(panel(page).getByText('Object collision — nothing was written')).toHaveCount(0);
    if (variant.frame.status === 'rollback_failed') {
      await expect(panel(page).getByTestId('ipsec-op-end-0').getByText('object in use')).toBeVisible();
    } else {
      // Golden: end A applied, end B's apply result was pruned.
      await expect(panel(page).getByTestId('ipsec-op-end-1').getByText(/pruned/)).toBeVisible();
    }
    await expectNoCrash(page, errors);
  });
}

test('13 · View progress on an operator rollback reads "Rollback complete"', async ({ page }) => {
  const { errors } = await setup(page, 'rolling_back', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      // The server's own frames: an operator rollback in flight (auto false),
      // then the cleared rolled_back frame (no auto, no op).
      onRequest: sequence([golden.operator_rolling_back, golden.cleared_rolled_back]),
    },
  ]);
  await page.getByRole('button', { name: 'View progress' }).click();
  await expect(page.getByRole('dialog').getByText('Roll back tunnel: fwm-e2e')).toBeVisible();
  await tick(page);
  await expect(panel(page).getByText('Rollback complete', { exact: true })).toBeVisible();
  await expect(panel(page).getByText(/automatically rolled back/)).toHaveCount(0);
  await expect(panel(page).getByText('automatic rollback', { exact: true })).toHaveCount(0);
  await expectNoCrash(page, errors);
});

test('14 · a failing status read shows the error and Check again recovers', async ({ page }) => {
  let calls = 0;
  const { errors } = await setup(page, 'deploying', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      raw: () => {
        calls += 1;
        // The first read and its one retry fail; the read after Check again works.
        if (calls <= 2) {
          return { status: 500, contentType: 'application/json', body: JSON.stringify({ success: false, error: 'Failed to read command' }) };
        }
        return {
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ success: true, data: { tunnel_id: 7, status: 'up', note: 'both ends deployed, object-verified, and SA up', conflict: false, collisions: [], sa_pending: false, ends: [] } }),
        };
      },
    },
  ]);
  await page.getByRole('button', { name: 'View progress' }).click();
  await tick(page);
  await expect(panel(page).getByText(/Could not read the status — Failed to read command/)).toBeVisible();
  const failed = calls;
  // TanStack keeps an interval running while a query is in error; the panel's
  // refetchInterval must stop it. Nothing may be read for 7 s (two intervals).
  await page.clock.fastForward(7_000);
  expect(calls).toBe(failed);
  await panel(page).getByRole('button', { name: 'Check again' }).click();
  await expect(panel(page).getByText(/Tunnel up/)).toBeVisible();
  await expectNoCrash(page, errors);
});

test('15 · an automatic rollback after a collision shows the collision as evidence, not as advice', async ({ page }) => {
  const { errors } = await setup(page, 'rolling_back', [
    {
      match: DEPLOY_GET,
      method: 'GET',
      body: golden.auto_rollback_collision,
    },
  ]);
  await page.getByRole('button', { name: 'View progress' }).click();
  const evidence = panel(page).getByTestId('ipsec-op-collision-evidence');
  await expect(evidence).toBeVisible();
  await expect(evidence).toContainText('phase1-interface/fwm-t7');
  await expect(evidence).toContainText('leaves them in place');
  // The "roll back first, then deploy" advice would be wrong during a rollback.
  await expect(panel(page).getByText('Object collision — nothing was written')).toHaveCount(0);
  await expectNoCrash(page, errors);
});

test('16 · a reopened panel never paints the previous run\'s terminal frame', async ({ page }) => {
  // Every open is a new run (runId in the query key, gcTime 0): a cached
  // terminal frame of the LAST run must never be painted first.
  let listStatus = 'draft';
  let secondRun = false;
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => {
    release = resolve;
  });
  const { errors } = await setup(
    page,
    'draft',
    [
      {
        match: DEPLOY_GET,
        method: 'GET',
        onRequest: async () => {
          if (!secondRun) return golden.deploy_up;
          // The second run's first read is held, so whatever the panel paints
          // before it arrives can only come from a cache.
          await held;
          return golden.deploy_pending;
        },
      },
    ],
    () => [tunnel(listStatus)],
  );
  await page.getByRole('button', { name: 'Deploy', exact: true }).click();
  await page.getByRole('button', { name: 'Deploy tunnel' }).click();
  await expect(panel(page).getByText(/Tunnel up/)).toBeVisible();
  await page.getByRole('button', { name: 'Close drawer' }).click();
  await expect(panel(page)).toHaveCount(0);

  // Somebody deploys it again elsewhere: the list shows it deploying.
  listStatus = 'deploying';
  secondRun = true;
  await page.clock.fastForward(15_100); // the list's own refetch interval
  await page.getByRole('button', { name: 'View progress' }).click();
  // No frame of THIS run yet: the waiting line, never the old banner.
  await expect(panel(page).getByRole('status').filter({ hasText: 'Checking for results…' })).toBeVisible();
  await expect(panel(page).getByText(/Tunnel up/)).toHaveCount(0);
  release();
  await expect(panel(page).getByRole('status').filter({ hasText: 'Deploying…' })).toBeVisible();
  await expect(panel(page).getByTestId('ipsec-op-end-0')).toBeVisible();
  await expect(panel(page).getByText(/Tunnel up/)).toHaveCount(0);
  await expectNoCrash(page, errors);
});

test('17 · Deploy is disabled on a deployed row, and says why', async ({ page }) => {
  // The server refuses a deploy while a deploy record exists (409); the row
  // offers it disabled with the reason instead.
  const { counter, errors } = await setup(page, 'up', []);
  const deploy = page.getByRole('button', { name: 'Deploy', exact: true });
  await expect(deploy).toBeDisabled();
  await expect(deploy).toHaveAttribute('title', /Roll back before deploying again/);
  expect(counter.posts).toEqual({});
  await expectNoCrash(page, errors);
});
