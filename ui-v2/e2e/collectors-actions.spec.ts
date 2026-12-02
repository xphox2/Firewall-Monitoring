import { expect, test, type Request } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow, dataView } from './helpers';

/**
 * The collector row's actions.
 *
 * The specs below cover the ones an operator depends on: the key rotation
 * (which asks first, shows the new key once and refuses to be dismissed
 * before the operator says Done), the edit (which sends exactly the fields
 * the server accepts), the delete (which asks first) and the status filter
 * tabs (which split the list).
 */

function probes(overrides: Record<string, unknown> = {}) {
  return [
    {
      id: 5,
      name: 'edge-probe',
      description: 'Branch edge',
      status: 'online',
      approval_status: 'approved',
      last_seen: '2026-10-04T07:00:00Z',
      ...overrides,
    },
  ];
}

/** The probes list plus the per-probe stats the Data column shows. */
function probeMocks(extra: ApiHandler[] = []): ApiHandler[] {
  return [
    {
      match: (url: URL) => url.pathname === '/admin/api/probes',
      method: 'GET',
      body: probes(),
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
      method: 'GET',
      body: {
        syslog: 1200,
        traps: 12,
        flows: 3,
        pings: 0,
        syslog_last_hour: 10,
        traps_last_hour: 1,
        flows_last_hour: 0,
        pings_last_hour: 0,
      },
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/probes/stats',
      method: 'GET',
      body: [{ probe_id: 5, syslog: 900, traps: 8, flows: 2, pings: 0 }],
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/sites',
      method: 'GET',
      body: [{ id: 1, name: 'HQ' }],
    },
    ...extra,
  ];
}

// The rotation asks FIRST, shows the new key ONCE, and the drawer refuses to
// go away before the operator has copied it.
//
// The old console threw the key away with a toast that said "copy it now",
// which locked the collector out and lost the key.
test('rotating the key asks first, shows the new key, and refuses to close before Done', async ({
  page,
}) => {
  const rotates: string[] = [];
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/regenerate-key',
        method: 'POST',
        onRequest: () => {
          rotates.push('rotate');
          return { registration_key: 'the-new-registration-key' };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  const row = dataRow(page, 'edge-probe');
  await row.getByRole('button', { name: 'Rotate Key' }).click();

  // The confirmation comes first: the old key stops working at once.
  await expect(page.getByRole('heading', { name: /Regenerate the key of edge-probe/ })).toBeVisible();
  await page.getByRole('button', { name: 'Regenerate key' }).click();

  // The new key is shown, and it is the only copy.
  await expect(page.getByText('New registration key — this is the only copy')).toBeVisible();
  await expect(page.getByText('the-new-registration-key').first()).toBeVisible();
  expect(rotates).toEqual(['rotate']);

  // The drawer refuses to be dismissed before the operator says Done.
  await page.getByRole('button', { name: 'Close drawer' }).click();
  await expect(page.getByText('the-new-registration-key').first()).toBeVisible();
  await expect(page.getByText(/Copy the key, then press Done/)).toBeVisible();

  await page.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByText('New registration key — this is the only copy')).toHaveCount(0);
});

// A key request in flight keeps the drawer where it is.
//
// The confirmation used to close the moment the operator pressed the
// button, so the drawer was free to be dismissed while the request was
// still running: the key then arrived in a drawer nobody was looking at,
// the collector was locked out and the key was gone.
test('the deploy drawer cannot be closed while a key request is in flight', async ({
  page,
}) => {
  let release: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/regenerate-key',
        method: 'POST',
        onRequest: async () => {
          // The request is held open until the spec lets it through.
          await gate;
          return { registration_key: 'the-new-registration-key' };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await page.getByRole('button', { name: 'Regenerate Key' }).click();
  // EXACT: the drawer has a "Regenerate Key" button of its own, and a
  // case-insensitive name would match both.
  await page.getByRole('button', { name: 'Regenerate key', exact: true }).click();

  // The confirmation stays, and says that it is working.
  await expect(page.getByRole('button', { name: 'Working…' })).toBeVisible();
  await expect(
    page.getByRole('heading', { name: /Regenerate the registration key/ }),
  ).toBeVisible();

  // Neither the confirmation nor the drawer goes away while it runs.
  await page.keyboard.press('Escape');
  await expect(
    page.getByRole('heading', { name: /Regenerate the registration key/ }),
  ).toBeVisible();
  await expect(page.getByTestId('slide-over-drawer')).toBeVisible();

  // The key lands in the drawer that is still open.
  release?.();
  await expect(page.getByText('New registration key — this is the only copy')).toBeVisible();
  await expect(page.getByText('the-new-registration-key').first()).toBeVisible();
});

// A key belongs to the collector it was issued for.
//
// The deploy drawer is reused for every probe, so a key that is not tied to
// the probe on screen shows up under the wrong collector — a key that does
// not unlock it.
test('a key issued for one collector is never shown under another', async ({ page }) => {
  await installApiMocks(
    page,
    [
      {
        match: (url: URL) => url.pathname === '/admin/api/probes',
        method: 'GET',
        body: [
          {
            id: 5,
            name: 'edge-probe',
            description: '',
            status: 'online',
            approval_status: 'approved',
            last_seen: '2026-10-04T07:00:00Z',
          },
          {
            id: 6,
            name: 'other-probe',
            description: '',
            status: 'online',
            approval_status: 'approved',
            last_seen: '2026-10-04T07:00:00Z',
          },
        ],
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
        method: 'GET',
        body: {},
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/regenerate-key',
        method: 'POST',
        onRequest: () => ({ registration_key: 'probe-5-the-only-copy' }),
      },
    ],
  );

  await page.goto('/admin/v2/collectors');

  // Probe A: issue a key from the drawer and take it.
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await page.getByRole('button', { name: 'Regenerate Key' }).click();
  await page.getByRole('button', { name: 'Regenerate key', exact: true }).click();
  await expect(page.getByText('probe-5-the-only-copy').first()).toBeVisible();
  await page.getByRole('button', { name: 'Done' }).click();
  await expect(page.getByText('New registration key — this is the only copy')).toHaveCount(0);

  // Probe B: its own deploy block, and NOT A's key.
  await dataRow(page, 'other-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await expect(page.getByText('probe-5-the-only-copy')).toHaveCount(0);
  await expect(page.getByText(/key shown once at creation/)).toBeVisible();
});

// The edit sends exactly the fields the server accepts.
//
// models.Probe has no `location` column: the description is the free-text
// field, and the site and the TFTP server IP are the two fields the V1 form
// had and this one did not.
test('the probe edit sends the fields the server accepts', async ({ page }) => {
  const puts: Array<Record<string, unknown>> = [];
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5',
        method: 'PUT',
        onRequest: (request: Request) => {
          puts.push(request.postDataJSON());
          return { id: 5, name: 'edge-probe' };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Edit collector edge-probe' }).click();

  await expect(page.getByRole('heading', { name: 'Edit collector: edge-probe' })).toBeVisible();
  // By placeholder and role, inside the drawer: each label WRAPS its control,
  // so a label's text also holds the select's options and the textarea's
  // value, and an exact label match would not find them.
  const drawer = page.getByTestId('slide-over-drawer');
  await drawer.getByPlaceholder('nyc-office-probe').fill('edge-probe-2');
  await drawer.getByRole('combobox').selectOption('1');
  await drawer
    .getByPlaceholder('What this collector collects and where it sits')
    .fill('Branch edge, second rack');
  await drawer.getByPlaceholder('192.0.2.10').fill('192.0.2.10');
  await drawer.getByRole('button', { name: 'Save collector' }).click();

  await expect.poll(() => puts.length).toBe(1);
  expect(puts[0]).toEqual({
    name: 'edge-probe-2',
    site_id: 1,
    description: 'Branch edge, second rack',
    tftp_server_ip: '192.0.2.10',
  });
});

// Deleting a collector asks first.
test('deleting a collector asks first, and only then deletes it', async ({ page }) => {
  const deletes: string[] = [];
  await installApiMocks(
    page,
    [
      {
        match: (url: URL) => url.pathname === '/admin/api/probes',
        method: 'GET',
        body: [
          {
            id: 9,
            name: 'never-collected',
            description: '',
            status: 'offline',
            approval_status: 'pending',
            last_seen: null,
          },
        ],
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
        method: 'GET',
        body: {},
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/9',
        method: 'DELETE',
        onRequest: () => {
          deletes.push('delete');
          return { ok: true };
        },
      },
    ],
  );

  await page.goto('/admin/v2/collectors');
  const row = dataRow(page, 'never-collected');
  await row.getByRole('button', { name: 'Delete collector never-collected' }).click();

  await expect(page.getByRole('heading', { name: /Delete collector never-collected/ })).toBeVisible();
  expect(deletes).toEqual([]);

  // EXACT: the row's own trash button is named "Delete collector
  // never-collected", and a loose name would match it too.
  await page.getByRole('button', { name: 'Delete collector', exact: true }).click();
  await expect(page.getByText('Collector deleted')).toBeVisible();
  expect(deletes).toEqual(['delete']);
});

// The status filter tabs split the list.
test('the status filter tabs show the collectors of that state', async ({ page }) => {
  await installApiMocks(
    page,
    [
      {
        match: (url: URL) => url.pathname === '/admin/api/probes',
        method: 'GET',
        body: [
          {
            id: 5,
            name: 'edge-probe',
            description: '',
            status: 'online',
            approval_status: 'approved',
            last_seen: '2026-10-04T07:00:00Z',
          },
          {
            id: 6,
            name: 'waiting-probe',
            description: '',
            status: 'offline',
            approval_status: 'pending',
            last_seen: null,
          },
          {
            id: 7,
            name: 'retired-probe',
            description: '',
            status: 'offline',
            approval_status: 'approved',
            decommissioned_at: '2026-10-01T00:00:00Z',
            last_seen: '2026-09-30T00:00:00Z',
          },
        ],
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
        method: 'GET',
        body: {},
      },
    ],
  );

  await page.goto('/admin/v2/collectors');
  const table = dataView(page);

  // "All" holds the live collectors; a decommissioned one has its own tab.
  await expect(table.getByText('edge-probe')).toBeVisible();
  await expect(table.getByText('waiting-probe')).toBeVisible();
  await expect(table.getByText('retired-probe')).toHaveCount(0);

  await page.getByRole('tab', { name: /Decommissioned/ }).click();
  await expect(table.getByText('retired-probe')).toBeVisible();
  await expect(table.getByText('edge-probe')).toHaveCount(0);

  await page.getByRole('tab', { name: /Pending/ }).click();
  await expect(table.getByText('waiting-probe')).toBeVisible();
  await expect(table.getByText('edge-probe')).toHaveCount(0);
});

// A decommissioned collector offers only Restore.
//
// The V1 console did the same (admin-probes.js:161-179): a retired collector
// has no command channel, no deploy block to show and nothing to edit.
test('a decommissioned collector offers only Restore', async ({ page }) => {
  await installApiMocks(
    page,
    [
      {
        match: (url: URL) => url.pathname === '/admin/api/probes',
        method: 'GET',
        body: [
          {
            id: 7,
            name: 'retired-probe',
            description: '',
            status: 'offline',
            approval_status: 'approved',
            decommissioned_at: '2026-10-01T00:00:00Z',
            last_seen: '2026-09-30T00:00:00Z',
          },
        ],
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
        method: 'GET',
        body: {},
      },
    ],
  );

  await page.goto('/admin/v2/collectors?tab=probes');
  await page.getByRole('tab', { name: /Decommissioned/ }).click();

  const row = dataRow(page, 'retired-probe');
  await expect(row.getByRole('button', { name: 'Restore' })).toBeVisible();
  await expect(row.getByRole('button', { name: 'Noop' })).toHaveCount(0);
  await expect(row.getByRole('button', { name: 'Deploy Info' })).toHaveCount(0);
  await expect(row.getByRole('button', { name: /Edit collector/ })).toHaveCount(0);
  await expect(row.getByRole('button', { name: 'Rotate Key' })).toHaveCount(0);
});

// A viewer is offered none of the controls the server would refuse.
//
// The role the server demands comes from cmd/api/main.go's RequireRole maps:
// every probe mutation needs the operator role except the key rotation, which
// is admin-only. A control the server would 403 must be disabled, with a
// title that says which role is needed.
test('a viewer is offered no probe mutation the server would refuse', async ({ page }) => {
  await installApiMocks(
    page,
    [
      {
        match: (url: URL) => url.pathname === '/admin/api/probes',
        method: 'GET',
        body: [
          {
            id: 5,
            name: 'edge-probe',
            description: '',
            status: 'online',
            approval_status: 'approved',
            last_seen: '2026-10-04T07:00:00Z',
          },
        ],
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/stats/global',
        method: 'GET',
        body: {},
      },
    ],
    { me: { role: 'viewer' } },
  );

  await page.goto('/admin/v2/collectors');

  // The register control is disabled, and it says which role is needed.
  const register = page.getByRole('button', { name: 'Register Collector' });
  await expect(register).toBeDisabled();
  await expect(register).toHaveAttribute('title', 'Operator role required');

  // The row's mutations are disabled too, each saying which role it needs.
  const row = dataRow(page, 'edge-probe');
  await expect(row.getByRole('button', { name: 'Noop' })).toBeDisabled();
  await expect(row.getByRole('button', { name: 'Noop' })).toHaveAttribute(
    'title',
    'Operator role required',
  );
  await expect(row.getByRole('button', { name: /Edit collector/ })).toBeDisabled();
  // The key rotation is admin-only, so its title says so.
  await expect(row.getByRole('button', { name: 'Rotate Key' })).toBeDisabled();
  await expect(row.getByRole('button', { name: 'Rotate Key' })).toHaveAttribute(
    'title',
    'Admin role required',
  );
});

// A key issued by the drawer's OWN button lives only in the drawer.
//
// The page cannot see it in the probe it handed to the drawer, so the drawer
// reports it: without that the Sites tab stayed clickable, the switch
// unmounted the drawer and the only copy of the key went with it.
test('a key issued inside the deploy drawer keeps the tab switch refused until Done', async ({
  page,
}) => {
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/regenerate-key',
        method: 'POST',
        body: { registration_key: 'the-new-registration-key' },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  // The drawer is a modal dialog: while it is open everything behind it is
  // aria-hidden, so the tab is found only with `includeHidden`.
  const sitesTab = page.getByRole('button', { name: 'Sites Hierarchy', includeHidden: true });
  await expect(sitesTab).toBeEnabled();

  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await page.getByRole('button', { name: 'Regenerate Key' }).click();
  await page.getByRole('button', { name: 'Regenerate key', exact: true }).click();
  await expect(page.getByText('New registration key — this is the only copy')).toBeVisible();

  // The key is on screen: leaving the tab is refused.
  await expect(sitesTab).toBeDisabled();

  await page.getByRole('button', { name: 'Done' }).click();
  await expect(sitesTab).toBeEnabled();
});

// "The key is being issued — wait for it" is only true while it is.
test('a failed key request clears the wait hint', async ({ page }) => {
  let release: (() => void) | undefined;
  const gate = new Promise<void>((resolve) => {
    release = resolve;
  });
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/regenerate-key',
        method: 'POST',
        raw: async () => {
          await gate;
          return {
            status: 500,
            contentType: 'application/json',
            body: JSON.stringify({ success: false, error: 'key store unavailable' }),
          };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Deploy Info' }).click();
  await page.getByRole('button', { name: 'Regenerate Key' }).click();
  await page.getByRole('button', { name: 'Regenerate key', exact: true }).click();
  await expect(page.getByRole('button', { name: 'Working…' })).toBeVisible();

  // An attempt to leave while it runs is refused, with the hint.
  //
  // Escape and an outside click only reach the topmost layer, the pending
  // confirmation, which ignores them: neither ever reaches the drawer. The
  // drawer's own close button is what calls its close guard, but the modal
  // confirmation covers it and makes it aria-hidden, so the click is
  // dispatched on the button itself rather than at its screen position.
  const closeDrawer = page.getByRole('button', { name: 'Close drawer', includeHidden: true });
  const waitHint = page.getByText('The registration key is being issued — wait for it.');
  await closeDrawer.dispatchEvent('click');
  await expect(waitHint).toBeVisible();
  await expect(page.getByTestId('slide-over-drawer')).toBeVisible();

  release?.();
  await expect(page.getByText('key store unavailable').first()).toBeVisible();

  // The request failed: nothing is being issued any more, so the hint is gone
  // and the drawer can be closed once the confirmation is dismissed.
  await expect(waitHint).toHaveCount(0);
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.getByRole('button', { name: 'Close drawer' }).click();
  await expect(page.getByTestId('slide-over-drawer')).toHaveCount(0);
});

// The command queue: what was queued for a collector, and the cancel of a
// command that is still live.
test('the command queue lists the commands and cancels a live one after a confirmation', async ({
  page,
}) => {
  const cancelled: string[] = [];
  await installApiMocks(
    page,
    probeMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/probes/5/commands',
        method: 'GET',
        body: [
          {
            id: 2,
            command_id: 'cmd-live',
            probe_id: 5,
            device_id: 0,
            type: 'noop',
            status: 'pending',
            attempts: 0,
            created_at: '2026-10-04T07:00:00Z',
            expires_at: '2026-10-04T07:10:00Z',
          },
          {
            id: 1,
            command_id: 'cmd-old',
            probe_id: 5,
            device_id: 0,
            type: 'noop',
            status: 'succeeded',
            result: 'ok',
            attempts: 1,
            created_at: '2026-10-04T06:00:00Z',
            expires_at: '2026-10-04T06:10:00Z',
          },
        ],
      },
      {
        match: (url: URL) => url.pathname.startsWith('/admin/api/probes/5/commands/'),
        method: 'DELETE',
        onRequest: (request: Request) => {
          cancelled.push(new URL(request.url()).pathname);
          return { cancelled: true };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/collectors');
  await dataRow(page, 'edge-probe').getByRole('button', { name: 'Queue' }).click();

  const list = page.getByRole('list', { name: 'Queued commands' });
  await expect(list.getByRole('listitem')).toHaveCount(2);
  // Only the live command can be cancelled.
  await expect(list.getByRole('button', { name: /^Cancel command/ })).toHaveCount(1);

  await list.getByRole('button', { name: /^Cancel command/ }).click();
  // Nothing is sent before the confirmation.
  expect(cancelled).toEqual([]);
  await page.getByRole('button', { name: 'Cancel command', exact: true }).click();
  await expect.poll(() => cancelled).toEqual(['/admin/api/probes/5/commands/cmd-live']);
});

// A failed sites request is an error with a retry, not "No sites configured."
test('a failed sites load is shown as an error, not as an empty list', async ({ page }) => {
  await installApiMocks(page, [
    {
      match: (url: URL) => url.pathname === '/admin/api/sites',
      method: 'GET',
      raw: {
        status: 500,
        contentType: 'application/json',
        body: JSON.stringify({ success: false, error: 'database unavailable' }),
      },
    },
  ]);

  await page.goto('/admin/v2/collectors?tab=sites');
  await expect(page.getByText('Could not load this data')).toBeVisible();
  await expect(page.getByText('database unavailable')).toBeVisible();
  await expect(page.getByText('No sites configured.')).toHaveCount(0);
});
