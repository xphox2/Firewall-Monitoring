import { expect, test, type Page } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow, dataView } from './helpers';

/**
 * The raw archive page.
 *
 * The specs below cover the pieces an operator acts on: the issues list and
 * its fix button, the per-stream table, the Test connection checklist (a
 * failed staging directory must NOT read as a pass) and the folder picker.
 */

/** The archive status, as the server reports it. */
function archiveStatus(overrides: Record<string, unknown> = {}) {
  return {
    enabled: true,
    generated_at: '2026-10-04T07:00:00Z',
    config: { target: 's3', bucket: 'fwmon-archive', prefix: 'fwmon/prod' },
    worker: {
      seen_at: '2026-10-04T06:59:50Z',
      age_seconds: 10,
      runner: 'fwmon-archive-worker',
      staging: { dir: '/archive/staging', free_bytes: 21474836480 },
      stages: [],
    },
    gates: [],
    tables: [
      {
        table: 'syslog_messages',
        enabled: true,
        has_chunks: true,
        verified_through_id: 12,
        verified_through_end: '2026-10-04T06:00:00Z',
        backlog: {
          chunks: 12,
          verified: 3,
          remaining: 9,
          remaining_rows: 4000,
          rate_rows_per_sec: 250,
          eta_seconds: 120,
          state: 'catching_up',
        },
      },
    ],
    streams: [
      {
        stream: 'syslog',
        table: 'syslog_messages',
        enabled: true,
        months: [],
      },
    ],
    needs_attention: [],
    recent: [],
    retrying: [],
    override_max_hours: 24,
    health: {
      verdict: 'healthy',
      summary: 'The archive is up to date.',
      last_success_at: '2026-10-04T07:00:00Z',
      verified_through: '2026-10-04T06:00:00Z',
      errors: 0,
      warnings: 0,
      issues: [],
      // The per-stream table reads health.streams: the array that carries the
      // state, the verified-through and the backlog.
      streams: [
        {
          stream: 'syslog',
          table: 'syslog_messages',
          enabled: true,
          state: 'catching_up',
          label: 'Catching up',
          verified_through: '2026-10-04T06:00:00Z',
          last_verified_at: '2026-10-04T07:00:00Z',
          lag_seconds: 3600,
          backlog_chunks: 9,
          backlog_rows: 4000,
          eta_seconds: 120,
          archived_rows: 1200,
          archived_bytes: 4096,
          compression_ratio: 2.5,
        },
      ],
    },
    ...overrides,
  };
}

/** The archive settings form, as the server reports it. */
function archiveSettings(overrides: Record<string, unknown> = {}) {
  return {
    target: 's3',
    location_locked: false,
    allowed_root: '/archive',
    database_dir: '/var/lib/postgresql',
    staging_min_free: 2147483648,
    fields: [
      { key: 'ARCHIVE_TARGET', kind: 'string', section: 'target', value: 's3', source: 'default' },
      {
        key: 'ARCHIVE_S3_BUCKET',
        kind: 'string',
        section: 'target',
        value: 'fwmon-archive',
        source: 'env',
      },
      {
        key: 'ARCHIVE_S3_PREFIX',
        kind: 'string',
        section: 'target',
        value: 'fwmon/prod',
        source: 'env',
      },
      {
        key: 'ARCHIVE_STAGING_DIR',
        kind: 'string',
        section: 'streams',
        value: '/archive/staging',
        source: 'env',
      },
      {
        key: 'ARCHIVE_SYSLOG_ENABLED',
        kind: 'bool',
        section: 'streams',
        value: 'true',
        source: 'env',
      },
      {
        key: 'ARCHIVE_MIN_AGE_HOURS',
        kind: 'int',
        section: 'schedule',
        value: '24',
        source: 'default',
      },
      {
        key: 'ARCHIVE_OBJECT_LOCK_DAYS',
        kind: 'int',
        section: 'object_lock',
        value: '30',
        source: 'env',
      },
      {
        key: 'ARCHIVE_S3_SECRET_ACCESS_KEY',
        kind: 'secret',
        section: 'connection',
        value: '',
        source: 'default',
        set: false,
      },
    ],
    ...overrides,
  };
}

/** The mocks every archive spec needs. */
function archiveMocks(overrides: {
  status?: Record<string, unknown>;
  settings?: Record<string, unknown>;
  test?: Record<string, unknown>;
  folders?: Record<string, unknown>;
} = {}): ApiHandler[] {
  return [
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/status',
      method: 'GET',
      body: archiveStatus(overrides.status),
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/settings',
      method: 'GET',
      body: archiveSettings(overrides.settings),
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/override',
      method: 'GET',
      body: { streams: [], needs_attention: [], max_hours: 24 },
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/restores',
      method: 'GET',
      body: [],
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/settings/test',
      method: 'POST',
      body: overrides.test ?? {
        ok: true,
        target: 's3',
        message: 'Listed fwmon-archive/fwmon/prod/.',
        staging: 'Staging directory /archive/staging is writable with enough free space.',
        staging_ok: true,
      },
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/settings/folders',
      method: 'GET',
      body: overrides.folders ?? {
        ok: true,
        root: '/archive',
        path: '/archive',
        dirs: [{ name: 'staging', path: '/archive/staging' }],
      },
    },
  ];
}

// The issues list, with the fix button that opens the setting the issue
// names. Without it the operator reads "what is wrong" and has to find the
// setting by hand.
test('the archive issues list shows an issue and its fix action', async ({ page }) => {
  await installApiMocks(
    page,
    archiveMocks({
      status: {
        health: {
          verdict: 'error',
          summary: 'The archive target could not be listed.',
          last_success_at: '2026-10-04T06:00:00Z',
          errors: 1,
          warnings: 0,
          issues: [
            {
              code: 'archive_target_unreachable',
              severity: 'error',
              title: 'The archive target could not be listed',
              meaning: 'The bucket did not answer the listing.',
              risk: 'Raw rows are not archived.',
              action: 'Check the bucket name and the endpoint.',
              since: '2026-10-04T06:00:00Z',
              detail: 'connection refused',
              fix: {
                kind: 'settings',
                label: 'Open the setting',
                target: 'ARCHIVE_S3_BUCKET',
              },
            },
          ],
          streams: [],
        },
      },
    }),
  );

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  await expect(page.getByText('The archive target could not be listed').first()).toBeVisible();
  // The fix opens the setting the issue names, on the config tab.
  await page.getByRole('button', { name: 'Open the setting' }).click();
  await expect(page.getByLabel('Bucket Name', { exact: true })).toBeVisible();
});

// A failed staging directory is a FAILED test.
//
// The V2 console read neither staging_ok nor staging_checks, so a staging
// directory that could not be written showed as a green, passed test: the
// operator believed the archive was working while it was not.
test('a failed staging directory fails the test instead of reading as a pass', async ({ page }) => {
  await installApiMocks(
    page,
    archiveMocks({
      test: {
        ok: true,
        target: 's3',
        message: 'Listed fwmon-archive/fwmon/prod/.',
        staging: 'Staging directory /archive/staging: cannot list: permission denied',
        staging_ok: false,
        staging_checks: [
          { name: 'write', ok: false, detail: 'cannot write a test file' },
        ],
      },
    }),
  );

  await page.goto('/admin/v2/configuration/storage?tab=archive-config');
  await page.getByRole('button', { name: 'Test Connection' }).click();

  await expect(page.getByText('Test found a problem')).toBeVisible();
  await expect(page.getByText('Test passed')).toHaveCount(0);
  // The staging line is a FAILURE, and its reason is readable in full.
  await expect(page.getByText('Staging directory', { exact: true })).toBeVisible();
  await expect(page.getByText(/permission denied/).first()).toBeVisible();
});

// The per-stream table: the state, the verified-through and the backlog.
//
// It read the top-level `streams` array (which carries no state and no
// backlog), so every row showed a blank status and a false "0 chunks".
test('the archive stream table shows the state, the verified-through and the backlog', async ({
  page,
}) => {
  await installApiMocks(page, archiveMocks());

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  const table = dataView(page);
  await expect(table.getByText('Catching up')).toBeVisible();
  await expect(table.getByText('2026-10-04 06:00 UTC')).toBeVisible();
  await expect(table.getByText('9 chunks')).toBeVisible();
  await expect(table.getByText(/250 rows\/s/)).toBeVisible();
});

// The ages TICK.
//
// The V1 console rewrote every age and countdown every second
// (admin-archive-status.js:420-431); the V2 console only refetched every
// 15 s, so "for 5 s" froze and never moved. The age here starts five
// seconds ago, so the text has to change within the second.
test('the archive ages tick every second', async ({ page }) => {
  const since = new Date(Date.now() - 5_000).toISOString();
  await installApiMocks(
    page,
    archiveMocks({
      status: {
        health: {
          verdict: 'warning',
          summary: 'The archive is behind.',
          last_success_at: since,
          errors: 0,
          warnings: 1,
          issues: [
            {
              code: 'archive_behind',
              severity: 'warning',
              title: 'The archive is behind',
              meaning: 'The export is behind the raw rows.',
              since,
              fix: { kind: 'test', label: 'Run Test connection' },
            },
          ],
          streams: [],
        },
      },
    }),
  );

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  // The issue's own age.
  const age = page.getByText(/^for \d+ s$/).first();
  await expect(age).toBeVisible();
  const before = await age.innerText();

  // The verdict's age, which the V1 console also rewrote. It is an AGE
  // ("5s ago"), never the absolute instant.
  const lastSuccess = page.getByText(/^\d+s ago$/).first();
  await expect(lastSuccess).toBeVisible();

  // It moves: the clock ticks every second.
  await expect(age).not.toHaveText(before);
});

// The save's result banner.
//
// It describes the configuration that was SAVED, so it has to be dismissible
// and it has to go away when the operator edits the form again: otherwise it
// claims "saved" above a form that no longer matches what was saved.
//
// The two are separate specs on purpose: the save resets the form, so a
// second edit inside one spec would race the reset.
async function saveArchiveSettings(page: Page) {
  const bucket = page.locator('#arch-ARCHIVE_S3_BUCKET');
  await bucket.fill('other-bucket');
  await page.getByTestId('sticky-save-btn').click();
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  await dialog.getByLabel('Confirm Your Admin Password').fill('the-admin-password');
  await dialog.getByRole('button', { name: 'Verify & Save Archive Config' }).click();
}

test('the save result can be dismissed', async ({ page }) => {
  await installApiMocks(page, archiveMocks());

  await page.goto('/admin/v2/configuration/storage?tab=archive-config');

  await saveArchiveSettings(page);

  const dismiss = page.getByRole('button', { name: 'Dismiss the save result' });
  await expect(dismiss).toBeVisible();
  await dismiss.click();
  await expect(dismiss).toHaveCount(0);
});

test('the save result clears when the form is edited again', async ({ page }) => {
  await installApiMocks(page, archiveMocks());

  await page.goto('/admin/v2/configuration/storage?tab=archive-config');

  await saveArchiveSettings(page);

  const dismiss = page.getByRole('button', { name: 'Dismiss the save result' });
  await expect(dismiss).toBeVisible();

  // The form no longer matches what was saved, so the banner is stale.
  await page.locator('#arch-ARCHIVE_S3_BUCKET').fill('a-third-bucket');
  await expect(dismiss).toHaveCount(0);
});

// The folder picker: the operator browses the allowed root and picks a
// directory for the staging path.
test('the folder picker lists the directories under the allowed root', async ({ page }) => {
  await installApiMocks(page, archiveMocks());

  await page.goto('/admin/v2/configuration/storage?tab=archive-config');

  const staging = page.locator('#arch-ARCHIVE_STAGING_DIR');
  await staging.scrollIntoViewIfNeeded();
  await staging.locator('xpath=..').getByRole('button', { name: 'Browse' }).click();

  await expect(page.getByRole('group', { name: /Folder picker/ })).toBeVisible();
  await expect(page.getByRole('button', { name: /^staging\/$/ })).toBeVisible();
});

// A parked chunk is listed ONCE, with its mismatch count and the Reset that
// fixes it.
test('the parked chunks are listed once, with the mismatch count', async ({ page }) => {
  await installApiMocks(
    page,
    archiveMocks({
      status: {
        needs_attention: [
          {
            id: 7,
            table: 'syslog_messages',
            seq: 3,
            period_start: '2026-10-04T05:00:00Z',
            month: '2026-10',
            attempts: 2,
            mismatches: 3,
            error: 'read-back sha256 differs',
            updated_at: '2026-10-04T06:00:00Z',
            holds_gate: true,
          },
        ],
      },
    }),
  );

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  await expect(page.getByRole('heading', { name: /Chunks needing attention \(1\)/ })).toBeVisible();
  await expect(dataRow(page, '#7 · syslog_messages seq 3')).toBeVisible();
  // The mismatch count is on the row, and the row can be reset.
  const parked = dataRow(page, '#7 · syslog_messages');
  // Scoped to the row: the data view renders a card stack AND a table, so a
  // page-wide text locator finds the badge twice.
  await expect(parked.getByText('holds deletes')).toBeVisible();
  // EXACT: the chunk cell reads "#7 · syslog_messages seq 3", so only the
  // mismatch cell holds a bare "3".
  await expect(parked.getByText('3', { exact: true })).toBeVisible();
  await expect(parked.getByRole('button', { name: 'Reset…' })).toBeVisible();

  // ONE list: the details section does not list them a second time.
  await expect(page.getByRole('heading', { name: 'Needs attention' })).toHaveCount(0);
});

// Restores to staging: one job per state, with exactly the actions the
// server accepts for that state — and one Drop per job, on a phone too (the
// card used to render its own Drop next to the one carried from the table).
const RESTORE_JOBS = [
  {
    id: 3,
    stream: 'syslog',
    from_day: '2026-10-02',
    to_day: '2026-10-03',
    status: 'running',
    objects_total: 4,
    objects_done: 1,
    rows_loaded: 1200,
    created_at: '2026-10-04T07:00:00Z',
    staging_bytes: 4096,
  },
  {
    id: 2,
    stream: 'sflow',
    from_day: '2026-10-01',
    to_day: '2026-10-01',
    status: 'failed',
    error: 'object read failed',
    objects_total: 2,
    objects_done: 1,
    rows_loaded: 10,
    created_at: '2026-10-03T07:00:00Z',
    staging_bytes: 1024,
  },
  {
    id: 1,
    stream: 'syslog',
    from_day: '2026-09-30',
    to_day: '2026-09-30',
    status: 'done',
    objects_total: 1,
    objects_done: 1,
    rows_loaded: 3,
    created_at: '2026-10-02T07:00:00Z',
    staging_bytes: 512,
  },
];

test('a restore offers exactly the actions its state allows, and one Drop each', async ({
  page,
}) => {
  const cancels: string[] = [];
  await installApiMocks(page, [
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/restores',
      method: 'GET',
      body: RESTORE_JOBS,
    },
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/restores/3/cancel',
      method: 'POST',
      onRequest: () => {
        cancels.push('3');
        return { id: 3, status: 'cancelling' };
      },
    },
    ...archiveMocks(),
  ]);

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');

  const view = (id: number) => page.getByRole('button', { name: `Drop restore #${id}` });
  // running: Cancel only.
  await expect(page.getByRole('button', { name: 'Cancel restore #3' }).locator('visible=true')).toHaveCount(1);
  await expect(view(3)).toHaveCount(0);
  // failed: Resume and Drop.
  await expect(page.getByRole('button', { name: 'Resume restore #2' }).locator('visible=true')).toHaveCount(1);
  await expect(view(2).locator('visible=true')).toHaveCount(1);
  // done: Drop only — once.
  await expect(view(1).locator('visible=true')).toHaveCount(1);
  await expect(page.getByRole('button', { name: 'Resume restore #1' })).toHaveCount(0);
  // The failure's reason is on the page, not in a tooltip.
  await expect(page.getByText('Error: object read failed').locator('visible=true')).toHaveCount(1);

  // The cancel asks first.
  await page.getByRole('button', { name: 'Cancel restore #3' }).locator('visible=true').click();
  expect(cancels).toEqual([]);
  await page.getByRole('button', { name: 'Cancel restore', exact: true }).click();
  await expect.poll(() => cancels).toEqual(['3']);
});

test('a new restore sends the handler field names, and a disk refusal shows the estimate', async ({
  page,
}) => {
  const bodies: Array<Record<string, unknown>> = [];
  await installApiMocks(page, [
    {
      match: (url: URL) => url.pathname === '/admin/api/archive/restores',
      method: 'POST',
      raw: (request) => {
        const body = request.postDataJSON() as Record<string, unknown>;
        bodies.push(body);
        if (!body.force) {
          return {
            status: 409,
            contentType: 'application/json',
            body: JSON.stringify({
              success: false,
              error: 'not enough free space on the database volume for the staged rows',
              estimate: {
                rows: 3,
                bytes: 2048,
                normalized_bytes: 0,
                free_bytes: 1000,
                free_known: true,
                enough: false,
              },
            }),
          };
        }
        return {
          status: 202,
          contentType: 'application/json',
          body: JSON.stringify({ success: true, data: { id: 9, status: 'pending' } }),
        };
      },
    },
    ...archiveMocks(),
  ]);

  await page.goto('/admin/v2/configuration/storage?tab=archive-status');
  await page.getByRole('button', { name: 'New restore' }).click();

  const start = page.getByRole('button', { name: 'Start restore…' });
  // Nothing can be started before the days are chosen.
  await expect(start).toBeDisabled();
  await page.getByLabel('First day (UTC)').fill('2026-10-02');
  await page.getByLabel('Last day (UTC)').fill('2026-10-03');
  await expect(start).toBeEnabled();

  await start.click();
  await page.getByLabel(/password/i).first().fill('example-password');
  await page.getByRole('button', { name: 'Start restore', exact: true }).click();
  await expect
    .poll(() => bodies[0])
    .toMatchObject({
      stream: 'syslog',
      from: '2026-10-02',
      to: '2026-10-03',
      renormalize: false,
      replace: false,
      from_bucket: false,
      force: false,
      password: 'example-password',
    });

  // The refusal is about the request, so the estimate is shown in the form.
  await page.keyboard.press('Escape');
  await expect(page.getByText('The server refused this restore')).toBeVisible();
  await expect(page.getByText('Disk estimate')).toBeVisible();
  await expect(page.getByLabel(/Start anyway/)).not.toBeChecked();
});
