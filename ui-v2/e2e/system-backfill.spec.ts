import { expect, test } from '@playwright/test';
import { installApiMocks } from './mocks';

const STATUS_PATH = '/admin/api/normalize/backfill/status';

test('a stopped backfill is resumed through the password step-up', async ({ page }) => {
  const resumeBodies: unknown[] = [];
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === STATUS_PATH,
      method: 'GET',
      body: {
        id: 7,
        status: 'cancelled',
        rows_scanned: 1200,
        rows_written: 900,
        resumable: true,
        hint: 'cancelled: resume continues from the cursor',
        history: null,
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/normalize/backfill/resume',
      method: 'POST',
      onRequest: (request) => {
        resumeBodies.push(request.postDataJSON());
        return { id: 7, status: 'pending' };
      },
    },
  ]);

  await page.goto('/admin/v2/configuration/system?tab=display');
  // Nothing is active, so a cancel is not offered.
  await expect(page.getByRole('button', { name: 'Resume', exact: true })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Cancel backfill' })).toHaveCount(0);

  await page.getByRole('button', { name: 'Resume', exact: true }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByLabel('Confirm Your Admin Password').fill('example-password');
  await dialog.getByRole('button', { name: 'Resume Backfill' }).click();

  await expect(page.getByText('Backfill resumed')).toBeVisible();
  expect(resumeBodies).toEqual([{ password: 'example-password' }]);
});

test('a running backfill is cancelled only after a confirmation', async ({ page }) => {
  let cancels = 0;
  await installApiMocks(page, [
    {
      match: (url) => url.pathname === STATUS_PATH,
      method: 'GET',
      body: { id: 8, status: 'running', rows_scanned: 50, rows_written: 40, resumable: false },
    },
    {
      match: (url) => url.pathname === '/admin/api/normalize/backfill/cancel',
      method: 'POST',
      onRequest: () => {
        cancels += 1;
        return { id: 8, status: 'cancelling' };
      },
    },
  ]);

  await page.goto('/admin/v2/configuration/system?tab=display');
  // A job is active: a second start would only be refused.
  await expect(page.getByRole('button', { name: 'Start Backfill' })).toBeDisabled();

  await page.getByRole('button', { name: 'Cancel backfill' }).click();
  const dialog = page.getByRole('dialog');
  await dialog.getByRole('button', { name: 'Keep running' }).click();
  await expect(dialog).toHaveCount(0);
  expect(cancels).toBe(0);

  await page.getByRole('button', { name: 'Cancel backfill' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Cancel backfill' }).click();
  await expect(page.getByText('Backfill stopping')).toBeVisible();
  expect(cancels).toBe(1);
});
