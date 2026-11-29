import { expect, test, type Page } from '@playwright/test';
import { installApiMocks } from './mocks';

// The v2 IPSec wizard crashed the whole Topology workspace ("This workspace
// failed to render ... Cannot read properties of null (reading 'length')") on
// the first preview. The server sent a Go nil slice as JSON null: `ends: null`
// whenever a finding blocked the render, and `validation: null` whenever there
// were no findings at all. These specs serve exactly those shapes.

const DEVICES = [
  { id: 1, name: 'FW-A', vendor: 'fortigate', uuid: '11111111-1111-1111-1111-111111111111', status: 'up' },
  { id: 2, name: 'FW-B', vendor: 'opnsense', uuid: '22222222-2222-2222-2222-222222222222', status: 'up' },
];

async function openWizardAndPreview(page: Page, preview: unknown) {
  const pageErrors: string[] = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));

  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices', body: DEVICES },
    { match: (url) => url.pathname === '/admin/api/ipsec/tunnels', method: 'GET', body: [] },
    {
      match: (url) => /^\/admin\/api\/devices\/\d+\/ipsec-hints$/.test(url.pathname),
      body: { interfaces: [], lan_subnets: [] },
    },
    { match: (url) => url.pathname === '/admin/api/ipsec/preview', method: 'POST', body: preview },
  ]);

  await page.goto('/admin/v2/topology?tab=ipsec');
  await page.getByRole('button', { name: 'New tunnel' }).click();
  await page.getByLabel('End A device').selectOption('1');
  await page.getByLabel('End B device').selectOption('2');
  await page.getByRole('button', { name: 'Preview the config' }).click();
  return pageErrors;
}

test('a blocked preview (ends: null) shows the findings instead of crashing', async ({ page }) => {
  const pageErrors = await openWizardAndPreview(page, {
    ends: null,
    validation: [{ severity: 'block', code: 'lan_missing', message: 'no LAN interface is selected', end: 0 }],
    psk_autogen: true,
    provisional: true,
  });

  await expect(page.getByText('no LAN interface is selected')).toBeVisible();
  await expect(page.getByText(/Nothing is rendered while a blocking finding stands/)).toBeVisible();
  await expect(page.getByText('This workspace failed to render')).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Create tunnel' })).toBeDisabled();
  expect(pageErrors).toEqual([]);
});

test('a clean preview (validation: null, auto_objects: null) renders both ends', async ({ page }) => {
  const pageErrors = await openWizardAndPreview(page, {
    ends: [
      { end: 0, vendor: 'fortigate', preview: 'config vpn ipsec phase1-interface', auto_objects: null, steps: 3 },
      { end: 1, vendor: 'opnsense', preview: 'swanctl connection', auto_objects: ['alias-a'], steps: 2 },
    ],
    validation: null,
    psk_autogen: true,
    provisional: true,
  });

  await expect(page.getByText('No findings — the configuration validates.')).toBeVisible();
  await expect(page.getByText('config vpn ipsec phase1-interface')).toBeVisible();
  await expect(page.getByText('Auto-injected objects: alias-a')).toBeVisible();
  await expect(page.getByText('This workspace failed to render')).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});
