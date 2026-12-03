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
  await expect(page.getByText('Unexpected Application Error')).toHaveCount(0);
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
  await expect(page.getByText('Unexpected Application Error')).toHaveCount(0);
  expect(pageErrors).toEqual([]);
});

// The same trap on the same page: "Find on device" reads `found.length` and
// `unresolved.length`, and the server sent both as null for a failed probe and
// for a device that holds nothing of the tunnel's.
for (const scenario of [
  {
    name: 'a clean device',
    report: { tunnel_id: 7, end: 1, status: 'complete', found: null, unresolved: null, captures: {}, note: 'it may already be clean' },
    toast: 'The device reports no object for fwm-e2e',
  },
  {
    name: 'a failed probe',
    report: { tunnel_id: 7, end: 1, status: 'failed', found: null, unresolved: null, captures: {}, note: 'the device is unreachable' },
    toast: 'The device could not be searched for fwm-e2e',
  },
]) {
  test(`Find on device with ${scenario.name} (found: null) does not crash`, async ({ page }) => {
    const pageErrors: string[] = [];
    page.on('pageerror', (error) => pageErrors.push(error.message));

    await installApiMocks(page, [
      { match: (url) => url.pathname === '/admin/api/devices', body: DEVICES },
      {
        match: (url) => url.pathname === '/admin/api/ipsec/tunnels',
        method: 'GET',
        body: [{ id: 7, name: 'fwm-e2e', status: 'up', a_device_id: 1, b_device_id: 2, a_vendor: 'fortigate', b_vendor: 'opnsense' }],
      },
      { match: (url) => url.pathname === '/admin/api/ipsec/tunnels/7/discover', method: 'GET', body: scenario.report },
    ]);

    await page.goto('/admin/v2/topology?tab=ipsec');
    await page.getByRole('button', { name: 'Find on device' }).click();
    await expect(page.getByText(scenario.toast)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText('This workspace failed to render')).toHaveCount(0);
    await expect(page.getByText('Unexpected Application Error')).toHaveCount(0);
    expect(pageErrors).toEqual([]);
  });
}

const HINTS_A = {
  interfaces: [
    { name: 'wan1', type_name: 'ethernet', status: 'up', is_lan: false, addresses: [{ ip: '203.0.113.9', cidr: '203.0.113.9/30', public: true }] },
    { name: 'port2', type_name: 'ethernet', status: 'up', is_lan: true, addresses: [{ ip: '192.0.2.1', cidr: '192.0.2.1/25' }] },
  ],
  lan_subnets: ['192.0.2.0/25'],
  suggested_egress: 'wan1',
  suggested_peer_ip: '203.0.113.9',
  wan_ip: '203.0.113.9',
};

async function openWizardWithHints(page: Page, preview: unknown) {
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices', body: DEVICES },
    { match: (url) => url.pathname === '/admin/api/ipsec/tunnels', method: 'GET', body: [] },
    { match: (url) => url.pathname === '/admin/api/devices/1/ipsec-hints', body: HINTS_A },
    {
      match: (url) => url.pathname === '/admin/api/devices/2/ipsec-hints',
      body: { interfaces: [], lan_subnets: ['198.51.100.0/24'] },
    },
    { match: (url) => url.pathname === '/admin/api/ipsec/preview', method: 'POST', body: preview },
  ]);
  await page.goto('/admin/v2/topology?tab=ipsec');
  await page.getByRole('button', { name: 'New tunnel' }).click();
  await page.getByLabel('End A device').selectOption('1');
  await page.getByLabel('End B device').selectOption('2');
  // Both devices' hints have landed: the design will not change under a preview.
  await expect(page.getByLabel('End A public address', { exact: true })).toHaveValue('203.0.113.9');
  await expect(page.getByRole('textbox', { name: 'Protected subnets' }).nth(1)).toHaveValue(
    '198.51.100.0/24',
  );
}

test('the peer address and the egress interface are picked from the device, with Custom…', async ({ page }) => {
  await openWizardWithHints(page, { ends: [], validation: null, psk_autogen: true, provisional: true });

  const peer = page.getByLabel('End A public address', { exact: true });
  await expect(peer).toHaveValue('203.0.113.9');
  await expect(peer.locator('option')).toContainText(['— select —', '203.0.113.9 — wan1 (WAN)', '192.0.2.1 — port2 (LAN)', 'Custom…']);
  await expect(page.getByLabel('End A egress interface', { exact: true })).toHaveValue('wan1');

  // Any other address is typed under Custom… and kept.
  await peer.selectOption({ label: 'Custom…' });
  const custom = page.getByLabel('End A public address (custom)');
  await custom.fill('198.51.100.77');
  await expect(custom).toHaveValue('198.51.100.77');

  // A device that reported nothing goes straight to the text field.
  await expect(page.getByLabel('End B public address (custom)')).toBeVisible();
});

test('findings sit on the field they are about, and the tabs say block from warning', async ({ page }) => {
  await openWizardWithHints(page, {
    ends: null,
    validation: [
      { severity: 'block', code: 'peer_unroutable', message: 'the peer address is not routable', end: 0 },
      { severity: 'warn', code: 'weak_dhgroup', message: 'the DH group is weak' },
    ],
    psk_autogen: true,
    provisional: true,
  });
  await page.getByRole('button', { name: 'Preview the config' }).click();

  const design = page.getByRole('tab', { name: /1 · Design/ });
  await expect(design).toContainText('2');
  await expect(design).toContainText('at least one blocking');
  await design.click();
  const peer = page.getByLabel('End A public address', { exact: true });
  await expect(peer).toHaveAttribute('aria-invalid', 'true');
  await expect(page.getByText('the peer address is not routable')).toBeVisible();
  // A tunnel-wide finding with no field of its own sits on the tunnel card.
  await expect(page.getByText('the DH group is weak')).toBeVisible();
});

test('the Paths view draws the link: address, out via, and the IKE version and mode', async ({ page }) => {
  await openWizardWithHints(page, { ends: [], validation: null, psk_autogen: true, provisional: true });
  await page.getByRole('button', { name: 'Next: Paths' }).click();

  const link = page.getByRole('figure');
  await expect(link).toContainText('FW-A');
  await expect(link).toContainText('203.0.113.9');
  await expect(link).toContainText('out via wan1');
  await expect(link).toContainText('FW-B');
  await expect(link).toContainText(/ikev\d · (route|policy)-based/);
});

test('Deploy shows the stored findings as information and lists the ones the server refused on', async ({ page }) => {
  const deployCalls: string[] = [];
  await installApiMocks(page, [
    { match: (url) => url.pathname === '/admin/api/devices', body: DEVICES },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/tunnels',
      method: 'GET',
      body: [{ id: 7, name: 'fwm-e2e', status: 'draft', a_device_id: 1, b_device_id: 2, a_vendor: 'fortigate', b_vendor: 'opnsense' }],
    },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/tunnels/7',
      method: 'GET',
      body: {
        status: 'draft',
        intent: { ends: [] },
        validation: [
          { severity: 'block', code: 'subnet_overlap', message: 'protected networks overlap' },
          { severity: 'warn', code: 'dpd_off', message: 'dead peer detection is off' },
        ],
      },
    },
    {
      match: (url) => url.pathname === '/admin/api/ipsec/tunnels/7/deploy',
      method: 'POST',
      raw: (request) => {
        deployCalls.push(request.url());
        return {
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({
            success: false,
            error: 'tunnel has blocking validation findings — resolve them before deploying',
            data: {
              validation: [
                { severity: 'block', code: 'id_fqdn_charset', message: 'the identity must not contain a colon', end: 0 },
                { severity: 'warn', code: 'dpd_off', message: 'dead peer detection is off' },
              ],
            },
          }),
        };
      },
    },
  ]);

  await page.goto('/admin/v2/topology?tab=ipsec');
  await page.getByRole('button', { name: 'Deploy', exact: true }).first().click();
  const dialog = page.getByRole('dialog');
  // The stored tunnel's blocking finding is shown, but does not hold Deploy
  // back: the deploy re-validates after its own identity coercion.
  await expect(dialog.getByTestId('ipsec-deploy-precheck')).toContainText('protected networks overlap');
  await expect(dialog.getByText('dead peer detection is off')).toHaveCount(0);
  const confirm = dialog.getByRole('button', { name: 'Deploy tunnel' });
  await expect(confirm).toBeEnabled();
  await confirm.click();

  // The server refused: its own findings are listed, warnings left out.
  const refused = page.getByTestId('ipsec-op-refused-findings');
  await expect(refused).toContainText('End A');
  await expect(refused).toContainText('the identity must not contain a colon');
  await expect(refused).toContainText('Nothing was written');
  await expect(refused.getByText('dead peer detection is off')).toHaveCount(0);
  expect(deployCalls).toHaveLength(1);
});
