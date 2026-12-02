import { expect, test } from '@playwright/test';
import { installApiMocks, type ApiHandler } from './mocks';
import { dataRow } from './helpers';

/**
 * The IRC bots tab.
 *
 * What an operator depends on: why a server is in the error state, a
 * connection test that does not need a save first, and a Send form that
 * offers only where a message can actually go.
 */

const SERVERS = [
  {
    id: 1,
    name: 'Example IRC',
    server_host: 'irc.example.com',
    server_port: 6697,
    use_tls: true,
    nick: 'fwmon-bot',
    username: 'fwmon',
    real_name: 'Firewall Monitor Bot',
    sasl_enabled: false,
    enabled: true,
    status: 'connected',
    channels: [{ id: 10, server_id: 1, channel_name: '#noc', status: 'joined' }],
  },
  {
    id: 2,
    name: 'Broken IRC',
    server_host: 'irc2.example.com',
    server_port: 6697,
    use_tls: true,
    nick: 'fwmon-bot',
    username: 'fwmon',
    real_name: 'Firewall Monitor Bot',
    sasl_enabled: false,
    enabled: true,
    status: 'error',
    last_error: 'SASL authentication failed',
    channels: [],
  },
];

const CHANNELS = [
  { id: 10, server_id: 1, channel_name: '#noc', status: 'joined', auto_join: true, send_alerts: true, send_status: false, enabled: true },
  { id: 11, server_id: 1, channel_name: '#ops', status: 'pending', auto_join: true, send_alerts: false, send_status: false, enabled: true },
  { id: 12, server_id: 2, channel_name: '#other', status: 'joined', auto_join: true, send_alerts: false, send_status: false, enabled: true },
];

function ircMocks(extra: ApiHandler[] = []): ApiHandler[] {
  return [
    ...extra,
    { match: (url: URL) => url.pathname === '/admin/api/irc/servers', method: 'GET', body: SERVERS },
    { match: (url: URL) => url.pathname === '/admin/api/irc/channels', method: 'GET', body: CHANNELS },
    { match: (url: URL) => url.pathname === '/admin/api/irc/commands', method: 'GET', body: [] },
  ];
}

test('a server in the error state says why', async ({ page }) => {
  await installApiMocks(page, ircMocks());
  await page.goto('/admin/v2/configuration/integrations?tab=irc');
  await expect(dataRow(page, 'Broken IRC').getByText('Error: SASL authentication failed')).toBeVisible();
});

test('the server form tests the connection without saving, with the fields the handler binds', async ({
  page,
}) => {
  const tests: Array<Record<string, unknown>> = [];
  const saves: string[] = [];
  await installApiMocks(
    page,
    ircMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/irc/servers/test',
        method: 'POST',
        onRequest: (request) => {
          tests.push(request.postDataJSON() as Record<string, unknown>);
          return { success: false, message: 'Failed to connect: connection refused' };
        },
      },
      {
        match: (url: URL) => url.pathname === '/admin/api/irc/servers',
        method: 'POST',
        onRequest: () => {
          saves.push('save');
          return { id: 3 };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/configuration/integrations?tab=irc');
  await page.getByRole('button', { name: 'Add IRC Server' }).click();

  const testButton = page.getByRole('button', { name: 'Test connection' });
  // No host yet: nothing to dial.
  await expect(testButton).toBeDisabled();
  await page.getByLabel('Hostname').fill('irc.example.net');
  await page.getByLabel('Server password').fill('example-server-password');
  await testButton.click();

  await expect(page.getByText('Connection test failed')).toBeVisible();
  await expect(page.getByText('Failed to connect: connection refused')).toBeVisible();
  expect(tests).toHaveLength(1);
  expect(tests[0]).toMatchObject({
    server_host: 'irc.example.net',
    server_port: 6697,
    use_tls: true,
    nick: 'fwmon-bot',
    // The handler binds `password`, not the model's `server_password`.
    password: 'example-server-password',
  });
  expect(tests[0]).not.toHaveProperty('server_password');
  // A test is not a save.
  expect(saves).toEqual([]);
});

test('Send offers only connected servers and their joined channels', async ({ page }) => {
  const sent: Array<Record<string, unknown>> = [];
  await installApiMocks(
    page,
    ircMocks([
      {
        match: (url: URL) => url.pathname === '/admin/api/irc/send',
        method: 'POST',
        onRequest: (request) => {
          sent.push(request.postDataJSON() as Record<string, unknown>);
          return { ok: true };
        },
      },
    ]),
  );

  await page.goto('/admin/v2/configuration/integrations?tab=irc');

  const server = page.getByLabel('Server to send through');
  await expect(server.locator('option')).toHaveCount(1);
  await expect(server.locator('option')).toHaveText(/Example IRC/);

  const channel = page.getByLabel('Channel to send to');
  // The placeholder plus the one joined channel of that server.
  await expect(channel.locator('option')).toHaveCount(2);
  await channel.selectOption('#noc');
  await page.getByLabel('Message text').fill('maintenance at 22:00 UTC');
  await page.getByRole('button', { name: 'Send to Channel' }).click();

  await expect.poll(() => sent).toEqual([
    { server_id: 1, channel: '#noc', message: 'maintenance at 22:00 UTC' },
  ]);
});
