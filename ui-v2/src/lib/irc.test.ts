import { describe, expect, it } from 'vitest';
import {
  IRC_SECRET_MASK,
  ircStatusTone,
  ircTestBlocker,
  ircTestBody,
  ircTestOmitsStoredSecret,
  joinedChannels,
  sendableServers,
  statusIntervalMinutes,
  statusIntervalSeconds,
} from './irc';

describe('ircTestBody', () => {
  it('sends the server password as `password`, the field the handler binds', () => {
    const body = ircTestBody({
      server_host: ' irc.example.com ',
      server_port: 6697,
      use_tls: true,
      nick: ' fwmon-bot ',
      username: 'fwmon',
      server_password: 'hunter2',
      sasl_enabled: true,
      sasl_username: 'bot',
      sasl_password: 'sasl-secret',
    });
    expect(body).toEqual({
      server_host: 'irc.example.com',
      server_port: 6697,
      use_tls: true,
      nick: 'fwmon-bot',
      username: 'fwmon',
      password: 'hunter2',
      sasl_enabled: true,
      sasl_username: 'bot',
      sasl_password: 'sasl-secret',
    });
    expect(body).not.toHaveProperty('server_password');
  });

  it('never sends the redaction mask as a credential', () => {
    const body = ircTestBody({
      server_host: 'irc.example.com',
      nick: 'bot',
      server_password: IRC_SECRET_MASK,
      sasl_enabled: true,
      sasl_password: IRC_SECRET_MASK,
    });
    expect(body.password).toBe('');
    expect(body.sasl_password).toBe('');
  });
});

describe('ircTestBlocker', () => {
  it('requires the host and the nick, and a port in range', () => {
    expect(ircTestBlocker({ nick: 'bot' })).toMatch(/host/);
    expect(ircTestBlocker({ server_host: 'irc.example.com' })).toMatch(/nick/);
    expect(ircTestBlocker({ server_host: 'irc.example.com', nick: 'bot', server_port: 70000 })).toMatch(
      /port/,
    );
    expect(ircTestBlocker({ server_host: 'irc.example.com', nick: 'bot', server_port: 6667 })).toBeNull();
  });
});

describe('ircTestOmitsStoredSecret', () => {
  it('is true when a masked secret would be left out of the test', () => {
    expect(ircTestOmitsStoredSecret({ server_password: IRC_SECRET_MASK })).toBe(true);
    expect(ircTestOmitsStoredSecret({ sasl_enabled: true, sasl_password: IRC_SECRET_MASK })).toBe(true);
    // SASL off: its stored password is not part of the test at all.
    expect(ircTestOmitsStoredSecret({ sasl_enabled: false, sasl_password: IRC_SECRET_MASK })).toBe(false);
    expect(ircTestOmitsStoredSecret({ server_password: 'typed' })).toBe(false);
  });
});

describe('ircStatusTone', () => {
  it('maps the bot states to colour families', () => {
    expect(ircStatusTone('connected')).toBe('ok');
    expect(ircStatusTone('joined')).toBe('ok');
    expect(ircStatusTone('connecting')).toBe('warn');
    expect(ircStatusTone('error')).toBe('crit');
    expect(ircStatusTone('disconnected')).toBe('mute');
    expect(ircStatusTone(undefined)).toBe('mute');
  });
});

describe('send targets', () => {
  const servers = [
    { id: 1, status: 'connected' },
    { id: 2, status: 'error' },
  ];
  const channels = [
    { id: 1, server_id: 1, channel_name: '#noc', status: 'joined' },
    { id: 2, server_id: 1, channel_name: '#ops', status: 'pending' },
    { id: 3, server_id: 2, channel_name: '#other', status: 'joined' },
  ];

  it('offers only connected servers', () => {
    expect(sendableServers(servers).map((s) => s.id)).toEqual([1]);
    expect(sendableServers(null)).toEqual([]);
  });

  it('offers only the joined channels of the chosen server', () => {
    expect(joinedChannels(channels, 1).map((c) => c.channel_name)).toEqual(['#noc']);
    expect(joinedChannels(null, 1)).toEqual([]);
  });
});

describe('status interval', () => {
  it('is edited in minutes and stored in seconds', () => {
    expect(statusIntervalMinutes(300)).toBe(5);
    expect(statusIntervalMinutes(30)).toBe(1);
    expect(statusIntervalMinutes(undefined)).toBe(5);
    expect(statusIntervalSeconds(5)).toBe(300);
    expect(statusIntervalSeconds('10')).toBe(600);
    expect(statusIntervalSeconds(0)).toBe(60);
    expect(statusIntervalSeconds(99999)).toBe(1440 * 60);
  });
});
