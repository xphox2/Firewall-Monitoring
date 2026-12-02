import { describe, expect, it } from 'vitest';
import {
  passkeyAvailability,
  passkeyCreateError,
  passkeyOriginAllowed,
  passkeySyncLabel,
} from './passkey-config';

describe('passkeyAvailability', () => {
  it('reads the server answer', () => {
    expect(passkeyAvailability({ enabled: true }, false)).toBe('enabled');
    expect(passkeyAvailability({ enabled: false }, false)).toBe('disabled');
  });

  it('is unknown without an answer', () => {
    expect(passkeyAvailability(undefined, false)).toBe('unknown');
    expect(passkeyAvailability(undefined, true)).toBe('unknown');
    expect(passkeyAvailability({} as never, false)).toBe('unknown');
  });
});

describe('passkeyOriginAllowed', () => {
  const config = { enabled: true, origins: ['https://fw.example.com'] };
  it('matches the configured origins', () => {
    expect(passkeyOriginAllowed(config, 'https://fw.example.com')).toBe(true);
    expect(passkeyOriginAllowed(config, 'https://FW.example.com/')).toBe(true);
    expect(passkeyOriginAllowed(config, 'https://198.51.100.7')).toBe(false);
  });

  it('does not refuse when the server names no origins', () => {
    expect(passkeyOriginAllowed({ enabled: true, origins: null }, 'https://x.example')).toBe(true);
    expect(passkeyOriginAllowed(undefined, 'https://x.example')).toBe(true);
  });
});

describe('passkeyCreateError', () => {
  it('treats a cancelled prompt as silent', () => {
    expect(passkeyCreateError({ name: 'NotAllowedError' }).silent).toBe(true);
    expect(passkeyCreateError({ name: 'AbortError' }).silent).toBe(true);
  });

  it('explains a duplicate authenticator', () => {
    expect(passkeyCreateError({ name: 'InvalidStateError' })).toEqual({
      silent: false,
      message: 'This authenticator already holds a passkey for your account.',
    });
  });

  it('passes other messages through', () => {
    expect(passkeyCreateError(new Error('boom')).message).toBe('boom');
    expect(passkeyCreateError(null).message).toBe('Passkey registration failed');
  });
});

describe('passkeySyncLabel', () => {
  it('has three states', () => {
    expect(passkeySyncLabel({ backup_eligible: true, backup_state: true })).toBe('Synced');
    expect(passkeySyncLabel({ backup_eligible: true })).toBe('Can sync (not backed up yet)');
    expect(passkeySyncLabel({})).toBe('This device only');
  });
});
