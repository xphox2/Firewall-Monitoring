import { describe, expect, it } from 'vitest';
import {
  KEY_UNAVAILABLE_NOTICE,
  SECRET_MASK,
  buildProbeEnv,
  isRealRegistrationKey,
  issuedKeyForProbe,
} from './probe-deploy';

describe('isRealRegistrationKey', () => {
  it('rejects the redaction mask', () => {
    // The mask is truthy, so without this check the deploy modal would
    // render '********' as if it were a copyable key.
    expect(isRealRegistrationKey(SECRET_MASK)).toBe(false);
  });

  it('rejects an empty key', () => {
    expect(isRealRegistrationKey('')).toBe(false);
    expect(isRealRegistrationKey(undefined)).toBe(false);
    expect(isRealRegistrationKey(null)).toBe(false);
  });

  it('accepts a real key', () => {
    expect(isRealRegistrationKey('abc-123')).toBe(true);
  });
});

describe('buildProbeEnv', () => {
  it('composes the four variables in the legacy order', () => {
    const env = buildProbeEnv(
      { name: 'us-east-collector-01', site_id: 4, registration_key: 'secret-key' },
      'https://fwmon.example.com',
    );
    expect(env).toBe(
      [
        'PROBE_NAME=us-east-collector-01',
        'PROBE_SITE_ID=4',
        'PROBE_REGISTRATION_KEY=secret-key',
        'PROBE_SERVER_URL=https://fwmon.example.com',
      ].join('\n'),
    );
  });

  it('writes MISSING when the key is the redaction mask', () => {
    const env = buildProbeEnv({ name: 'p', site_id: 1, registration_key: SECRET_MASK }, 'https://x');
    expect(env).toContain('PROBE_REGISTRATION_KEY=MISSING');
  });

  it('writes MISSING when there is no key at all', () => {
    const env = buildProbeEnv({ name: 'p', site_id: 1 }, 'https://x');
    expect(env).toContain('PROBE_REGISTRATION_KEY=MISSING');
  });

  it('writes 0 for a probe with no site', () => {
    const env = buildProbeEnv({ name: 'p', site_id: null }, 'https://x');
    expect(env).toContain('PROBE_SITE_ID=0');
  });
});

describe('issuedKeyForProbe', () => {
  it('shows the key while the drawer is pointed at its collector', () => {
    expect(issuedKeyForProbe({ probeId: 5, key: 'the-key' }, 5)).toBe('the-key');
  });

  it('never shows a key under another collector', () => {
    // The drawer is reused for every probe: a key issued for probe 5 must
    // not render under probe 6 — that would hand out a key that does not
    // work for the collector on screen.
    expect(issuedKeyForProbe({ probeId: 5, key: 'the-key' }, 6)).toBeNull();
  });

  it('shows no key when no collector is on screen', () => {
    expect(issuedKeyForProbe({ probeId: 5, key: 'the-key' }, null)).toBeNull();
    expect(issuedKeyForProbe({ probeId: 5, key: 'the-key' }, undefined)).toBeNull();
  });

  it('shows no key when nothing was issued', () => {
    expect(issuedKeyForProbe(null, 5)).toBeNull();
    expect(issuedKeyForProbe(undefined, 5)).toBeNull();
    expect(issuedKeyForProbe({ probeId: 5, key: '' }, 5)).toBeNull();
  });
});

describe('the key notice', () => {
  it('tells the operator the key is shown once', () => {
    expect(KEY_UNAVAILABLE_NOTICE).toContain('shown once');
    expect(KEY_UNAVAILABLE_NOTICE).toContain('Regenerate Key');
  });
});
