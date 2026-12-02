import { describe, expect, it } from 'vitest';
import {
  buildAlertDeepLink,
  parseAlertHash,
  parseAlertParam,
  rewriteLegacyAlertHash,
} from './alert-link';

describe('parseAlertHash', () => {
  it('reads the legacy #alert/<id> hash', () => {
    expect(parseAlertHash('#alert/42')).toBe(42);
    expect(parseAlertHash('#alert/7')).toBe(7);
  });

  it('rejects anything that is not an alert id', () => {
    expect(parseAlertHash('#alert/0')).toBeNull();
    expect(parseAlertHash('#alert/abc')).toBeNull();
    expect(parseAlertHash('#alert/42/extra')).toBeNull();
    expect(parseAlertHash('#alert/-1')).toBeNull();
    expect(parseAlertHash('#settings')).toBeNull();
    expect(parseAlertHash('')).toBeNull();
    expect(parseAlertHash(undefined)).toBeNull();
  });
});

describe('parseAlertParam', () => {
  it('reads the ?alert=<id> parameter', () => {
    expect(parseAlertParam('42')).toBe(42);
    expect(parseAlertParam(' 42 ')).toBe(42);
  });

  it('rejects a malformed id', () => {
    expect(parseAlertParam('0')).toBeNull();
    expect(parseAlertParam('abc')).toBeNull();
    expect(parseAlertParam('42abc')).toBeNull();
    expect(parseAlertParam('')).toBeNull();
    expect(parseAlertParam(null)).toBeNull();
  });
});

describe('buildAlertDeepLink', () => {
  it('builds the query deep link under the router base', () => {
    expect(buildAlertDeepLink('/admin/v2', 42)).toBe('/admin/v2/alerts?alert=42');
    expect(buildAlertDeepLink('/admin/v2/', 42)).toBe('/admin/v2/alerts?alert=42');
    expect(buildAlertDeepLink('/static/v2', 7)).toBe('/static/v2/alerts?alert=7');
  });
});

describe('rewriteLegacyAlertHash', () => {
  it('turns the old hash into the new deep link', () => {
    expect(rewriteLegacyAlertHash('#alert/42', '/admin/v2')).toBe(
      '/admin/v2/alerts?alert=42',
    );
  });

  it('leaves a hash that is not an alert hash alone', () => {
    expect(rewriteLegacyAlertHash('#notifications', '/admin/v2')).toBeNull();
    expect(rewriteLegacyAlertHash('', '/admin/v2')).toBeNull();
  });
});
