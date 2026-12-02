import { describe, expect, it } from 'vitest';
import {
  ALERT_SITE_UNASSIGNED,
  EMPTY_ALERT_URL_FILTERS,
  parseAlertUrlFilters,
  sanitizeAlertType,
  writeAlertUrlFilters,
} from './alerts-url';

const TYPES = ['CPU_HIGH', 'SFLOW_SECURITY_DIGEST'];

describe('parseAlertUrlFilters', () => {
  it('reads the filters the legacy console used', () => {
    // The key names are the legacy console's (admin-main.js:5085-5109).
    const filters = parseAlertUrlFilters(
      '?device_id=7&site_id=3&alert_type=CPU_HIGH&severity=critical&acknowledged=true',
      { alertTypes: TYPES },
    );
    expect(filters).toEqual({
      deviceId: '7',
      siteId: '3',
      severity: 'critical',
      alertType: 'CPU_HIGH',
      acknowledged: 'true',
    });
  });

  it('drops a junk value instead of passing it on', () => {
    const filters = parseAlertUrlFilters(
      '?device_id=abc&site_id=-4&severity=nope&acknowledged=maybe&alert_type=not%20a%20type',
      { alertTypes: TYPES },
    );
    expect(filters).toEqual(EMPTY_ALERT_URL_FILTERS);
  });

  it('refuses a zero or negative id', () => {
    expect(parseAlertUrlFilters('?device_id=0').deviceId).toBe('');
    expect(parseAlertUrlFilters('?device_id=-1').deviceId).toBe('');
    expect(parseAlertUrlFilters('?device_id=1.5').deviceId).toBe('');
    // The server parses ids as 32-bit unsigned integers.
    expect(parseAlertUrlFilters('?device_id=4294967295').deviceId).toBe('4294967295');
    expect(parseAlertUrlFilters('?device_id=4294967296').deviceId).toBe('');
  });

  it('keeps the unassigned site sentinel', () => {
    expect(parseAlertUrlFilters(`?site_id=${ALERT_SITE_UNASSIGNED}`).siteId).toBe(
      ALERT_SITE_UNASSIGNED,
    );
  });

  it('drops an alert type the page does not offer', () => {
    expect(parseAlertUrlFilters('?alert_type=CPU_HIGH', { alertTypes: TYPES }).alertType).toBe(
      'CPU_HIGH',
    );
    expect(parseAlertUrlFilters('?alert_type=NOPE', { alertTypes: TYPES }).alertType).toBe('');
  });

  it('accepts any well-formed type while the page does not know the list yet', () => {
    expect(parseAlertUrlFilters('?alert_type=SOMETHING_NEW').alertType).toBe('SOMETHING_NEW');
  });
});

describe('sanitizeAlertType', () => {
  it('drops a value that is not a token', () => {
    expect(sanitizeAlertType('CPU HIGH')).toBe('');
    expect(sanitizeAlertType('cpu/high')).toBe('');
    expect(sanitizeAlertType('')).toBe('');
  });
});

describe('writeAlertUrlFilters', () => {
  it('round trips the filters', () => {
    const written = writeAlertUrlFilters(
      '',
      { deviceId: '7', siteId: '3', severity: 'warning', alertType: 'CPU_HIGH', acknowledged: 'true' },
      { alertTypes: TYPES },
    );
    expect(parseAlertUrlFilters(written, { alertTypes: TYPES })).toEqual({
      deviceId: '7',
      siteId: '3',
      severity: 'warning',
      alertType: 'CPU_HIGH',
      acknowledged: 'true',
    });
  });

  it('removes a filter that was cleared', () => {
    const written = writeAlertUrlFilters('?device_id=7&severity=info', { deviceId: '' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('severity')).toBe('info');
  });

  it('keeps the page parameters and every unknown key', () => {
    const written = writeAlertUrlFilters(
      '?tab=history&alert=42&something=else&device_id=7',
      { severity: 'critical' },
    );
    expect(written.get('tab')).toBe('history');
    expect(written.get('alert')).toBe('42');
    expect(written.get('something')).toBe('else');
    expect(written.get('device_id')).toBe('7');
    expect(written.get('severity')).toBe('critical');
  });

  it('never writes a junk value', () => {
    const written = writeAlertUrlFilters('', { deviceId: 'abc', severity: 'nope' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('severity')).toBeNull();
  });
});
