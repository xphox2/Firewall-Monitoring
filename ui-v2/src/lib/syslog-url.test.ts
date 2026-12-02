import { describe, expect, it } from 'vitest';
import {
  EMPTY_SYSLOG_URL_FILTERS,
  SYSLOG_DEFAULT_HOURS,
  parseSyslogUrlFilters,
  sanitizeHours,
  sanitizeSearch,
  writeSyslogUrlFilters,
} from './syslog-url';

describe('parseSyslogUrlFilters', () => {
  it('reads the filters the legacy console used', () => {
    // The key names are the legacy console's (admin-main.js:5060-5083).
    const filters = parseSyslogUrlFilters(
      '?hours=168&device_id=7&probe_id=3&severity=4&search=firewall',
    );
    expect(filters).toEqual({
      hours: 168,
      deviceId: '7',
      probeId: '3',
      severity: '4',
      search: 'firewall',
    });
  });

  it('opens with the default window', () => {
    expect(parseSyslogUrlFilters('').hours).toBe(SYSLOG_DEFAULT_HOURS);
    expect(parseSyslogUrlFilters('')).toEqual(EMPTY_SYSLOG_URL_FILTERS);
  });

  it('drops a junk value instead of passing it on', () => {
    const filters = parseSyslogUrlFilters(
      '?device_id=abc&probe_id=-4&severity=9&hours=0&search=%20%20',
    );
    expect(filters.deviceId).toBe('');
    expect(filters.probeId).toBe('');
    expect(filters.severity).toBe('');
    expect(filters.hours).toBe(SYSLOG_DEFAULT_HOURS);
    expect(filters.search).toBe('');
  });

  it('refuses a zero or negative id', () => {
    expect(parseSyslogUrlFilters('?device_id=0').deviceId).toBe('');
    expect(parseSyslogUrlFilters('?device_id=-1').deviceId).toBe('');
    expect(parseSyslogUrlFilters('?device_id=1.5').deviceId).toBe('');
  });

  it('bounds the window to the year the server accepts', () => {
    expect(parseSyslogUrlFilters('?hours=99999').hours).toBe(8760);
    expect(parseSyslogUrlFilters('?hours=0.5').hours).toBe(1);
  });
});

describe('sanitizeHours', () => {
  it('keeps a positive number of hours', () => {
    expect(sanitizeHours('24')).toBe(24);
    expect(sanitizeHours(' 6 ')).toBe(6);
  });

  it('falls back when the value is not a number', () => {
    expect(sanitizeHours('abc')).toBe(24);
    expect(sanitizeHours('-3')).toBe(24);
    expect(sanitizeHours('')).toBe(24);
    expect(sanitizeHours(null, 6)).toBe(6);
  });
});

describe('sanitizeSearch', () => {
  it('trims and drops control characters', () => {
    expect(sanitizeSearch('  firewall  ')).toBe('firewall');
    expect(sanitizeSearch('a\u0007b')).toBe('a b');
  });
});

describe('writeSyslogUrlFilters', () => {
  it('round trips the filters', () => {
    const written = writeSyslogUrlFilters('', {
      hours: 168,
      deviceId: '7',
      probeId: '3',
      severity: '4',
      search: 'firewall',
    });
    expect(parseSyslogUrlFilters(written)).toEqual({
      hours: 168,
      deviceId: '7',
      probeId: '3',
      severity: '4',
      search: 'firewall',
    });
  });

  it('removes a filter that was cleared', () => {
    const written = writeSyslogUrlFilters('?device_id=7&severity=4', { deviceId: '' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('severity')).toBe('4');
  });

  it('omits the default window so the URL stays clean', () => {
    const written = writeSyslogUrlFilters('?hours=168', { hours: 24 });
    expect(written.get('hours')).toBeNull();
  });

  it('keeps the page parameters and every unknown key', () => {
    const written = writeSyslogUrlFilters('?tab=x&something=else&device_id=7', {
      severity: '4',
    });
    expect(written.get('tab')).toBe('x');
    expect(written.get('something')).toBe('else');
    expect(written.get('device_id')).toBe('7');
    expect(written.get('severity')).toBe('4');
  });

  it('never writes a junk value', () => {
    const written = writeSyslogUrlFilters('', { deviceId: 'abc', severity: 'nope' });
    expect(written.get('device_id')).toBeNull();
    expect(written.get('severity')).toBeNull();
  });
});
