import { describe, expect, it } from 'vitest';
import {
  EMPTY_TRAPS_URL_FILTERS,
  parseTrapsUrlFilters,
  writeTrapsUrlFilters,
} from './traps-url';

describe('parseTrapsUrlFilters', () => {
  it('reads the filters the legacy console used', () => {
    // The key names are the legacy console's (admin-main.js:5111-5129).
    const filters = parseTrapsUrlFilters('?hours=168&severity=critical&trap_type=LINK_DOWN');
    expect(filters).toEqual({
      hours: 168,
      deviceId: '',
      trapType: 'LINK_DOWN',
      severity: 'critical',
    });
  });

  it('opens with no filter at all', () => {
    expect(parseTrapsUrlFilters('')).toEqual(EMPTY_TRAPS_URL_FILTERS);
  });

  it('drops a junk value instead of passing it on', () => {
    const filters = parseTrapsUrlFilters('?device_id=abc&hours=-1');
    expect(filters.deviceId).toBe('');
    expect(filters.hours).toBe(24);
  });
});

describe('writeTrapsUrlFilters', () => {
  it('round trips the filters', () => {
    const written = writeTrapsUrlFilters('', {
      hours: 720,
      deviceId: '7',
      trapType: 'LINK_DOWN',
      severity: 'critical',
    });
    expect(parseTrapsUrlFilters(written)).toEqual({
      hours: 720,
      deviceId: '7',
      trapType: 'LINK_DOWN',
      severity: 'critical',
    });
  });

  it('removes a filter that was cleared', () => {
    const written = writeTrapsUrlFilters('?trap_type=LINK_DOWN&severity=critical', {
      trapType: '',
    });
    expect(written.get('trap_type')).toBeNull();
    expect(written.get('severity')).toBe('critical');
  });

  it('omits the default window so the URL stays clean', () => {
    const written = writeTrapsUrlFilters('?hours=168', { hours: 24 });
    expect(written.get('hours')).toBeNull();
  });

  it('keeps the page parameters and every unknown key', () => {
    const written = writeTrapsUrlFilters('?something=else&device_id=7', { severity: 'warning' });
    expect(written.get('something')).toBe('else');
    expect(written.get('device_id')).toBe('7');
    expect(written.get('severity')).toBe('warning');
  });
});
