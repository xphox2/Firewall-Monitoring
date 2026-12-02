import { describe, expect, it } from 'vitest';
import { auditFilterChips, parseAuditUrl, writeAuditUrl } from './audit-url';

describe('parseAuditUrl', () => {
  it('reads the three keys', () => {
    expect(parseAuditUrl('?tab=audit&hours=6&actor=jdoe&action=%2Fadmin%2Fapi%2Fusers')).toEqual({
      hours: '6',
      actor: 'jdoe',
      action: '/admin/api/users',
    });
  });

  it('falls back to 24h for an unknown range', () => {
    expect(parseAuditUrl('?hours=5').hours).toBe('24');
    expect(parseAuditUrl('').hours).toBe('24');
    expect(parseAuditUrl('?hours=abc').hours).toBe('24');
  });
});

describe('writeAuditUrl', () => {
  it('omits defaults and keeps the other parameters', () => {
    const current = new URLSearchParams('tab=audit&hours=6&actor=old');
    expect(writeAuditUrl(current, { hours: '24', actor: '', action: '' }).toString()).toBe('tab=audit');
    expect(
      writeAuditUrl(current, { hours: '168', actor: ' jdoe ', action: 'users' }).toString(),
    ).toBe('tab=audit&hours=168&actor=jdoe&action=users');
  });

  it('round-trips', () => {
    const filters = { hours: '12', actor: 'a b', action: '/x/:id' };
    expect(parseAuditUrl(writeAuditUrl(new URLSearchParams(), filters))).toEqual(filters);
  });
});

describe('auditFilterChips', () => {
  it('lists only the non-default filters', () => {
    expect(auditFilterChips({ hours: '24', actor: '', action: '' })).toEqual([]);
    expect(auditFilterChips({ hours: '168', actor: 'jdoe', action: '' })).toEqual([
      { key: 'hours', label: 'Last 7d' },
      { key: 'actor', label: 'Actor: jdoe' },
    ]);
  });
});
