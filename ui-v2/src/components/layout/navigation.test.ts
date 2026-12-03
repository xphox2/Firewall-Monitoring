import { describe, expect, it } from 'vitest';
import { ALL_NAV_ITEMS, navItemPath, navItemVisible, resolveV1PathForV2Location } from './navigation';

describe('resolveV1PathForV2Location', () => {
  it('keeps the device id instead of collapsing to the list page', () => {
    expect(resolveV1PathForV2Location('/devices/42')).toBe('/admin/devices/42');
    expect(resolveV1PathForV2Location('/devices/42', '?tab=config')).toBe(
      '/admin/devices/42?tab=config',
    );
  });

  it('maps workspace paths and keeps the sub-tab query', () => {
    expect(resolveV1PathForV2Location('/overview')).toBe('/admin/dashboard');
    expect(resolveV1PathForV2Location('/events', '?tab=analytics')).toBe(
      '/admin/events?tab=analytics',
    );
    expect(resolveV1PathForV2Location('/topology', '?tab=ipsec')).toBe(
      '/admin/connections?tab=ipsec',
    );
  });

  it('places the query string before a settings anchor', () => {
    expect(resolveV1PathForV2Location('/configuration/system', '?tab=audit')).toBe(
      '/admin/settings?tab=audit#users',
    );
  });

  it('falls back to the classic dashboard for unknown paths', () => {
    expect(resolveV1PathForV2Location('/nope')).toBe('/admin/dashboard');
  });
});

describe('role-filtered navigation', () => {
  const item = (id: string) => ALL_NAV_ITEMS.find((i) => i.id === id)!;

  it('shows Alerting to every role and Integrations from operator up', () => {
    expect(navItemVisible(item('config-alerting'), 'viewer')).toBe(true);
    expect(navItemVisible(item('config-integrations'), 'viewer')).toBe(false);
    expect(navItemVisible(item('config-integrations'), 'operator')).toBe(true);
    // Retention is readable by every role; the page gates the archive.
    expect(navItemVisible(item('config-storage'), 'viewer')).toBe(true);
    expect(navItemVisible(item('config-storage'), 'operator')).toBe(true);
    expect(navItemVisible(item('config-storage'), 'admin')).toBe(true);
  });

  it('hides gated items while the session is unknown', () => {
    expect(navItemVisible(item('config-integrations'), undefined)).toBe(false);
    expect(navItemVisible(item('overview'), undefined)).toBe(true);
  });

  it('lands an operator on the Integrations tab it may use', () => {
    expect(navItemPath(item('config-integrations'), 'operator')).toBe(
      '/configuration/integrations?tab=irc',
    );
    expect(navItemPath(item('config-integrations'), 'admin')).toBe('/configuration/integrations');
  });
});
