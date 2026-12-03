import { describe, expect, it } from 'vitest';
import { ALL_NAV_ITEMS, navItemPath, navItemVisible } from './navigation';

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
