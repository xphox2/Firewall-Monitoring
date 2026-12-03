import { describe, expect, it } from 'vitest';
import { aliasTarget, connectionsAliasTarget, settingsHashTarget } from './legacy-routes';

describe('settingsHashTarget', () => {
  it('maps every legacy Settings section', () => {
    expect(settingsHashTarget('#access')).toBe('/configuration/system?tab=users');
    expect(settingsHashTarget('#account')).toBe('/configuration/system?tab=profile');
    expect(settingsHashTarget('#alerting')).toBe('/configuration/alerting');
    expect(settingsHashTarget('#detection')).toBe('/configuration/alerting?tab=thresholds');
    expect(settingsHashTarget('#notifications')).toBe('/configuration/integrations');
    expect(settingsHashTarget('#reports')).toBe('/configuration/system?tab=reports');
    expect(settingsHashTarget('#display')).toBe('/configuration/system?tab=display');
    expect(settingsHashTarget('#retention')).toBe('/configuration/storage');
  });

  it('falls back to storage', () => {
    expect(settingsHashTarget('')).toBe('/configuration/storage');
    expect(settingsHashTarget(null)).toBe('/configuration/storage');
    expect(settingsHashTarget('#nope')).toBe('/configuration/storage');
    expect(settingsHashTarget('DISPLAY')).toBe('/configuration/system?tab=display');
  });
});

describe('aliasTarget', () => {
  it('keeps the incoming query', () => {
    expect(aliasTarget('/configuration/system?tab=audit', '?hours=6&actor=jdoe')).toBe(
      '/configuration/system?hours=6&actor=jdoe&tab=audit',
    );
    expect(aliasTarget('/overview?tab=noc', '')).toBe('/overview?tab=noc');
    expect(aliasTarget('/configuration/alerting', '?x=1')).toBe('/configuration/alerting?x=1');
  });

  it('lets the alias decide its own parameters', () => {
    expect(aliasTarget('/overview?tab=noc', '?tab=health&site_id=3')).toBe(
      '/overview?tab=noc&site_id=3',
    );
  });

  it('keeps the hash', () => {
    expect(aliasTarget('/topology?tab=ipsec', '', '#t5')).toBe('/topology?tab=ipsec#t5');
    expect(aliasTarget('/topology', null, '#')).toBe('/topology');
  });
});

describe('connectionsAliasTarget', () => {
  it('keeps a map focus and lands on the map', () => {
    expect(connectionsAliasTarget('', '?focus=site:3')).toBe('/topology?focus=site:3');
    expect(connectionsAliasTarget(undefined, '?focus=device:12')).toBe('/topology?focus=device:12');
    expect(connectionsAliasTarget('', '?focus=site%3Aunassigned')).toBe(
      '/topology?focus=site:unassigned',
    );
    expect(connectionsAliasTarget('', '?focus=site:3&x=1')).toBe('/topology?focus=site:3&x=1');
  });

  it('opens the connections tab without a focus', () => {
    expect(connectionsAliasTarget('', '')).toBe('/topology?tab=connections');
    expect(connectionsAliasTarget('', '?q=wan')).toBe('/topology?q=wan&tab=connections');
  });

  it('opens one connection by id', () => {
    expect(connectionsAliasTarget('42', '')).toBe('/topology?tab=connections&conn=42');
    expect(connectionsAliasTarget('42/', '?focus=site:3')).toBe('/topology?tab=connections&conn=42');
    expect(connectionsAliasTarget('a b', '')).toBe('/topology?tab=connections&conn=a+b');
  });
});
