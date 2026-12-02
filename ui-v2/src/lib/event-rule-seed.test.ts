import { describe, expect, it } from 'vitest';
import {
  clearUnknownScope,
  draftFromSeed,
  seedFromHandoff,
  seedScopeProblems,
} from './event-rule-seed';
import { buildRulePayload } from './event-rule';

describe('seedFromHandoff', () => {
  it('uses the suggested name and starts the rule enabled', () => {
    const seed = seedFromHandoff({
      action: 'suppress',
      rule: { suggested_name: 'Suppress CPU on fw-01', source: 'metric', ack_alert_id: 7 },
    });
    expect(seed.name).toBe('Suppress CPU on fw-01');
    expect(seed.enabled).toBe(true);
    expect(seed.action).toBe('suppress');
    expect(seed.ack_alert_id).toBe(7);
  });

  it('lets the hand-off action win and renames a customize rule', () => {
    const seed = seedFromHandoff({
      action: 'alert',
      rule: { suggested_name: 'Suppress CPU on fw-01', action: 'suppress' },
    });
    expect(seed.action).toBe('alert');
    expect(seed.name).toBe('Customize CPU on fw-01');
  });

  it('falls back to suppress and an empty rule', () => {
    const seed = seedFromHandoff({});
    expect(seed.action).toBe('suppress');
    expect(seed.name).toBe('');
  });
});

describe('draftFromSeed', () => {
  it('fills the editor from a suggested rule, including the expiry hours', () => {
    const draft = draftFromSeed(
      {
        name: 'Suppress 198.51.100.9',
        source: 'flow_security',
        action: 'suppress',
        match_json: '{"op":"eq","field":"source_ip","value":"198.51.100.9"}',
        expires_hours: 24,
        device_id: 4,
        profile_id: 3,
      },
      '1',
    );
    expect(draft.name).toBe('Suppress 198.51.100.9');
    expect(draft.source).toBe('flow_security');
    expect(draft.action).toBe('suppress');
    expect(draft.expiresHours).toBe('24');
    expect(draft.deviceId).toBe('4');
    expect(draft.profileId).toBe('3');
    expect(draft.rows).toEqual([{ field: 'source_ip', op: 'eq', value: '198.51.100.9' }]);
  });

  it('keeps a template that ships disabled disabled, in the default profile', () => {
    const draft = draftFromSeed(
      { name: 'Shipped rule', source: 'state', action: 'alert', enabled: false, priority: 900 },
      '1',
    );
    expect(draft.enabled).toBe(false);
    expect(draft.priority).toBe('900');
    expect(draft.profileId).toBe('1');
    expect(buildRulePayload(draft).enabled).toBe(false);
  });

  it('leaves the rule permanent without expiry hours', () => {
    expect(draftFromSeed({ name: 'x' }, '1').expiresHours).toBe('');
  });
});

describe('scope that cannot be pre-selected', () => {
  const lists = {
    devices: [{ id: 1 }, { id: 2, retired_at: '2026-01-01T00:00:00Z' }],
    sites: [{ id: 10 }],
    profiles: [{ id: 1 }],
  };

  it('reports nothing when every scope is offered', () => {
    expect(seedScopeProblems({ device_id: 1, site_id: 10, profile_id: 1 }, lists)).toEqual([]);
  });

  it('reports a device the list does not offer, and a retired one', () => {
    expect(seedScopeProblems({ device_id: 9 }, lists)).toHaveLength(1);
    expect(seedScopeProblems({ device_id: 2 }, lists)[0]).toContain('device');
  });

  it('reports the site and the profile', () => {
    const problems = seedScopeProblems({ site_id: 99, profile_id: 5 }, lists);
    expect(problems).toHaveLength(2);
    expect(problems[0]).toContain('site');
    expect(problems[1]).toContain('profile');
  });

  it('drops the unknown scope so the editor shows what will be saved', () => {
    const cleared = clearUnknownScope({ device_id: 9, site_id: 10, profile_id: 5 }, lists);
    expect(cleared.device_id).toBeNull();
    expect(cleared.site_id).toBe(10);
    expect(cleared.profile_id).toBeUndefined();
  });
});
