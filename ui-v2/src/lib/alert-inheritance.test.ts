import { describe, expect, it } from 'vitest';
import { effectiveConfigQuery, inheritanceHint } from './alert-inheritance';

describe('effectiveConfigQuery', () => {
  it('asks by device id for a device and by site id for a site', () => {
    expect(effectiveConfigQuery('device', 7, 'CPU_HIGH')).toBe('alert_type=CPU_HIGH&device_id=7');
    expect(effectiveConfigQuery('site', 3, 'SESSIONS_HIGH')).toBe(
      'alert_type=SESSIONS_HIGH&site_id=3',
    );
  });
});

describe('inheritanceHint', () => {
  it('has nothing to say before the answer arrives', () => {
    expect(inheritanceHint(null, 'device', 'CPU_HIGH')).toBeNull();
  });

  it('has nothing to say for an answer that is not the server shape', () => {
    // An empty answer must not read as "no threshold set".
    expect(inheritanceHint([] as never, 'device', 'CPU_HIGH')).toBeNull();
    expect(inheritanceHint({}, 'device', 'CPU_HIGH')).toBeNull();
  });

  it('names the layer an inherited value comes from', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 80, mode: 'static' }, provenance: { threshold: 'global' } },
        'device',
        'CPU_HIGH',
      ),
    ).toEqual({ text: 'Inherits 80% from Global', tone: 'plain' });
  });

  it('says "Overridden here" for a value set at the layer the form edits', () => {
    const config = { effective: { threshold: 85 }, provenance: { threshold: 'device' } };
    expect(inheritanceHint(config, 'device', 'MEMORY_HIGH')).toEqual({
      text: 'Overridden here: 85%',
      tone: 'override',
    });
    // The same answer read from the SITE form is an inherited value.
    expect(inheritanceHint(config, 'site', 'MEMORY_HIGH')?.text).toBe('Inherits 85% from Device');
  });

  it('formats a session threshold as a count, not a percentage', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 250000 }, provenance: { threshold: 'site' } },
        'device',
        'SESSIONS_HIGH',
      )?.text,
    ).toBe(`Inherits ${(250000).toLocaleString()} from Site`);
  });

  it('names the rule that sets the value', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 90 }, provenance: { threshold: 'rule', rule_name: 'Core CPU' } },
        'device',
        'CPU_HIGH',
      ),
    ).toEqual({ text: 'Set by rule “Core CPU”: 90%', tone: 'rule' });
  });

  it('says nothing fires when the scope is disabled, in maintenance or suppressed', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 80 }, provenance: { alerts_disabled: true } },
        'device',
        'CPU_HIGH',
      ),
    ).toEqual({ text: 'Alerts disabled for this scope', tone: 'disabled' });
    expect(
      inheritanceHint(
        { effective: { threshold: 80, in_maintenance: true }, provenance: {} },
        'device',
        'CPU_HIGH',
      )?.tone,
    ).toBe('disabled');
    expect(
      inheritanceHint(
        { effective: { threshold: 80 }, provenance: { suppressed_by_rule: true, rule_name: 'Quiet' } },
        'device',
        'CPU_HIGH',
      ),
    ).toEqual({ text: 'Suppressed by rule “Quiet”', tone: 'rule' });
  });

  it('never calls a zero static threshold an inherited value', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 0, mode: 'static' }, provenance: { threshold: 'global' } },
        'device',
        'DISK_HIGH',
      )?.text,
    ).toBe('No threshold set — won’t fire');
  });

  it('marks a zscore threshold as a floor', () => {
    expect(
      inheritanceHint(
        { effective: { threshold: 70, mode: 'zscore' }, provenance: { threshold: 'policy' } },
        'device',
        'CPU_HIGH',
      )?.text,
    ).toBe('Inherits 70% from Policy · zscore (floor)');
  });
});
