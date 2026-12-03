import { describe, expect, it } from 'vitest';
import {
  featureLabel,
  normaliseCapabilityCatalogue,
  normaliseFleetCapability,
  verdictCounts,
  verdictExplanation,
  verdictTone,
} from './fleet-capabilities';

describe('normaliseCapabilityCatalogue', () => {
  it('lists the features sorted, with their fields', () => {
    const c = normaliseCapabilityCatalogue({
      features: { user_attribution: ['user'], deny_analytics: ['action', 'src_ip', 'dst_ip'] },
      window_hours: 24,
    });
    expect(c.features.map((f) => f.name)).toEqual(['deny_analytics', 'user_attribution']);
    expect(c.features[0]!.fields).toEqual(['action', 'src_ip', 'dst_ip']);
    expect(c.windowHours).toBe(24);
  });

  it('survives an empty or wrong answer', () => {
    expect(normaliseCapabilityCatalogue([]).features).toEqual([]);
    expect(normaliseCapabilityCatalogue({ features: null }).windowHours).toBe(24);
  });
});

describe('normaliseFleetCapability', () => {
  const fleet = normaliseFleetCapability({
    feature: 'dns_visibility',
    fields: ['dns_qname'],
    window_hours: 24,
    devices: [
      { device_id: 1, name: 'fw-a', vendor: 'fortigate', state: 'supported' },
      { device_id: 2, name: 'fw-b', vendor: 'opnsense', state: 'unsupported', fields: ['dns_qname'] },
      { device_id: 3, name: 'fw-c', vendor: 'fortigate', state: 'inactive', fields: null },
      { device_id: 0, name: 'bad' },
    ],
  });

  it('keeps the real devices and normalises null fields', () => {
    expect(fleet.devices.map((d) => d.deviceId)).toEqual([1, 2, 3]);
    expect(fleet.devices[2]!.fields).toEqual([]);
  });

  it('counts every verdict, the empty ones included', () => {
    expect(verdictCounts(fleet.devices)).toEqual([
      { state: 'supported', count: 1 },
      { state: 'degraded', count: 0 },
      { state: 'inactive', count: 1 },
      { state: 'unsupported', count: 1 },
    ]);
  });

  it('explains a verdict in the operator\'s terms', () => {
    expect(verdictExplanation('unsupported', ['dns_qname'], 24)).toBe('The vendor cannot send dns_qname.');
    expect(verdictExplanation('inactive', ['user'], 24)).toContain('none arrived in the last 24 h');
    expect(verdictExplanation('supported', [], 24)).toContain('Every field');
  });

  it('labels and colours', () => {
    expect(featureLabel('deny_analytics')).toBe('Deny analytics');
    expect(verdictTone('inactive')).toBe('warn');
    expect(verdictTone('unsupported')).toBe('crit');
    expect(verdictTone('supported')).toBe('ok');
  });
});
