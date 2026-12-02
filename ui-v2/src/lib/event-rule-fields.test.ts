import { describe, expect, it } from 'vitest';
import {
  DEVICE_FIELD_HINTS,
  FLOW_SECURITY_FIELD_HINTS,
  LIVE_ONLY_SOURCES,
  METRIC_FIELD_HINTS,
  RULE_PREVIEW_LIMIT,
  SPIKE_FIELD_HINTS,
  STATE_FIELD_HINTS,
  SYSLOG_FIELD_HINTS,
  TRAP_FIELD_HINTS,
  VENDOR_OPTIONS,
  fieldHintsForSource,
  isLiveOnlySource,
  previewUnavailableNote,
} from './event-rule-fields';

describe('field hints per source', () => {
  it('offers the vendor field names for a syslog rule, not src_ip/dst_ip', () => {
    const hints = fieldHintsForSource('syslog');
    expect(hints).toEqual(SYSLOG_FIELD_HINTS);
    expect(hints).toContain('srcip');
    expect(hints).toContain('dstip');
    expect(hints).not.toContain('src_ip');
    expect(hints).not.toContain('dst_ip');
  });

  it('offers the state fields for a state rule', () => {
    expect(fieldHintsForSource('state')).toEqual(STATE_FIELD_HINTS);
    expect(fieldHintsForSource('state')).toContain('interface_name');
  });

  it('offers the metric, spike, trap, flow-security and device fields', () => {
    expect(fieldHintsForSource('metric')).toEqual(METRIC_FIELD_HINTS);
    expect(fieldHintsForSource('spike')).toEqual(SPIKE_FIELD_HINTS);
    expect(fieldHintsForSource('trap')).toEqual(TRAP_FIELD_HINTS);
    expect(fieldHintsForSource('flow_security')).toEqual(FLOW_SECURITY_FIELD_HINTS);
    expect(fieldHintsForSource('device')).toEqual(DEVICE_FIELD_HINTS);
  });

  it('falls back to the syslog list for an unknown source', () => {
    expect(fieldHintsForSource('anything-else')).toEqual(SYSLOG_FIELD_HINTS);
  });
});

describe('vendor options', () => {
  it('carries every vendor the server accepts', () => {
    const values = VENDOR_OPTIONS.map(([value]) => value).filter(Boolean).sort();
    expect(values).toEqual([
      'cisco_asa',
      'firewalla',
      'fortigate',
      'generic',
      'meraki',
      'opnsense',
      'paloalto',
      'pfsense',
      'sonicwall',
      'unifi',
    ]);
  });
});

describe('preview availability', () => {
  it('knows the live-only sources', () => {
    expect(LIVE_ONLY_SOURCES).toEqual([
      'state',
      'metric',
      'spike',
      'trap',
      'flow_security',
      'device',
    ]);
    expect(isLiveOnlySource('state')).toBe(true);
    expect(isLiveOnlySource('syslog')).toBe(false);
    expect(isLiveOnlySource('flow')).toBe(false);
  });

  it('says why there is nothing to preview', () => {
    for (const source of LIVE_ONLY_SOURCES) {
      const note = previewUnavailableNote(source);
      expect(note).toBeTruthy();
      expect(note).toMatch(/nothing to preview/);
    }
    expect(previewUnavailableNote('syslog')).toBeNull();
  });
});

describe('preview limit', () => {
  it('scans the same number of messages the server caps at', () => {
    expect(RULE_PREVIEW_LIMIT).toBe(5000);
  });
});
