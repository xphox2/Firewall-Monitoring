import { describe, expect, it } from 'vitest';
import {
  alertIndicator,
  enrichmentTooltip,
  parseEnrichments,
  probeName,
  siteName,
  usageTone,
} from './device-inventory';

describe('parseEnrichments', () => {
  it('reads the map the dashboard composite nests under "enrichments"', () => {
    const payload = {
      dashboard: { devices: [] },
      enrichments: {
        '7': { device_id: 7, has_status: true, cpu_usage: 12.5, memory_usage: 40, session_count: 9 },
      },
    };
    const map = parseEnrichments(payload);
    expect(map['7'].cpu_usage).toBe(12.5);
    expect(map['7'].session_count).toBe(9);
  });

  it('accepts an already-unwrapped map', () => {
    const map = parseEnrichments({ '3': { device_id: 3, has_status: false } });
    expect(map['3'].has_status).toBe(false);
  });

  it('is empty for a payload that is not a map', () => {
    expect(parseEnrichments(null)).toEqual({});
    expect(parseEnrichments([])).toEqual({});
    expect(parseEnrichments('nope')).toEqual({});
  });
});

describe('usageTone', () => {
  it('warns at 60 and is critical at 80', () => {
    expect(usageTone(10)).toBe('ok');
    expect(usageTone(60)).toBe('warn');
    expect(usageTone(79.9)).toBe('warn');
    expect(usageTone(80)).toBe('crit');
  });
});

describe('enrichmentTooltip', () => {
  it('explains an empty device as a collector problem', () => {
    const tooltip = enrichmentTooltip({ has_status: false, status_rows: 0 });
    expect(tooltip).toContain('0 system_status record');
    expect(tooltip).toContain('collector');
  });

  it('carries the last poll and the record count when there is data', () => {
    const tooltip = enrichmentTooltip({
      has_status: true,
      status_rows: 12,
      status_time: '2026-11-20T12:00:00Z',
    });
    expect(tooltip).toContain('12 record(s)');
  });

  it('says so when there is no enrichment at all', () => {
    expect(enrichmentTooltip(undefined)).toContain('No telemetry');
  });
});

describe('alertIndicator', () => {
  it('is nothing for a device that inherits the global thresholds', () => {
    expect(alertIndicator(undefined)).toBeNull();
    expect(alertIndicator({ id: 0, alerts_enabled: true })).toBeNull();
  });

  it('is muted when the device has alerts disabled', () => {
    expect(alertIndicator({ id: 3, alerts_enabled: false })).toBe('muted');
  });

  it('is custom when the device overrides the thresholds', () => {
    expect(alertIndicator({ id: 3, alerts_enabled: true })).toBe('custom');
  });
});

describe('probeName / siteName', () => {
  it('reads the names the device list carries', () => {
    expect(probeName({ probe: { name: 'probe-dc1' } })).toBe('probe-dc1');
    expect(siteName({ site: { name: 'DC1' } })).toBe('DC1');
  });

  it('is null when the device has neither', () => {
    expect(probeName({})).toBeNull();
    expect(probeName(null)).toBeNull();
    expect(siteName({ site: { name: '  ' } })).toBeNull();
  });
});
