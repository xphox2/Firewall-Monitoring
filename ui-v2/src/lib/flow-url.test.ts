import { describe, expect, it } from 'vitest';
import {
  APP_CATEGORY_OPTIONS,
  FIREWALL_EVENT_OPTIONS,
  FLOW_DIRECTIONS,
  FLOW_SOURCE_OPTIONS,
  buildFlowQuery,
} from './flows';
import {
  DEFAULT_FLOW_HOURS,
  DEFAULT_FLOW_TAB,
  FLOW_URL_KEYS,
  parseFlowUrl,
  sanitizeFlowFilterField,
  writeFlowUrl,
} from './flow-url';

describe('flow-url', () => {
  it('round-trips all 16 v1 URL keys', () => {
    expect(FLOW_URL_KEYS).toHaveLength(16);
    const input = {
      hours: 72,
      tab: 'samples' as const,
      filters: {
        siteId: '2',
        deviceId: '5',
        probeId: '8',
        protocol: '17',
        src: '192.0.2.10',
        dst: '198.51.100.0/24',
        dstPort: '443',
        servicePort: '53',
        appCategory: '4',
        direction: '2',
        dstCountry: 'us',
        dstAsn: '64500',
        flowSource: '3',
        firewallEvent: '3',
      },
    };
    const qs = writeFlowUrl('', input);
    const params = new URLSearchParams(qs);
    for (const key of FLOW_URL_KEYS) {
      expect(params.has(key)).toBe(true);
    }
    const parsed = parseFlowUrl(qs);
    expect(parsed).toEqual({
      ...input,
      filters: { ...input.filters, dstCountry: 'US' },
    });
  });

  it('omits defaults (24h, conversations) and preserves unknown query params', () => {
    const qs = writeFlowUrl('?foo=bar&hours=6&tab=samples&keep=1', {
      hours: DEFAULT_FLOW_HOURS,
      tab: DEFAULT_FLOW_TAB,
    });
    const params = new URLSearchParams(qs);
    expect(params.has('hours')).toBe(false);
    expect(params.has('tab')).toBe(false);
    expect(params.get('foo')).toBe('bar');
    expect(params.get('keep')).toBe('1');
  });

  it("keeps '0' for zero-valued filters (dport, svc, source, event, category, direction, protocol)", () => {
    const qs = writeFlowUrl('', {
      filters: {
        dstPort: '0',
        servicePort: '0',
        protocol: '0',
        appCategory: '0',
        direction: '0',
        flowSource: '0',
        firewallEvent: '0',
      },
    });
    expect(qs).toContain('dport=0');
    expect(qs).toContain('svc=0');
    const parsed = parseFlowUrl(qs);
    expect(parsed.filters.dstPort).toBe('0');
    expect(parsed.filters.servicePort).toBe('0');
    expect(parsed.filters.protocol).toBe('0');
    expect(parsed.filters.appCategory).toBe('0');
    expect(parsed.filters.direction).toBe('0');
    expect(parsed.filters.flowSource).toBe('0');
    expect(parsed.filters.firewallEvent).toBe('0');

    const apiQuery = new URLSearchParams(buildFlowQuery(parsed.filters, parsed.hours));
    expect(apiQuery.get('dst_port')).toBe('0');
    expect(apiQuery.get('service_port')).toBe('0');
  });

  it('accepts what the server accepts — whole hours 1..8760 — and falls back to 24 otherwise', () => {
    expect(parseFlowUrl('?hours=36').hours).toBe(36);
    expect(parseFlowUrl('?hours=1').hours).toBe(1);
    expect(parseFlowUrl('?hours=2160').hours).toBe(2160);
    // 180 days and a year: windows httputil.ParseHours accepts.
    expect(parseFlowUrl('?hours=4320').hours).toBe(4320);
    expect(parseFlowUrl('?hours=8760').hours).toBe(8760);
    expect(parseFlowUrl('?hours=%2B48').hours).toBe(48);
    expect(parseFlowUrl('?hours=0').hours).toBe(24);
    expect(parseFlowUrl('?hours=-5').hours).toBe(24);
    expect(parseFlowUrl('?hours=8761').hours).toBe(24);
    // A fraction is not a window the server can use (Atoi refuses it).
    expect(parseFlowUrl('?hours=0.5').hours).toBe(24);
    expect(parseFlowUrl('?hours=1.5').hours).toBe(24);
    expect(parseFlowUrl('?hours=abc').hours).toBe(24);
    expect(parseFlowUrl('').hours).toBe(24);
  });

  it('parses v1 deep links (incl. NOC empty params and old v2 tabs) into buildFlowQuery', () => {
    const noc = parseFlowUrl('?hours=6&tab=samples&src=192.0.2.4&dst=');
    expect(noc.hours).toBe(6);
    expect(noc.tab).toBe('samples');
    expect(noc.filters.src).toBe('192.0.2.4');
    expect(noc.filters.dst).toBe('');

    const apiQuery = new URLSearchParams(buildFlowQuery(noc.filters, noc.hours));
    expect(apiQuery.get('hours')).toBe('6');
    expect(apiQuery.get('src_addr')).toBe('192.0.2.4');
    expect(apiQuery.has('dst_addr')).toBe(false);

    expect(parseFlowUrl('?tab=talkers').tab).toBe('conversations');
    expect(parseFlowUrl('?tab=detections').tab).toBe('conversations');
  });

  it('drops invalid or out-of-range values so crafted links never render bogus chips', () => {
    const parsed = parseFlowUrl(
      '?site_id=0&device_id=abc&probe_id=99999999999&protocol=256&src=10.0.0.&dst=bad&dport=70000&svc=70000&category=99&direction=5&country=USA&asn=AS15169&source=9&event=9',
    );
    expect(Object.values(parsed.filters).every((v) => v === '')).toBe(true);
    expect(sanitizeFlowFilterField('src', '10.0.0.')).toBe('');
  });

  it('derives allowed category, direction, source, and event ids from their option lists', () => {
    for (const o of APP_CATEGORY_OPTIONS) {
      expect(sanitizeFlowFilterField('appCategory', o.value)).toBe(o.value);
    }
    for (const o of FLOW_DIRECTIONS) {
      expect(sanitizeFlowFilterField('direction', o.value)).toBe(o.value);
    }
    for (const o of FLOW_SOURCE_OPTIONS) {
      expect(sanitizeFlowFilterField('flowSource', o.value)).toBe(o.value);
    }
    for (const o of FIREWALL_EVENT_OPTIONS) {
      expect(sanitizeFlowFilterField('firewallEvent', o.value)).toBe(o.value);
    }
    expect(sanitizeFlowFilterField('appCategory', String(APP_CATEGORY_OPTIONS.length))).toBe('');
    expect(sanitizeFlowFilterField('direction', String(FLOW_DIRECTIONS.length))).toBe('');
    expect(sanitizeFlowFilterField('flowSource', String(FLOW_SOURCE_OPTIONS.length))).toBe('');
    expect(sanitizeFlowFilterField('firewallEvent', String(FIREWALL_EVENT_OPTIONS.length))).toBe('');
  });
});
