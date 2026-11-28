import { describe, expect, it } from 'vitest';
import {
  APP_CATEGORY_LABELS,
  APP_CATEGORY_OPTIONS,
  EMPTY_FLOW_FILTERS,
  FIREWALL_EVENT_LABELS,
  FIREWALL_EVENT_OPTIONS,
  FLOW_CSV_HEADERS,
  FLOW_DIRECTION_LABELS,
  FLOW_DIRECTIONS,
  FLOW_PROTOCOLS,
  FLOW_SOURCE_LABELS,
  FLOW_SOURCE_OPTIONS,
  bucketToMs,
  buildFlowQuery,
  bytesToBpsPoints,
  csvCell,
  exportFlowsCsv,
  flowProtocolName,
  formatEventCsvValue,
  formatSourceCsvValue,
  isLikelyAddress,
  isValidDstPort,
  isValidPort,
  parseFlowDetections,
  parseFlowReclassStatus,
  parseFlowSamples,
  parseFlowStats,
  parseFlowSummaryHealth,
} from './flows';

describe('buildFlowQuery', () => {
  it('always sends the window and only the filters that are set', () => {
    const q = new URLSearchParams(buildFlowQuery(EMPTY_FLOW_FILTERS, 24));
    expect(q.get('hours')).toBe('24');
    expect(q.has('device_id')).toBe(false);
    expect(q.has('protocol')).toBe(false);
    expect(q.has('limit')).toBe(false);
  });

  it('encodes every filter plus paging, including zero-valued enums', () => {
    const q = new URLSearchParams(
      buildFlowQuery(
        {
          deviceId: '7',
          probeId: '3',
          siteId: '2',
          protocol: '6',
          src: ' 203.0.113.5 ',
          dst: '198.51.100.9',
          dstPort: '443',
          servicePort: '500',
          appCategory: '0',
          direction: '0',
          dstCountry: 'us',
          dstAsn: '64500',
          flowSource: '0',
          firewallEvent: '0',
        },
        168,
        { limit: 200, offset: 400 },
      ),
    );
    expect(q.get('hours')).toBe('168');
    expect(q.get('device_id')).toBe('7');
    expect(q.get('protocol')).toBe('6');
    expect(q.get('src_addr')).toBe('203.0.113.5');
    expect(q.get('dst_addr')).toBe('198.51.100.9');
    expect(q.get('dst_port')).toBe('443');
    expect(q.get('flow_source')).toBe('0');
    expect(q.get('firewall_event')).toBe('0');
    expect(q.get('probe_id')).toBe('3');
    expect(q.get('site_id')).toBe('2');
    expect(q.get('service_port')).toBe('500');
    expect(q.get('app_category')).toBe('0');
    expect(q.get('direction')).toBe('0');
    // The country is upper-cased: the server stores it upper-case.
    expect(q.get('dst_country')).toBe('US');
    expect(q.get('dst_asn')).toBe('64500');
    expect(q.get('limit')).toBe('200');
    expect(q.get('offset')).toBe('400');
  });

  it('drops filters the server would silently ignore', () => {
    const q = new URLSearchParams(
      buildFlowQuery(
        {
          ...EMPTY_FLOW_FILTERS,
          src: 'not an ip',
          dst: '198.51.100.9/33/extra',
          dstPort: '443x',
        },
        24,
      ),
    );
    expect(q.has('src_addr')).toBe(false);
    expect(q.has('dst_addr')).toBe(false);
    expect(q.has('dst_port')).toBe(false);
  });

  it('keeps valid CIDR and port filters', () => {
    const q = new URLSearchParams(
      buildFlowQuery({ ...EMPTY_FLOW_FILTERS, src: '2001:db8::/32', dstPort: '65535' }, 24),
    );
    expect(q.get('src_addr')).toBe('2001:db8::/32');
    expect(q.get('dst_port')).toBe('65535');
  });

  it('never emits a negative offset', () => {
    expect(
      new URLSearchParams(buildFlowQuery(EMPTY_FLOW_FILTERS, 1, { offset: -5 })).get('offset'),
    ).toBe('0');
  });
});

describe('filter validators', () => {
  it('accepts empty, IPv4/IPv6/CIDR but rejects junk', () => {
    expect(isLikelyAddress('')).toBe(true);
    expect(isLikelyAddress('203.0.113.5')).toBe(true);
    expect(isLikelyAddress('2001:db8::/48')).toBe(true);
    expect(isLikelyAddress('not an ip')).toBe(false);
    expect(isLikelyAddress('1.2.3.4/8/9')).toBe(false);
    expect(isLikelyAddress('1.2.3.4/33')).toBe(false);
    expect(isLikelyAddress('2001:db8::/129')).toBe(false);
    expect(isLikelyAddress('999.1.1.1')).toBe(false);
    expect(isLikelyAddress('AS64500')).toBe(false);
  });

  it('accepts ports 0..65535 only', () => {
    expect(isValidDstPort('')).toBe(true);
    expect(isValidDstPort('0')).toBe(true);
    expect(isValidDstPort('443')).toBe(true);
    expect(isValidDstPort('65535')).toBe(true);
    expect(isValidDstPort('-1')).toBe(false);
    expect(isValidDstPort('65536')).toBe(false);
    expect(isValidDstPort('443x')).toBe(false);

    expect(isValidPort('0')).toBe(true);
    expect(isValidPort('65535')).toBe(true);
    expect(isValidPort('')).toBe(false);
    expect(isValidPort('-1')).toBe(false);
    expect(isValidPort('65536')).toBe(false);
  });
});

describe('bucketToMs', () => {
  it('parses the dialect bucket format as UTC', () => {
    expect(bucketToMs('2026-10-20 14:00')).toBe(Date.parse('2026-10-20T14:00:00Z'));
    expect(bucketToMs('2026-10-20 14:00:00')).toBe(Date.parse('2026-10-20T14:00:00Z'));
  });

  it('parses date-only day buckets as UTC midnight', () => {
    expect(bucketToMs('2026-10-20')).toBe(Date.parse('2026-10-20T00:00:00Z'));
  });

  it('leaves an explicit timezone alone', () => {
    expect(bucketToMs('2026-10-20T14:00:00Z')).toBe(Date.parse('2026-10-20T14:00:00Z'));
    expect(bucketToMs('2026-10-20T14:00:00+02:00')).toBe(
      Date.parse('2026-10-20T14:00:00+02:00'),
    );
  });

  it('returns null for junk', () => {
    expect(bucketToMs('')).toBeNull();
    expect(bucketToMs('not-a-time')).toBeNull();
  });
});

describe('bytesToBpsPoints', () => {
  it('converts bytes per bucket to bits per second', () => {
    const { timestamps, values } = bytesToBpsPoints(
      [
        { bucket: '2026-10-20 14:00', count: 1_000_000 },
        { bucket: '2026-10-20 14:05', count: 2_000_000 },
      ],
      300,
    );
    expect(timestamps).toHaveLength(2);
    expect(values[0]).toBeCloseTo((1_000_000 * 8) / 300);
    expect(values[1]).toBeCloseTo((2_000_000 * 8) / 300);
  });

  it('sorts points and skips unparseable buckets', () => {
    const { timestamps } = bytesToBpsPoints(
      [
        { bucket: '2026-10-20 14:05', count: 5 },
        { bucket: 'nonsense', count: 5 },
        { bucket: '2026-10-20 14:00', count: 5 },
      ],
      60,
    );
    expect(timestamps).toEqual([
      Date.parse('2026-10-20T14:00:00Z'),
      Date.parse('2026-10-20T14:05:00Z'),
    ]);
  });

  it('yields zero bps when the bucket width is unknown', () => {
    const { values } = bytesToBpsPoints([{ bucket: '2026-10-20 14:00', count: 999 }], 0);
    expect(values).toEqual([0]);
  });
});

describe('exportFlowsCsv', () => {
  it('writes v1s 22 columns in order followed by v2s 3 extras, with source/event/protocol labels', () => {
    expect(FLOW_CSV_HEADERS.slice(0, 22)).toEqual([
      'timestamp',
      'src_addr',
      'src_port',
      'dst_addr',
      'dst_port',
      'service_port',
      'protocol',
      'protocol_name',
      'flow_source',
      'firewall_event',
      'bytes',
      'packets',
      'sampling_rate',
      'device_id',
      'probe_id',
      'sampler_address',
      'src_country',
      'dst_country',
      'src_asn',
      'src_asn_org',
      'dst_asn',
      'dst_asn_org',
    ]);
    expect(FLOW_CSV_HEADERS.slice(22)).toEqual(['app_category', 'direction', 'tcp_flags']);

    const csv = exportFlowsCsv([
      {
        timestamp: '2026-10-20T14:00:00Z',
        src_addr: '203.0.113.5',
        src_port: 51234,
        dst_addr: '198.51.100.9',
        dst_port: 443,
        service_port: 443,
        protocol: 6,
        flow_source: 2,
        firewall_event: 3,
        bytes: 4096,
        packets: 12,
        sampling_rate: 512,
        device_id: 1,
        probe_id: 2,
        sampler_address: '10.0.0.1',
        src_country: 'CA',
        dst_country: 'US',
        src_asn: 64501,
        src_asn_org: 'Example Transit',
        dst_asn: 64502,
        dst_asn_org: 'Example Cloud',
        app_category: 1,
        direction: 2,
        tcp_flags: 16,
      },
      { src_addr: 'a,b', dst_addr: 'say "hi"', service_port: 0, app_category: 'line1\nline2' },
    ]);
    expect(csv.endsWith('\r\n')).toBe(true);
    const lines = csv.split('\r\n');
    expect(lines).toHaveLength(4);
    expect(lines.at(-1)).toBe('');
    expect(lines[0]).toBe(FLOW_CSV_HEADERS.join(','));
    expect(lines[0]).toContain('src_addr,src_port,dst_addr,dst_port');
    const firstRow = lines[1]!.split(',');
    expect(firstRow[6]).toBe('6');
    expect(firstRow[7]).toBe('TCP');
    expect(firstRow[8]).toBe('NetFlow v9');
    expect(firstRow[9]).toBe('Denied');
    expect(firstRow[14]).toBe('2');
    expect(firstRow[15]).toBe('10.0.0.1');
    expect(firstRow[16]).toBe('CA');
    expect(firstRow[19]).toBe('Example Transit');
    expect(firstRow[21]).toBe('Example Cloud');

    // Absent flow_source / firewall_event default to sFlow / None, and service_port 0 is blank.
    expect(lines[2]).toContain('"a,b"');
    expect(lines[2]).toContain('"say ""hi"""');
    expect(lines[2]).toContain(',sFlow,None,');
    expect(csv).toContain('"line1\nline2"');
  });

  it('neutralises spreadsheet formula injection while keeping exact plain negative numbers intact', () => {
    expect(csvCell('-5')).toBe('-5');
    expect(csvCell('-12.34')).toBe('-12.34');
    expect(csvCell(-5)).toBe('-5');

    expect(csvCell('-1+1')).toBe("'-1+1");
    expect(csvCell("-2+3+cmd|' /C calc'!A0")).toBe("'-2+3+cmd|' /C calc'!A0");
    expect(csvCell('-0+HYPERLINK("https://example.invalid","x")')).toBe(
      '"\'-0+HYPERLINK(""https://example.invalid"",""x"")"',
    );
    expect(csvCell('\t-5')).toBe("'\t-5");
    expect(csvCell('-cmd')).toBe("'-cmd");
    expect(csvCell('=1+1')).toBe("'=1+1");
    expect(csvCell('+1')).toBe("'+1");
    expect(csvCell('@x')).toBe("'@x");

    const csv = exportFlowsCsv([
      {
        src_addr: '=HYPERLINK("http://x")',
        dst_addr: '+1',
        src_asn_org: '-cmd|calc',
        dst_asn_org: '@SUM(A1:A2)',
        app_category: '\t@SUM(A1)',
      },
    ]);
    expect(csv).toContain("'=HYPERLINK");
    expect(csv).toContain("'+1");
    expect(csv).toContain("'-cmd|calc");
    expect(csv).toContain("'@SUM(A1:A2)");
    expect(csv).toContain("'\t@SUM(A1)");
  });

  it('returns plain fallbacks for Object.prototype keys in protocol and CSV label formatters', () => {
    expect(flowProtocolName('constructor')).toBe('constructor');
    expect(flowProtocolName('toString')).toBe('toString');
    expect(flowProtocolName('__proto__')).toBe('__proto__');
    expect(formatSourceCsvValue('constructor')).toBe('constructor');
    expect(formatSourceCsvValue('toString')).toBe('toString');
    expect(formatEventCsvValue('constructor')).toBe('constructor');
    expect(formatEventCsvValue('__proto__')).toBe('__proto__');

    const csv = exportFlowsCsv([
      {
        protocol: 'constructor',
        flow_source: 'constructor',
        firewall_event: 'constructor',
      },
    ]);
    expect(csv).not.toContain('function');
    expect(csv).not.toContain('[object');
    const row = csv.split('\r\n')[1]!.split(',');
    expect(row[6]).toBe('constructor');
    expect(row[7]).toBe('constructor');
    expect(row[8]).toBe('constructor');
    expect(row[9]).toBe('constructor');
  });
});

describe('label parity & response parsers', () => {
  it('pins the full server id -> label tables for categories, directions, sources, events and protocols', () => {
    expect(APP_CATEGORY_LABELS).toEqual({
      '0': 'Unknown',
      '1': 'Web',
      '2': 'DNS',
      '3': 'Email',
      '4': 'File Share',
      '5': 'VPN',
      '6': 'Database',
      '7': 'Remote Access',
      '8': 'Streaming',
      '9': 'VoIP',
      '10': 'Backup',
      '11': 'Management',
      '12': 'P2P',
      '13': 'ICMP',
    });
    expect(FLOW_DIRECTION_LABELS).toEqual({
      '0': 'Unknown',
      '1': 'Inbound',
      '2': 'Outbound',
      '3': 'Internal',
      '4': 'External',
    });
    expect(FLOW_SOURCE_LABELS).toEqual({
      '0': 'sFlow',
      '1': 'NetFlow v5',
      '2': 'NetFlow v9',
      '3': 'IPFIX',
    });
    expect(FIREWALL_EVENT_LABELS).toEqual({
      '0': 'None',
      '1': 'Created',
      '2': 'Deleted',
      '3': 'Denied',
      '4': 'Alert',
      '5': 'Update',
    });
    expect(APP_CATEGORY_OPTIONS).toHaveLength(14);
    expect(FLOW_DIRECTIONS).toHaveLength(5);
    expect(FLOW_SOURCE_OPTIONS).toHaveLength(4);
    expect(FIREWALL_EVENT_OPTIONS).toHaveLength(6);
    expect(Object.keys(FLOW_PROTOCOLS)).toHaveLength(22);
    expect(FLOW_PROTOCOLS['41']).toBe('IPv6');
    expect(FLOW_PROTOCOLS['137']).toBe('MPLS-in-IP');
  });

  it('tolerates unexpected [] bodies in every response parser', () => {
    expect(parseFlowStats([])).toEqual({});
    expect(parseFlowStats(null)).toEqual({});
    expect(parseFlowSamples([])).toEqual([]);
    expect(parseFlowSamples({})).toEqual([]);
    expect(parseFlowDetections([])).toEqual([]);
    expect(parseFlowDetections({ detections: [{ id: 1 }] })).toEqual([{ id: 1 }]);
    expect(parseFlowSummaryHealth([])).toBeNull();
    expect(parseFlowReclassStatus([])).toBeNull();
  });
});

describe('buildFlowQuery — the new filters', () => {
  it('accepts port 0 and OMITS a service/dst port outside 0..65535', () => {
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstPort: '0' }, 24)).get('dst_port')).toBe('0');
    expect(new URLSearchParams(buildFlowQuery({ ...base, servicePort: '0' }, 24)).get('service_port')).toBe('0');
    expect(new URLSearchParams(buildFlowQuery({ ...base, servicePort: '-1' }, 24)).has('service_port')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, servicePort: '65536' }, 24)).has('service_port')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, servicePort: '443' }, 24)).get('service_port')).toBe('443');
  });

  it("OMITS a direction that is not the server's numeric id", () => {
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, direction: 'outbound' }, 24)).has('direction')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, direction: '2' }, 24)).get('direction')).toBe('2');
  });

  it('OMITS a country that is not an ISO alpha-2 code', () => {
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstCountry: 'USA' }, 24)).has('dst_country')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstCountry: 'us' }, 24)).get('dst_country')).toBe('US');
  });

  it('OMITS an ASN that is not a number', () => {
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstAsn: 'AS64500' }, 24)).has('dst_asn')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstAsn: '64500' }, 24)).get('dst_asn')).toBe('64500');
  });
});

describe('buildFlowQuery — the app category is a numeric id', () => {
  it('OMITS a category NAME — the server parses it with ParseUint', () => {
    // The handler does `strconv.ParseUint(cat, 10, 8)`, so "web" is
    // silently dropped and the filter never applies. A control that accepts
    // a name is a control that does nothing.
    const base = { ...EMPTY_FLOW_FILTERS };
    const q = new URLSearchParams(buildFlowQuery({ ...base, appCategory: 'web' }, 24));
    expect(q.has('app_category')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, appCategory: '1' }, 24)).get('app_category')).toBe('1');
  });

  it('OMITS a direction that is not one of the five ids', () => {
    // The ids are 0..4 (classify.Direction). 5 is not a direction.
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, direction: '5' }, 24)).has('direction')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, direction: '4' }, 24)).get('direction')).toBe('4');
  });

  it('OMITS an ASN above the uint32 ceiling', () => {
    const base = { ...EMPTY_FLOW_FILTERS };
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstAsn: '4294967296' }, 24)).has('dst_asn')).toBe(false);
    expect(new URLSearchParams(buildFlowQuery({ ...base, dstAsn: '4294967295' }, 24)).get('dst_asn')).toBe('4294967295');
  });
});
