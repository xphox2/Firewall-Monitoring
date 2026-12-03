import { describe, expect, it } from 'vitest';
import { EMPTY_FLOW_FILTERS } from './flows';
import { parseFlowUrl } from './flow-url';
import {
  activeFlowChips,
  asnOrgIndex,
  bandwidthSeries,
  categoryId,
  categoryLabel,
  conversationDrill,
  countryName,
  csvFilename,
  csvFilterSignature,
  directionId,
  directionLabel,
  eventLabel,
  flowReclassText,
  flowReclassNeedsNetworks,
  FLOW_RECLASS_EMPTY_LIST_HINT,
  loadingTitle,
  panelPartials,
  protocolName,
  protocolNumber,
  rankingRows,
  samplingChipText,
  sortDetections,
  sourceLabel,
  toggleFilter,
} from './flow-view';

describe('flow-view — chips, labels and toggles', () => {
  it('renders category=4 from URL as chip "File Share" and keeps zero-valued chips including dport=0 and svc=0', () => {
    const state = parseFlowUrl('?dport=0&svc=0&category=4&source=0&event=0');
    const chips = activeFlowChips(state.filters);
    expect(chips).toEqual([
      { field: 'dstPort', key: 'dport', value: '0' },
      { field: 'servicePort', key: 'service', value: '0' },
      { field: 'appCategory', key: 'app', value: 'File Share' },
      { field: 'flowSource', key: 'source', value: 'sFlow' },
      { field: 'firewallEvent', key: 'event', value: 'None' },
    ]);
    expect(csvFilterSignature(state.filters)).toBe('recent-port0-svc0-cat4-src0-evt0');
  });

  it('toggles a filter on and off and ignores empty values', () => {
    const once = toggleFilter(EMPTY_FLOW_FILTERS, 'src', '192.0.2.9');
    expect(once.src).toBe('192.0.2.9');
    const twice = toggleFilter(once, 'src', '192.0.2.9');
    expect(twice.src).toBe('');
    expect(toggleFilter(once, 'src', '')).toEqual(once);
  });

  it('maps protocols including IPv6 and Proto N, and converts category/direction labels <-> ids', () => {
    expect(protocolNumber('TCP')).toBe('6');
    expect(protocolNumber('IPv6')).toBe('41');
    expect(protocolNumber('Proto 99')).toBe('99');
    expect(protocolNumber('UnknownThing')).toBe('');
    expect(protocolName(41)).toBe('IPv6');
    expect(protocolName(99)).toBe('99');

    expect(categoryId('File Share')).toBe('4');
    expect(categoryId('Remote Access')).toBe('7');
    expect(categoryLabel('4')).toBe('File Share');
    expect(directionId('Outbound')).toBe('2');
    expect(directionLabel('0')).toBe('Unknown');
  });

  it('never resolves Object.prototype keys in dictionary lookups', () => {
    expect(protocolNumber('constructor')).toBe('');
    expect(protocolNumber('toString')).toBe('');
    expect(protocolNumber('__proto__')).toBe('');
    expect(protocolName('constructor')).toBe('constructor');
    expect(categoryId('toString')).toBe('');
    expect(categoryId('constructor')).toBe('');
    expect(categoryLabel('constructor')).toBe('constructor');
    expect(directionId('toString')).toBe('');
    expect(directionLabel('__proto__')).toBe('__proto__');
    expect(directionLabel('constructor')).toBe('constructor');
    expect(sourceLabel('constructor')).toBe('constructor');
    expect(sourceLabel('toString')).toBe('toString');
    expect(eventLabel('constructor')).toBe('constructor');
    expect(eventLabel('__proto__')).toBe('__proto__');

    const partials = panelPartials({
      degraded: true,
      degraded_blocks: ['constructor', 'toString'],
      partial_blocks: ['__proto__'],
      partial_reasons: {},
    });
    expect(partials.degradedNames).toEqual(['constructor', 'toString']);
    expect(partials.panels).toEqual({});
    expect(partials.tiles).toEqual({});

    const sorted = sortDetections([
      { id: 1, severity: 'constructor', detected_at: '2026-11-28T10:00:00Z' },
      { id: 2, severity: 'critical', detected_at: '2026-11-28T09:00:00Z' },
    ]);
    expect(sorted.map((d) => d.id)).toEqual([2, 1]);
  });

  it('builds ranking rows with no client-side cap, service-by-port, and disables port-0 / unknown rows', () => {
    const services = rankingRows(
      'services',
      [
        { key: 'HTTPS', port: 443, count: 5000 },
        { key: 'Unclassified', port: 0, count: 100 },
      ],
      { ...EMPTY_FLOW_FILTERS, servicePort: '443' },
    );
    expect(services[0]?.clickable).toBe(true);
    expect(services[0]?.filterValue).toBe('443');
    expect(services[0]?.active).toBe(true);
    expect(services[1]?.clickable).toBe(false);
    expect(services[1]?.active).toBe(false);

    const fourteenCats = Array.from({ length: 14 }, (_, i) => ({
      key: categoryLabel(i),
      count: (14 - i) * 100,
      records: i + 1,
    }));
    const catRows = rankingRows('categories', fourteenCats, EMPTY_FLOW_FILTERS);
    expect(catRows).toHaveLength(14);
    expect(catRows[0]?.tooltip).toContain('1 flow record');
    expect(catRows[1]?.tooltip).toContain('2 flow records');

    const badProto = rankingRows('protocols', [{ key: 'NotAProto', count: 10 }], EMPTY_FLOW_FILTERS);
    expect(badProto[0]?.clickable).toBe(false);
    const proto99 = rankingRows('protocols', [{ key: 'Proto 99', count: 10 }], EMPTY_FLOW_FILTERS);
    expect(proto99[0]?.clickable).toBe(true);
    expect(proto99[0]?.filterValue).toBe('99');
  });

  it('omits and clears dport when drilling into a port-0 conversation', () => {
    const withPort = { ...EMPTY_FLOW_FILTERS, dstPort: '443' };
    const icmpDrill = conversationDrill(withPort, {
      src_addr: '10.0.0.5',
      dst_addr: '192.0.2.10',
      dst_port: 0,
    });
    expect(icmpDrill.tab).toBe('samples');
    expect(icmpDrill.filters.src).toBe('10.0.0.5');
    expect(icmpDrill.filters.dst).toBe('192.0.2.10');
    expect(icmpDrill.filters.dstPort).toBe('');

    const tcpDrill = conversationDrill(EMPTY_FLOW_FILTERS, {
      src_addr: '10.0.0.5',
      dst_addr: '192.0.2.10',
      dst_port: 8443,
    });
    expect(tcpDrill.filters.dstPort).toBe('8443');
  });

  it('catches RangeError in countryName on bad codes and falls back to the code', () => {
    expect(countryName('US')).toBe('United States');
    expect(countryName('??')).toBe('??');
    expect(countryName('X')).toBe('X');
    expect(countryName('123')).toBe('123');
    expect(countryName('')).toBe('');
  });

  it('maps server partial/degraded blocks to panels and stat tiles accurately', () => {
    const p1 = panelPartials({
      partial_blocks: ['unique_src_addr', 'protocols', 'by_app_category', 'bytes_over_time', 'top_conversations'],
      partial_reasons: {
        unique_src_addr: 'upper bound across buckets',
        by_app_category: 'reclassifying',
      },
    });
    expect(p1.tiles.fanout).toBe('Partial — upper bound across buckets');
    expect(p1.tiles.flows).toBeUndefined();
    expect(p1.panels.protocols).toBe('partial — last hour only');
    expect(p1.panels.categories).toBe('partial — reclassifying');
    expect(p1.panels.bandwidth).toBe('partial — last hour only');
    expect(p1.panels.conversations).toBe('partial — last hour only');

    const p2 = panelPartials({ degraded: true, degraded_blocks: ['local_traffic'] });
    expect(p2.tiles.flows).toBe('Partial — last hour only');
    expect(p2.tiles.protocols).toBe('Partial — last hour only');
    expect(p2.degradedNames).toEqual(['Local traffic']);
  });

  it('formats bandwidth modes, reclass text, loading title, sampling chip, detections sort, ASN orgs and CSV filename', () => {
    const stats = {
      bucket_seconds: 300,
      bytes_over_time: [{ bucket: '2026-10-20 14:00', count: 300_000 }],
      sampling_rate_min: 1,
      sampling_rate_max: 512,
    };
    const mix = bandwidthSeries(stats, 'mix', 24);
    expect(mix.series).toHaveLength(2);
    expect(mix.series[0]?.kind).toBe('bps');
    expect(mix.series[1]?.kind).toBe('bytes');
    expect(mix.series[1]?.draw).toBe('bars');

    const degradedChart = bandwidthSeries(
      { ...stats, degraded: true, degraded_blocks: ['bytes_over_time'] },
      'rate',
      24,
    );
    expect(degradedChart.series).toHaveLength(0);
    expect(degradedChart.emptyMessage).toContain('Only the last hour is available');

    expect(samplingChipText(stats)).toBe('1:1 – 1:512');
    expect(samplingChipText(stats, true)).toBe('--');
    expect(loadingTitle(720, { ...EMPTY_FLOW_FILTERS, src: '10.0.0.5', dstAsn: '64500' })).toBe(
      'Loading flows · last 30 days · source 10.0.0.5 · AS64500',
    );
    expect(flowReclassText({ phase: 'rebuilding', rebuild_tier: 'daily', percent: 42, failing: 1 })).toContain(
      'Rebuilding daily flow summaries — 42%',
    );
    // The empty-list hint: only while a run rewrites history and nothing is saved.
    expect(flowReclassNeedsNetworks({ phase: 'running' }, '')).toBe(true);
    expect(flowReclassNeedsNetworks({ phase: 'pending' }, '  \n')).toBe(true);
    expect(flowReclassNeedsNetworks({ phase: 'running' }, '203.0.113.0/24')).toBe(false);
    expect(flowReclassNeedsNetworks({ phase: 'rebuilding' }, '')).toBe(false);
    expect(flowReclassNeedsNetworks({ phase: 'done' }, '')).toBe(false);
    expect(flowReclassNeedsNetworks({}, '')).toBe(false);
    expect(flowReclassNeedsNetworks(null, '')).toBe(false);
    expect(FLOW_RECLASS_EMPTY_LIST_HINT).toBe(
      'Add your public networks above, save, and press Reapply — the running job restarts with them.',
    );

    const sorted = sortDetections([
      { id: 1, severity: 'info', detected_at: '2026-10-20T12:00:00Z' },
      { id: 2, severity: 'critical', detected_at: '2026-10-20T10:00:00Z' },
      { id: 3, severity: 'critical', detected_at: '2026-10-20T11:00:00Z' },
    ]);
    expect(sorted.map((d) => d.id)).toEqual([3, 2, 1]);

    const orgs = asnOrgIndex(
      [{ src_asn: 64501, src_asn_org: 'Sample Org' }],
      { '8.8.8.8': { country: 'US', asn: 15169, asn_org: 'Google LLC', asn_prefix: '8.8.8.0/24' } },
    );
    expect(orgs['15169']).toBe('Google LLC');
    expect(orgs['64501']).toBe('Sample Org');

    const sig = csvFilterSignature({ ...EMPTY_FLOW_FILTERS, src: '10.0.0.0/24', deviceId: '2/../../x' });
    expect(sig).toBe('recent-dev2....x-src-10.0.0.024');
    expect(csvFilename({ ...EMPTY_FLOW_FILTERS, src: '10.0.0.5' }, new Date('2026-11-28T12:00:00Z'))).toBe(
      'flows-2026-11-28T12-00-00-recent-src-10.0.0.5.csv',
    );
  });
});
