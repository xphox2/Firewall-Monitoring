import { describe, expect, it } from 'vitest';
import {
  countNewRows,
  freshFeedKeys,
  deviceAlertsHref,
  deviceMapHref,
  feedDeviceLabel,
  feedRoute,
  feedRowHref,
  feedRowKey,
  isStillFiring,
  mergeFeed,
  nocDeviceOnline,
  sanitizeFeedCount,
  sanitizeFeedKind,
  siteAlertsHref,
  siteMapHref,
  sortNocDevices,
  threatFlowsHref,
  threatService,
  type NocFeedPayload,
} from './noc';

const FEED: NocFeedPayload = {
  alerts: [
    { id: 1, at: '2026-10-20T10:00:00Z', type: 'CPU_HIGH', severity: 'warning' },
    { id: 2, at: '2026-10-20T10:05:00Z', type: 'LINK_DOWN', severity: 'critical' },
  ],
  detections: [
    { id: 3, at: '2026-10-20T10:02:00Z', type: 'port_scan', severity: 'warning', dedup_key: 'a' },
  ],
  silenced: [{ id: 4, at: '2026-10-20T10:10:00Z', type: 'FLOW_DIGEST', dedup_key: 'b' }],
};

describe('mergeFeed', () => {
  it('hides silenced detections by default', () => {
    expect(mergeFeed(FEED, 'all', 20).map((r) => r.item.id)).toEqual([2, 3, 1]);
  });

  it('includes them when asked, newest first', () => {
    expect(mergeFeed(FEED, 'all', 20, true).map((r) => r.item.id)).toEqual([4, 2, 3, 1]);
  });

  it('filters by kind, and "detections" can carry the silenced ones', () => {
    expect(mergeFeed(FEED, 'alerts', 20).map((r) => r.item.id)).toEqual([2, 1]);
    expect(mergeFeed(FEED, 'alerts', 20, true).map((r) => r.item.id)).toEqual([2, 1]);
    expect(mergeFeed(FEED, 'detections', 20).map((r) => r.item.id)).toEqual([3]);
    expect(mergeFeed(FEED, 'detections', 20, true).map((r) => r.item.id)).toEqual([4, 3]);
    expect(mergeFeed(FEED, 'silenced', 20).map((r) => r.item.id)).toEqual([4]);
  });

  it('caps the number of rows', () => {
    expect(mergeFeed(FEED, 'all', 2).map((r) => r.item.id)).toEqual([2, 3]);
    expect(mergeFeed(FEED, 'all', 0)).toEqual([]);
  });

  it('orders by the event time, not by when it was last seen', () => {
    const rows = mergeFeed(
      {
        detections: [
          { id: 1, at: '2026-10-20T08:00:00Z', last_seen: '2026-10-20T10:30:00Z', dedup_key: 'x' },
          { id: 2, at: '2026-10-20T10:20:00Z', dedup_key: 'y' },
        ],
      },
      'all',
      10,
    );
    expect(rows.map((r) => r.item.id)).toEqual([2, 1]);
  });

  it('breaks ties the same way every time', () => {
    const at = '2026-10-20T10:00:00Z';
    const feed: NocFeedPayload = {
      alerts: [
        { id: 5, at },
        { id: 9, at },
      ],
      detections: [
        { id: 1, at, dedup_key: 'b' },
        { id: 2, at, dedup_key: 'a' },
      ],
    };
    expect(mergeFeed(feed, 'all', 10).map((r) => r.item.id)).toEqual([9, 5, 2, 1]);
  });

  it('handles empty, null and null-list payloads', () => {
    expect(mergeFeed(null, 'all', 10)).toEqual([]);
    expect(mergeFeed({}, 'all', 10)).toEqual([]);
    expect(mergeFeed({ alerts: null, detections: null, silenced: null }, 'all', 10, true)).toEqual([]);
  });
});

describe('feed preferences', () => {
  it('reads the count and the kind through a whitelist', () => {
    expect(sanitizeFeedCount('100')).toBe(100);
    expect(sanitizeFeedCount('7')).toBe(20);
    expect(sanitizeFeedCount(null)).toBe(20);
    expect(sanitizeFeedKind('detections')).toBe('detections');
    expect(sanitizeFeedKind('silenced')).toBe('all');
    expect(sanitizeFeedKind(undefined)).toBe('all');
  });
});

describe('feed rows', () => {
  const alert = { list: 'alerts' as const, item: { id: 42, at: '2026-10-20T10:00:00Z' } };
  const detection = {
    list: 'detections' as const,
    item: {
      id: 7,
      dedup_key: 'scan|192.0.2.10',
      src: '192.0.2.10',
      dst: '198.51.100.7',
      dst_port: 443,
      last_seen: '2026-10-20T10:00:00Z',
    },
  };

  it('links an alert to that alert and a detection to its flow samples', () => {
    expect(feedRowHref(alert)).toBe('/alerts?alert=42');
    expect(feedRowHref(detection)).toBe(
      '/flows?hours=6&tab=samples&src=192.0.2.10&dst=198.51.100.7',
    );
    expect(feedRowHref({ list: 'silenced', item: { id: 1 } })).toBe('/flows?hours=6&tab=samples');
  });

  it('renders the flow route', () => {
    expect(feedRoute(detection.item)).toBe('192.0.2.10 → 198.51.100.7:443');
    expect(feedRoute({ id: 1, dst: '198.51.100.7' })).toBe('— → 198.51.100.7');
    expect(feedRoute({ id: 1, src: '192.0.2.10' })).toBe('192.0.2.10');
    expect(feedRoute({ id: 1 })).toBe('');
  });

  it('falls back to DEV-<id> when the device name is unresolved', () => {
    expect(feedDeviceLabel({ id: 1, device_id: 9 })).toBe('DEV-9');
    expect(feedDeviceLabel({ id: 1, device_name: 'fw-edge', site_name: 'HQ' })).toBe('fw-edge · HQ');
    expect(feedDeviceLabel({ id: 1 })).toBe('');
  });

  it('marks a detection that was seen recently as still firing', () => {
    const gen = '2026-10-20T10:10:00Z';
    expect(isStillFiring(detection, gen, 0)).toBe(true);
    expect(isStillFiring(detection, '2026-10-20T11:00:00Z', 0)).toBe(false);
    expect(isStillFiring(alert, gen, 0)).toBe(false);
  });

  it('counts the rows that were not on screen', () => {
    const shown = new Set([feedRowKey(alert)]);
    expect(countNewRows([alert, detection], shown)).toBe(1);
    expect(countNewRows([], shown)).toBe(0);
  });
});

describe('NOC links', () => {
  it('points the map at a site or a device', () => {
    expect(siteMapHref(3)).toBe('/topology?focus=site:3');
    expect(siteMapHref(null)).toBe('/topology?focus=site:unassigned');
    expect(siteMapHref(0)).toBe('/topology?focus=site:unassigned');
    expect(deviceMapHref(12)).toBe('/topology?focus=device:12');
  });

  it('filters Alerts to a site, the unassigned bucket included', () => {
    expect(siteAlertsHref(4)).toBe('/alerts?site_id=4&acknowledged=false');
    expect(siteAlertsHref(null)).toBe('/alerts?site_id=unassigned&acknowledged=false');
    expect(siteAlertsHref(undefined)).toBe('/alerts?site_id=unassigned&acknowledged=false');
  });

  it('filters Alerts to a device', () => {
    expect(deviceAlertsHref(12)).toBe('/alerts?device_id=12&acknowledged=false');
  });

  it('opens the flow samples of a threat address', () => {
    expect(threatFlowsHref('203.0.113.9', true)).toBe('/flows?hours=1&tab=samples&dst=203.0.113.9');
    expect(threatFlowsHref('2001:db8::1', false)).toBe(
      '/flows?hours=1&tab=samples&src=2001%3Adb8%3A%3A1',
    );
  });

  it('names the service with its protocol', () => {
    expect(threatService(443, 6)).toBe('443/tcp');
    expect(threatService(53, 17)).toBe('53/udp');
    expect(threatService(500, 50)).toBe('500/50');
    expect(threatService(0, 6)).toBe('—');
    expect(threatService(undefined, undefined)).toBe('—');
  });
});

describe('NOC devices', () => {
  it('puts the worst device first, then the busiest', () => {
    const sorted = sortNocDevices([
      { id: 1, worst_severity: 'ok', bits_per_second: 900 },
      { id: 2, worst_severity: 'critical', bits_per_second: 1 },
      { id: 3, worst_severity: 'warning', bits_per_second: 5 },
      { id: 4, worst_severity: 'critical', bits_per_second: 50 },
      { id: 5 },
    ]);
    expect(sorted.map((d) => d.id)).toEqual([4, 2, 3, 1, 5]);
  });

  it('treats "up" as online', () => {
    expect(nocDeviceOnline('online')).toBe(true);
    expect(nocDeviceOnline('up')).toBe(true);
    expect(nocDeviceOnline('offline')).toBe(false);
    expect(nocDeviceOnline(undefined)).toBe(false);
  });
});

describe('freshFeedKeys', () => {
  it('returns only the keys that were not there before', () => {
    const before = new Set(['alert-1-', 'detections-a']);
    const after = new Set(['alert-2-', 'alert-1-', 'detections-a', 'detections-b']);
    expect([...freshFeedKeys(before, after)].sort()).toEqual(['alert-2-', 'detections-b']);
  });

  it('is empty when nothing arrived', () => {
    const keys = new Set(['alert-1-']);
    expect(freshFeedKeys(keys, new Set(keys)).size).toBe(0);
  });
});
