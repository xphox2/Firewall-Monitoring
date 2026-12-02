import { describe, expect, it } from 'vitest';
import {
  CONNECTION_FLOW_RANGES,
  flowAddressRows,
  flowAnalysisAddresses,
  flowProtocolRows,
  flowThroughputPoints,
  hasFlowSamples,
  parseConnectionFlowStats,
} from './connection-flows';

describe('parseConnectionFlowStats', () => {
  it('reads the response the server sends', () => {
    const stats = parseConnectionFlowStats({
      total_bytes: 2048,
      total_packets: 12,
      total_flows: 3,
      by_protocol: [{ key: 'TCP', count: 2 }, { key: 'UDP', count: 1 }],
      top_sources: [{ key: '198.51.100.7', count: 1024 }],
      top_destinations: [{ key: '203.0.113.9', count: 512 }],
      top_conversations: [
        {
          src_addr: '198.51.100.7',
          dst_addr: '203.0.113.9',
          src_port: 443,
          dst_port: 51000,
          protocol: 'TCP',
          bytes: 1024,
          packets: 8,
        },
      ],
      bytes_over_time: [{ bucket: '2026-12-01 10:00', count: 3600 }],
      bucket_seconds: 3600,
    });
    expect(stats.total_bytes).toBe(2048);
    expect(stats.total_packets).toBe(12);
    expect(stats.total_flows).toBe(3);
    expect(stats.by_protocol).toEqual([{ key: 'TCP', count: 2 }, { key: 'UDP', count: 1 }]);
    expect(stats.top_sources).toEqual([{ key: '198.51.100.7', count: 1024 }]);
    expect(stats.top_conversations[0].dst_port).toBe(51000);
    expect(stats.bucket_seconds).toBe(3600);
  });

  it('defaults every list, because a Go nil slice arrives as null', () => {
    const stats = parseConnectionFlowStats({
      total_bytes: 0,
      by_protocol: null,
      top_sources: null,
      top_destinations: null,
      top_conversations: null,
      bytes_over_time: null,
    });
    expect(stats.by_protocol).toEqual([]);
    expect(stats.top_sources).toEqual([]);
    expect(stats.top_destinations).toEqual([]);
    expect(stats.top_conversations).toEqual([]);
    expect(stats.bytes_over_time).toEqual([]);
    expect(stats.total_flows).toBe(0);
  });

  it('survives a completely empty body', () => {
    const stats = parseConnectionFlowStats(undefined);
    expect(stats.total_bytes).toBe(0);
    expect(stats.bucket_seconds).toBe(3600);
  });
});

describe('hasFlowSamples', () => {
  it('is false when the window holds no flow', () => {
    expect(hasFlowSamples(parseConnectionFlowStats({ total_flows: 0 }))).toBe(false);
  });

  it('is true when the window holds a flow', () => {
    expect(hasFlowSamples(parseConnectionFlowStats({ total_flows: 1 }))).toBe(true);
  });
});

describe('the flow ranges', () => {
  it('offers whole hours only, because the server parses the number with Atoi', () => {
    // httputil.ParseHours uses strconv.Atoi, so "0.25" does not parse and the
    // window silently falls back to 24h.
    for (const range of CONNECTION_FLOW_RANGES) {
      expect(Number.isInteger(range.hours)).toBe(true);
      expect(range.hours).toBeGreaterThan(0);
    }
  });

  it('stays inside the 720-hour cap the endpoint applies', () => {
    for (const range of CONNECTION_FLOW_RANGES) {
      expect(range.hours).toBeLessThanOrEqual(720);
    }
  });
});

describe('flowAnalysisAddresses', () => {
  it('collects every address the analysis mentions, once', () => {
    const stats = parseConnectionFlowStats({
      top_sources: [{ key: '198.51.100.7', count: 1 }],
      top_destinations: [{ key: '198.51.100.7', count: 1 }],
      top_conversations: [
        { src_addr: '198.51.100.7', dst_addr: '203.0.113.9', src_port: 1, dst_port: 2, protocol: 'TCP', bytes: 1, packets: 1 },
      ],
    });
    expect(flowAnalysisAddresses(stats)).toEqual(['198.51.100.7', '203.0.113.9']);
  });
});

describe('flowThroughputPoints', () => {
  it('turns the byte sums into a rate, using the bucket width', () => {
    const points = flowThroughputPoints(
      parseConnectionFlowStats({
        bytes_over_time: [
          { bucket: '2026-12-01 10:00', count: 3600 },
          { bucket: '2026-12-01 11:00', count: 1800 },
        ],
        bucket_seconds: 3600,
      }),
    );
    expect(points).toHaveLength(2);
    // 3600 bytes over an hour is 8 bits per second.
    expect(points[0].bps).toBeCloseTo(8, 6);
    expect(points[1].bps).toBeCloseTo(4, 6);
    // The series is ordered by time.
    expect(points[0].ts).toBeLessThan(points[1].ts);
  });

  it('is empty when there is no bucket', () => {
    expect(flowThroughputPoints(parseConnectionFlowStats({}))).toEqual([]);
  });
});

describe('the rankings', () => {
  it('ranks the protocols by flow RECORDS and the addresses by BYTES', () => {
    const stats = parseConnectionFlowStats({
      by_protocol: [{ key: 'TCP', count: 9 }],
      top_sources: [{ key: '198.51.100.7', count: 4096 }],
    });
    expect(flowProtocolRows(stats)).toEqual([{ key: 'TCP', value: 9 }]);
    expect(flowAddressRows(stats.top_sources)).toEqual([{ key: '198.51.100.7', value: 4096 }]);
  });
});
