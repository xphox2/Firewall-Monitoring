import { describe, expect, it } from 'vitest';
import { buildDetectionSamplesQuery, detectionFlowsLink } from './detection-samples';

describe('buildDetectionSamplesQuery', () => {
  it('asks for 25 samples over 7 days with the server parameter names', () => {
    const params = new URLSearchParams(
      buildDetectionSamplesQuery({ srcAddr: '192.0.2.10', dstAddr: '198.51.100.7', dstPort: 443 }),
    );
    expect(params.get('limit')).toBe('25');
    expect(params.get('hours')).toBe('168');
    expect(params.get('src_addr')).toBe('192.0.2.10');
    expect(params.get('dst_addr')).toBe('198.51.100.7');
    expect(params.get('dst_port')).toBe('443');
  });

  it('leaves out a missing destination and a zero port', () => {
    const params = new URLSearchParams(
      buildDetectionSamplesQuery({ srcAddr: '192.0.2.10', dstAddr: '', dstPort: 0 }),
    );
    expect(params.has('dst_addr')).toBe(false);
    expect(params.has('dst_port')).toBe(false);
  });
});

describe('detectionFlowsLink', () => {
  it('uses the Flows page URL keys, not the API ones', () => {
    const link = detectionFlowsLink({ srcAddr: '192.0.2.10', dstAddr: '198.51.100.7', dstPort: 22 });
    const params = new URLSearchParams(link.split('?')[1]);
    expect(link.startsWith('/flows?')).toBe(true);
    expect(params.get('tab')).toBe('samples');
    expect(params.get('src')).toBe('192.0.2.10');
    expect(params.get('dst')).toBe('198.51.100.7');
    expect(params.get('dport')).toBe('22');
    expect(params.get('hours')).toBe('168');
  });
});
