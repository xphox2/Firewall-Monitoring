import { describe, expect, it } from 'vitest';
import { describeFlowSource, readFlowInternalNetworks } from './flow-internal';

describe('the internal networks in effect', () => {
  it('names every source the server can report', () => {
    expect(describeFlowSource('manual')).toBe('Listed here');
    expect(describeFlowSource('interface')).toBe('Device address');
    expect(describeFlowSource('subnet')).toBe('Device subnet');
    expect(describeFlowSource('management')).toBe('Device management address');
  });

  it('shows an unknown source verbatim rather than hiding it', () => {
    expect(describeFlowSource('future-source')).toBe('future-source');
    expect(describeFlowSource('')).toBe('Unknown source');
    expect(describeFlowSource(undefined)).toBe('Unknown source');
  });

  it('reads the list and keeps the device with its entry', () => {
    const nets = readFlowInternalNetworks({
      networks: [
        { cidr: '203.0.113.120/32', source: 'manual' },
        { cidr: '198.51.100.144/28', source: 'subnet', device: 'edge-fw' },
      ],
    });
    expect(nets).toEqual([
      { cidr: '203.0.113.120/32', source: 'manual' },
      { cidr: '198.51.100.144/28', source: 'subnet', device: 'edge-fw' },
    ]);
  });

  it('treats a missing or null list as no networks', () => {
    // The server sends a nil slice as null.
    expect(readFlowInternalNetworks({ networks: null })).toEqual([]);
    expect(readFlowInternalNetworks({})).toEqual([]);
    expect(readFlowInternalNetworks(null)).toEqual([]);
    expect(readFlowInternalNetworks('nonsense')).toEqual([]);
  });

  it('drops entries without a cidr', () => {
    expect(
      readFlowInternalNetworks({
        networks: [{ source: 'manual' }, { cidr: '   ' }, { cidr: '10.0.0.0/8', source: 'manual' }],
      }),
    ).toEqual([{ cidr: '10.0.0.0/8', source: 'manual' }]);
  });
});
