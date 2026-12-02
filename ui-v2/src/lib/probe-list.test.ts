import { describe, expect, it } from 'vitest';
import {
  REGENERATE_KEY_WARNING,
  agentVersion,
  filterProbes,
  probeDraft,
  probeDraftValid,
  probeFilterCounts,
  probeState,
  probeUpdateBody,
  statsProbeIds,
  type ProbeRecord,
} from './probe-list';

const probe = (over: Partial<ProbeRecord>): ProbeRecord => ({
  id: 1,
  name: 'p',
  status: 'offline',
  approval_status: 'pending',
  ...over,
});

describe('probeState', () => {
  it('reads the approval state', () => {
    expect(probeState(probe({ approval_status: 'approved' }))).toBe('approved');
    expect(probeState(probe({ approval_status: 'rejected' }))).toBe('rejected');
    expect(probeState(probe({ approval_status: 'pending' }))).toBe('pending');
    expect(probeState(probe({ approval_status: '' }))).toBe('pending');
  });

  it('puts a decommissioned probe in its own state', () => {
    expect(probeState(probe({ decommissioned_at: '2026-01-01T00:00:00Z' }))).toBe(
      'decommissioned',
    );
  });
});

describe('filterProbes', () => {
  const list = [
    probe({ id: 1, approval_status: 'approved' }),
    probe({ id: 2, approval_status: 'pending' }),
    probe({ id: 3, approval_status: 'rejected' }),
    probe({ id: 4, approval_status: 'approved', decommissioned_at: '2026-01-01T00:00:00Z' }),
  ];

  it('hides the decommissioned probes from the active tabs', () => {
    expect(filterProbes(list, 'all').map((p) => p.id)).toEqual([1, 2, 3]);
    expect(filterProbes(list, 'approved').map((p) => p.id)).toEqual([1]);
  });

  it('shows the decommissioned probes under their own tab', () => {
    expect(filterProbes(list, 'decommissioned').map((p) => p.id)).toEqual([4]);
  });

  it('counts each tab', () => {
    const counts = probeFilterCounts(list);
    expect(counts).toEqual({ all: 3, pending: 1, approved: 1, rejected: 1, decommissioned: 1 });
  });
});

describe('agentVersion', () => {
  it('says "unknown" for a collector too old to report its build', () => {
    expect(agentVersion(probe({ agent_version: '' }))).toBe('unknown');
    expect(agentVersion(probe({}))).toBe('unknown');
    expect(agentVersion(probe({ agent_version: '1.4.2' }))).toBe('1.4.2');
  });
});

describe('statsProbeIds', () => {
  it('asks only for the approved, live probes', () => {
    const ids = statsProbeIds([
      probe({ id: 1, approval_status: 'approved' }),
      probe({ id: 2, approval_status: 'pending' }),
      probe({ id: 3, approval_status: 'approved', decommissioned_at: '2026-01-01T00:00:00Z' }),
    ]);
    expect(ids).toEqual([1]);
  });
});

describe('the probe draft', () => {
  it('reads the editable fields of a probe', () => {
    const draft = probeDraft(
      probe({
        name: 'edge',
        site_id: 4,
        description: 'Branch edge',
        tftp_server_ip: '192.0.2.10',
      }),
    );
    expect(draft).toEqual({
      name: 'edge',
      site_id: 4,
      description: 'Branch edge',
      tftp_server_ip: '192.0.2.10',
    });
  });

  it('sends the fields the server accepts', () => {
    const body = probeUpdateBody({
      name: ' edge ',
      site_id: 0,
      description: ' hi ',
      tftp_server_ip: ' 198.51.100.7 ',
    });
    expect(body).toEqual({
      name: 'edge',
      site_id: 0,
      description: 'hi',
      tftp_server_ip: '198.51.100.7',
    });
  });

  it('needs a name', () => {
    expect(probeDraftValid({ name: '  ', site_id: 0, description: '', tftp_server_ip: '' })).toBe(
      false,
    );
    expect(probeDraftValid({ name: 'x', site_id: 0, description: '', tftp_server_ip: '' })).toBe(
      true,
    );
  });
});

describe('the key rotation warning', () => {
  it('says the current key stops working immediately', () => {
    expect(REGENERATE_KEY_WARNING).toContain('stops working immediately');
    expect(REGENERATE_KEY_WARNING).toContain('locked out');
  });
});
