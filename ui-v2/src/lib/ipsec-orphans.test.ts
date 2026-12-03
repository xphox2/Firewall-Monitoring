import { describe, expect, it } from 'vitest';
import { deadEndText, normaliseOrphanReport, orphanAction, orphanNeedsRerun, orphanedTunnels } from './ipsec-orphans';

const devices = [
  { id: 1, name: 'fw-hq' },
  { id: 2, name: 'fw-branch', retired_at: '2026-11-30T00:00:00Z' },
  { id: 3, name: 'fw-lab' },
];

describe('orphanedTunnels', () => {
  it('applies the server rule: an end that is retired or missing from the list', () => {
    const out = orphanedTunnels(
      [
        { id: 10, name: 'hq-branch', status: 'up', a_device_id: 1, b_device_id: 2 },
        { id: 11, name: 'hq-lab', status: 'up', a_device_id: 1, b_device_id: 3 },
        { id: 12, name: 'hq-gone', status: 'rolling_back', a_device_id: 9, b_device_id: 1 },
        { id: 13, name: 'old', status: 'rolled_back', a_device_id: 1, b_device_id: 2 },
        { id: 14, name: 'half', status: 'draft', a_device_id: 1, b_device_id: 0 },
      ],
      devices,
    );
    expect(out.map((o) => o.id)).toEqual([10, 12, 13]);
    expect(out[0]!.deadEnds).toEqual([{ side: 'B', deviceId: 2, name: 'fw-branch', reason: 'retired' }]);
    expect(out[1]!.deadEnds).toEqual([{ side: 'A', deviceId: 9, name: null, reason: 'deleted' }]);
    // Already rolled back sorts last and is marked.
    expect(out[2]!.alreadyClean).toBe(true);
  });

  it('names a dead end', () => {
    expect(deadEndText({ side: 'A', deviceId: 9, name: null, reason: 'deleted' })).toBe('end A (device #9, deleted)');
    expect(deadEndText({ side: 'B', deviceId: 2, name: 'fw-branch', reason: 'retired' })).toBe(
      'end B (fw-branch, retired)',
    );
  });
});

describe('normaliseOrphanReport', () => {
  it('normalises null lists and reads the summary', () => {
    const r = normaliseOrphanReport({
      tunnels: [
        {
          tunnel_id: 10,
          name: 'hq-branch',
          status: 'rolling_back',
          action: 'rolling_back',
          skipped_ends: [{ end: 1, device_id: 2, skipped: true, skip_reason: 'device retired' }],
          commands: ['c-1'],
        },
        { tunnel_id: 12, name: 'hq-gone', status: 'draft', action: 'needs_manual_cleanup', skipped_ends: null, commands: null, error: 'no deploy record' },
      ],
      summary: { orphans: 2, rolling_back: 1, needs_manual_cleanup: 1, discovering: 0 },
    });
    expect(r.rows[0]!.skippedEnds).toEqual([{ end: 1, deviceId: 2, reason: 'device retired' }]);
    expect(r.rows[1]!.skippedEnds).toEqual([]);
    expect(r.rows[1]!.commands).toEqual([]);
    expect(r.summary).toEqual({ orphans: 2, rollingBack: 1, manual: 1, discovering: 0 });
  });

  it('survives an empty answer', () => {
    expect(normaliseOrphanReport({ tunnels: null, summary: null })).toEqual({
      rows: [],
      summary: { orphans: 0, rollingBack: 0, manual: 0, discovering: 0 },
    });
  });
});

describe('orphanAction', () => {
  it('labels every action the server reports', () => {
    for (const action of [
      'rolled_back',
      'already_clean',
      'rolling_back',
      'discovering',
      'in_flight',
      'discovery_partial',
      'needs_manual_cleanup',
      'rollback_failed',
      'discovery_failed',
      'error',
    ]) {
      expect(orphanAction(action).label).not.toBe(action);
    }
    expect(orphanAction('needs_manual_cleanup').tone).toBe('warn');
    expect(orphanAction('error').tone).toBe('crit');
  });

  it('knows which outcomes a re-run can move', () => {
    expect(orphanNeedsRerun('discovering')).toBe(true);
    expect(orphanNeedsRerun('rolled_back')).toBe(false);
  });
});
