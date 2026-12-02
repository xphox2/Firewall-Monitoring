import { describe, expect, it } from 'vitest';
import {
  emptyRestoreDraft,
  estimateFromPayload,
  restoreActions,
  restoreDraftError,
  restoreIsActive,
  restoreJobList,
  restoreProgressPercent,
  restoreRequestBody,
  restoreStatusTone,
  type RestoreDraft,
} from './archive-restore';

function draft(overrides: Partial<RestoreDraft> = {}): RestoreDraft {
  return { ...emptyRestoreDraft(), from: '2026-10-02', to: '2026-10-03', ...overrides };
}

describe('restoreDraftError', () => {
  it('accepts a plain two-day syslog restore', () => {
    expect(restoreDraftError(draft())).toBeNull();
  });

  it('requires both days, in order, as real dates', () => {
    expect(restoreDraftError(draft({ from: '' }))).toMatch(/first and the last day/);
    expect(restoreDraftError(draft({ from: '2026-10-05', to: '2026-10-02' }))).toMatch(/before/);
    expect(restoreDraftError(draft({ from: '2026-02-31', to: '2026-03-01' }))).toMatch(/real dates/);
    expect(restoreDraftError(draft({ from: '2026-10-2', to: '2026-10-03' }))).toMatch(/real dates/);
  });

  it('allows 31 days and refuses 32', () => {
    expect(restoreDraftError(draft({ from: '2026-10-01', to: '2026-10-31' }))).toBeNull();
    expect(restoreDraftError(draft({ from: '2026-10-01', to: '2026-11-01' }))).toMatch(/At most 31/);
  });

  it('keeps re-normalize to syslog and replace to re-normalize', () => {
    expect(restoreDraftError(draft({ stream: 'sflow', renormalize: true }))).toMatch(/Only syslog/);
    expect(restoreDraftError(draft({ replace: true }))).toMatch(/Replace goes with/);
    expect(restoreDraftError(draft({ renormalize: true, replace: true }))).toBeNull();
  });

  it('bounds the rate and the retention, and lets blank mean the default', () => {
    expect(restoreDraftError(draft({ rate: '50' }))).toMatch(/rate/);
    expect(restoreDraftError(draft({ rate: '100001' }))).toMatch(/rate/);
    expect(restoreDraftError(draft({ rate: '5k' }))).toMatch(/rate/);
    expect(restoreDraftError(draft({ rate: '100' }))).toBeNull();
    expect(restoreDraftError(draft({ ttlDays: '0' }))).toMatch(/1–90/);
    expect(restoreDraftError(draft({ ttlDays: '91' }))).toMatch(/1–90/);
    expect(restoreDraftError(draft({ ttlDays: '90' }))).toBeNull();
  });

  it('refuses an unknown stream', () => {
    expect(restoreDraftError(draft({ stream: 'traps' }))).toMatch(/stream/);
  });
});

describe('restoreRequestBody', () => {
  it('uses the handler field names and omits what is left to the default', () => {
    expect(restoreRequestBody(draft(), { password: 'pw' })).toEqual({
      stream: 'syslog',
      from: '2026-10-02',
      to: '2026-10-03',
      renormalize: false,
      replace: false,
      from_bucket: false,
      force: false,
      password: 'pw',
    });
  });

  it('sends the options that were set', () => {
    const body = restoreRequestBody(
      draft({
        deviceId: '7',
        renormalize: true,
        replace: true,
        fromBucket: true,
        force: true,
        rate: ' 2000 ',
        ttlDays: '14',
      }),
      { password: 'pw', totp_code: '123456' },
    );
    expect(body).toMatchObject({
      device_id: 7,
      renormalize: true,
      replace: true,
      from_bucket: true,
      force: true,
      rate_rows_per_sec: 2000,
      ttl_days: 14,
      totp_code: '123456',
    });
  });

  it('never sends replace without re-normalize', () => {
    expect(restoreRequestBody(draft({ replace: true }), { password: 'pw' }).replace).toBe(false);
  });
});

describe('estimateFromPayload', () => {
  it('reads the estimate of a refused start', () => {
    expect(
      estimateFromPayload({
        success: false,
        error: 'not enough free space',
        estimate: { rows: 3, bytes: 2048, normalized_bytes: 0, free_bytes: 1000, free_known: true, enough: false },
      }),
    ).toEqual({ rows: 3, bytes: 2048, normalized_bytes: 0, free_bytes: 1000, free_known: true, enough: false });
  });

  it('is null when there is none', () => {
    expect(estimateFromPayload(null)).toBeNull();
    expect(estimateFromPayload('text')).toBeNull();
    expect(estimateFromPayload({ error: 'x' })).toBeNull();
    expect(estimateFromPayload({ estimate: {} })).toBeNull();
  });
});

describe('restoreActions', () => {
  it('offers exactly what the server accepts per status', () => {
    expect(restoreActions('pending')).toEqual({ cancel: true, resume: false, drop: false });
    expect(restoreActions('running')).toEqual({ cancel: true, resume: false, drop: false });
    expect(restoreActions('loaded')).toEqual({ cancel: true, resume: false, drop: true });
    expect(restoreActions('cancelling')).toEqual({ cancel: false, resume: false, drop: false });
    expect(restoreActions('failed')).toEqual({ cancel: false, resume: true, drop: true });
    expect(restoreActions('cancelled')).toEqual({ cancel: false, resume: true, drop: true });
    expect(restoreActions('done')).toEqual({ cancel: false, resume: false, drop: true });
    expect(restoreActions('dropped')).toEqual({ cancel: false, resume: false, drop: false });
  });
});

describe('restore display helpers', () => {
  it('tones the statuses', () => {
    expect(restoreStatusTone('done')).toBe('ok');
    expect(restoreStatusTone('failed')).toBe('crit');
    expect(restoreStatusTone('cancelling')).toBe('warn');
    expect(restoreStatusTone('running')).toBe('accent');
    expect(restoreStatusTone('dropped')).toBe('mute');
  });

  it('knows which jobs can still change', () => {
    expect(restoreIsActive('running')).toBe(true);
    expect(restoreIsActive('loaded')).toBe(true);
    expect(restoreIsActive('done')).toBe(false);
    expect(restoreIsActive('failed')).toBe(false);
  });

  it('computes the progress and refuses to divide by zero', () => {
    expect(restoreProgressPercent({ objects_done: 1, objects_total: 4 })).toBe(25);
    expect(restoreProgressPercent({ objects_done: 9, objects_total: 4 })).toBe(100);
    expect(restoreProgressPercent({ objects_done: 0, objects_total: 0 })).toBeNull();
  });

  it('reads the list from either answer shape and from null', () => {
    const job = { id: 1 };
    expect(restoreJobList([job])).toEqual([job]);
    expect(restoreJobList({ restores: [job] })).toEqual([job]);
    expect(restoreJobList({ restores: null })).toEqual([]);
    expect(restoreJobList(null)).toEqual([]);
  });
});
