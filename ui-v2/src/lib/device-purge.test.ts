import { describe, expect, it } from 'vitest';
import { ApiError } from './api';
import {
  existingPurgeJobId,
  latestPurgeJobs,
  newlyFinishedPurges,
  purgeBadge,
  purgeJobActive,
  type PurgeJobLike,
} from './device-purge';

const job = (over: Partial<PurgeJobLike>): PurgeJobLike => ({
  id: 1,
  device_id: 7,
  status: 'running',
  rows_deleted: 1200,
  tables_done: 3,
  tables_total: 12,
  ...over,
});

describe('purgeJobActive', () => {
  it('treats queued, running and cancelling as active', () => {
    expect(['pending', 'running', 'cancelling'].map(purgeJobActive)).toEqual([true, true, true]);
    expect(['done', 'failed', 'cancelled', '', null].map(purgeJobActive)).toEqual([
      false,
      false,
      false,
      false,
      false,
    ]);
  });
});

describe('latestPurgeJobs', () => {
  it('prefers the active job, then the newest', () => {
    const map = latestPurgeJobs([
      job({ id: 3, status: 'cancelled' }),
      job({ id: 2, status: 'running' }),
      job({ id: 5, device_id: 8, status: 'failed' }),
      job({ id: 9, device_id: 8, status: 'cancelled' }),
    ]);
    expect(map.get(7)?.id).toBe(2);
    expect(map.get(8)?.id).toBe(9);
  });

  it('accepts a null list', () => {
    expect(latestPurgeJobs(null).size).toBe(0);
  });
});

describe('purgeBadge', () => {
  it('names the state and what the job did', () => {
    expect(purgeBadge(job({}))).toEqual({
      label: 'Purging · 1,200 rows',
      tone: 'crit',
      title: 'Purge in progress — 1,200 rows · 3/12 tables',
    });
    expect(purgeBadge(job({ status: 'failed', error: 'disk full' }))?.title).toBe(
      'Purge failed after 1,200 rows · 3/12 tables: disk full. Delete permanently again to resume.',
    );
    expect(purgeBadge(job({ status: 'cancelled' }))?.label).toBe('Purge cancelled');
    expect(purgeBadge(job({ status: 'cancelling' }))?.label).toBe('Cancelling purge · 1,200 rows');
  });

  it('has no badge for a finished job or no job', () => {
    expect(purgeBadge(job({ status: 'done' }))).toBeNull();
    expect(purgeBadge(null)).toBeNull();
  });
});

describe('newlyFinishedPurges', () => {
  it('announces only a job seen active before', () => {
    const before = latestPurgeJobs([job({ id: 1, status: 'running' }), job({ id: 4, device_id: 9, status: 'done' })]);
    const after = latestPurgeJobs([job({ id: 1, status: 'done' }), job({ id: 4, device_id: 9, status: 'done' })]);
    expect(newlyFinishedPurges(before, after).map((j) => j.id)).toEqual([1]);
  });

  it('announces nothing on the first poll', () => {
    expect(newlyFinishedPurges(null, latestPurgeJobs([job({ status: 'done' })]))).toEqual([]);
  });
});

describe('existingPurgeJobId', () => {
  it('reads the job id of a 409 for an already queued purge', () => {
    const err = new ApiError('a purge job is already running for this device', 409, undefined, {
      success: false,
      job_id: 42,
    });
    expect(existingPurgeJobId(err)).toBe(42);
  });

  it('is null for any other failure', () => {
    expect(existingPurgeJobId(new ApiError('device must be retired first', 409, undefined, {}))).toBeNull();
    expect(existingPurgeJobId(new ApiError('wrong password', 403, undefined, { job_id: 1 }))).toBeNull();
    expect(existingPurgeJobId(new Error('x'))).toBeNull();
  });
});
