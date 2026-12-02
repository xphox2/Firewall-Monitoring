import { describe, expect, it } from 'vitest';
import {
  ageText,
  archiveBacklogText,
  archiveStreamRows,
  countdownText,
  formatCountdown,
  formatDuration,
  formatPeriod,
  formatUtc,
  humanizeReason,
  issueTone,
  monthBadgeLabel,
  monthBadgeTone,
  splitArchiveIssues,
  streamName,
  streamStateTone,
  workerStageLabel,
  type ArchiveHealth,
  type ArchiveIssue,
  type ArchiveStreamRow,
  type ArchiveTableView,
  archiveBehindFact,
  archiveIssueCounts,
  archiveTargetFact,
} from './archive-status';

const issue = (over: Partial<ArchiveIssue>): ArchiveIssue => ({
  code: 'x',
  severity: 'error',
  title: 't',
  ...over,
});

describe('splitArchiveIssues', () => {
  it('separates the notes from the issues that need action', () => {
    const { actionable, notes } = splitArchiveIssues([
      issue({ severity: 'error', code: 'a' }),
      issue({ severity: 'warning', code: 'b' }),
      issue({ severity: 'info', code: 'c' }),
    ]);
    expect(actionable.map((i) => i.code)).toEqual(['a', 'b']);
    expect(notes.map((i) => i.code)).toEqual(['c']);
  });

  it('copes with a missing list (the server sends a nil slice as null)', () => {
    expect(splitArchiveIssues(undefined).actionable).toEqual([]);
    expect(splitArchiveIssues(null).notes).toEqual([]);
  });
});

describe('archiveStreamRows', () => {
  const health: ArchiveHealth = {
    verdict: 'healthy',
    streams: [
      {
        stream: 'syslog',
        table: 'syslog',
        enabled: true,
        state: 'ok',
        label: 'Up to date',
        verified_through: '2026-10-04T07:00:00Z',
        backlog_chunks: 0,
        archived_rows: 1200,
        archived_bytes: 4096,
        compression_ratio: 2.5,
      },
      {
        stream: 'sflow',
        table: 'flows',
        enabled: false,
        state: 'off',
        label: 'Off',
        archived_rows: 0,
        archived_bytes: 0,
      },
    ],
  };

  it('reads the rows from health.streams, not the top-level streams', () => {
    const rows = archiveStreamRows(health, []);
    expect(rows).toHaveLength(1);
    expect(rows[0].stream).toBe('syslog');
    expect(rows[0].state).toBe('ok');
    expect(rows[0].archivedBytes).toBe(4096);
    expect(rows[0].compressionRatio).toBe(2.5);
  });

  it('joins the table backlog for the progress and the rate', () => {
    const tables: ArchiveTableView[] = [
      {
        table: 'syslog',
        enabled: true,
        has_chunks: true,
        backlog: {
          chunks: 12,
          verified: 3,
          remaining: 9,
          remaining_rows: 100,
          rate_rows_per_sec: 250,
          eta_seconds: 120,
          state: 'catching_up',
        },
      },
    ];
    const rows = archiveStreamRows(health, tables);
    expect(rows[0].backlogChunksTotal).toBe(12);
    expect(rows[0].backlogChunksVerified).toBe(3);
    expect(rows[0].rateRowsPerSec).toBe(250);
    expect(rows[0].etaSeconds).toBe(120);
  });

  it('copes with no streams and no tables at all', () => {
    expect(archiveStreamRows(undefined, undefined)).toEqual([]);
  });
});

describe('archiveBacklogText', () => {
  const base: ArchiveStreamRow = {
    stream: 'syslog',
    table: 'syslog',
    enabled: true,
    state: 'ok',
    label: 'Up to date',
    backlogChunks: 0,
    backlogRows: 0,
    archivedRows: 0,
    archivedBytes: 0,
  };
  const row = (over: Partial<ArchiveStreamRow>) => ({ ...base, ...over });

  it('never says "0 chunks" when the server says nothing is left', () => {
    const text = archiveBacklogText(
      row({ state: 'ok', backlogChunks: 0, backlogState: 'caught_up' }),
    );
    expect(text.headline).toBe('none');
    expect(text.empty).toBe(true);
  });

  it('shows the progress, the rate and the ETA while catching up', () => {
    const text = archiveBacklogText(
      row({
        state: 'catching_up',
        backlogChunks: 9,
        backlogState: 'catching_up',
        backlogChunksTotal: 12,
        backlogChunksVerified: 3,
        rateRowsPerSec: 250,
        etaSeconds: 120,
      }),
    );
    expect(text.headline).toBe('9 chunks');
    expect(text.fraction).toBeCloseTo(0.25);
    expect(text.progressLabel).toBe('3 of 12 chunks verified');
    expect(text.detail).toContain('250 rows/s');
    expect(text.detail).toContain('2 min');
  });

  it('shows the count even without a table backlog', () => {
    const text = archiveBacklogText(row({ state: 'catching_up', backlogChunks: 4 }));
    expect(text.headline).toBe('4 chunks');
    expect(text.fraction).toBeUndefined();
  });

  it('does not say none when the table has no backlog view', () => {
    const text = archiveBacklogText(row({ state: 'pending', backlogChunks: 0 }));
    expect(text.headline).toBe('—');
  });

  it('says the current period only when one chunk is left', () => {
    const text = archiveBacklogText(
      row({ state: 'ok', backlogChunks: 1, backlogState: 'current' }),
    );
    expect(text.headline).toBe('current period only');
  });
});

describe('formatDuration', () => {
  it('formats the way the console does', () => {
    expect(formatDuration(45)).toBe('45 s');
    expect(formatDuration(720)).toBe('12 min');
    expect(formatDuration(3.4 * 3600)).toBe('3.4 h');
    expect(formatDuration(2.1 * 86400)).toBe('2.1 days');
  });

  it('renders nothing as a dash', () => {
    expect(formatDuration(undefined)).toBe('—');
    expect(formatDuration(null)).toBe('—');
  });
});

describe('formatCountdown', () => {
  it('counts down as m:ss, and as h:mm:ss past the hour', () => {
    expect(formatCountdown(0)).toBe('0:00');
    expect(formatCountdown(65)).toBe('1:05');
    expect(formatCountdown(600)).toBe('10:00');
    expect(formatCountdown(3661)).toBe('1:01:01');
  });

  it('never counts below zero', () => {
    expect(formatCountdown(-5)).toBe('0:00');
  });

  it('renders nothing as a dash', () => {
    expect(formatCountdown(undefined)).toBe('—');
  });
});

describe('countdownText', () => {
  const now = Date.parse('2026-10-04T07:00:00Z');

  it('counts the time left down to the instant', () => {
    expect(countdownText('2026-10-04T07:01:05Z', now)).toBe('1:05 left');
  });

  it('says "due now" once the instant has passed', () => {
    expect(countdownText('2026-10-04T06:59:00Z', now)).toBe('due now');
  });

  it('renders nothing as a dash', () => {
    expect(countdownText(undefined, now)).toBe('—');
  });
});

describe('ageText', () => {
  const now = Date.parse('2026-10-04T07:00:00Z');

  it('measures the time since the instant', () => {
    expect(ageText('2026-10-04T06:59:15Z', now)).toBe('45 s');
    expect(ageText('2026-10-04T06:48:00Z', now)).toBe('12 min');
  });

  it('renders nothing as a dash', () => {
    expect(ageText(undefined, now)).toBe('—');
  });
});

describe('formatUtc', () => {
  it('shows the archive UTC instant', () => {
    expect(formatUtc('2026-10-04T07:00:00Z')).toBe('2026-10-04 07:00 UTC');
  });

  it('renders nothing as a dash', () => {
    expect(formatUtc(undefined)).toBe('—');
  });

  it('converts an instant sent with an offset, rather than relabelling it', () => {
    expect(formatUtc('2026-10-04T09:00:00+02:00')).toBe('2026-10-04 07:00 UTC');
  });
});

describe('formatPeriod', () => {
  it('shows a day for a daily chunk and an hour otherwise', () => {
    expect(formatPeriod('2026-10-04T00:00:00Z', '2026-10-05T00:00:00Z')).toBe('2026-10-04');
    expect(formatPeriod('2026-10-04T07:00:00Z', '2026-10-04T08:00:00Z')).toBe(
      '2026-10-04 07:00 UTC',
    );
  });
});

describe('the labels', () => {
  it('names the streams as the console does', () => {
    expect(streamName('syslog')).toBe('Syslog');
    expect(streamName('sflow-counters')).toBe('sFlow counters');
    expect(streamName('other')).toBe('other');
  });

  it('names the worker stages', () => {
    expect(workerStageLabel('export')).toBe('Exporting');
    expect(workerStageLabel('verify')).toBe('Reading back');
  });

  it('humanizes a wait reason', () => {
    expect(humanizeReason('open_writer')).toBe('open writer');
  });

  it('gives every state a tone', () => {
    expect(issueTone('error')).toBe('crit');
    expect(issueTone('warning')).toBe('warn');
    expect(issueTone('info')).toBe('neutral');
    expect(streamStateTone('ok')).toBe('ok');
    expect(streamStateTone('stalled')).toBe('crit');
    expect(streamStateTone(undefined)).toBe('neutral');
  });
});

describe('the month badge', () => {
  it('names the seal state', () => {
    expect(monthBadgeLabel({ month: '2026-09', status: 'sealed', due: false, partial: false })).toBe(
      'sealed',
    );
    expect(
      monthBadgeLabel({ month: '2026-09', status: 'seal_failed', due: true, partial: false }),
    ).toBe('seal failed');
    expect(monthBadgeLabel({ month: '2026-09', status: 'open', due: true, partial: false })).toBe(
      'due, not sealed',
    );
    expect(monthBadgeLabel({ month: '2026-09', status: 'open', due: false, partial: false })).toBe(
      'open',
    );
  });

  it('tones the seal state', () => {
    expect(monthBadgeTone({ month: 'm', status: 'sealed', due: false, partial: false })).toBe('ok');
    expect(monthBadgeTone({ month: 'm', status: 'seal_failed', due: false, partial: false })).toBe(
      'crit',
    );
    expect(monthBadgeTone({ month: 'm', status: 'open', due: true, partial: false })).toBe('warn');
  });
});

describe('the status banner facts', () => {
  it('says how far behind the archive is', () => {
    expect(archiveBehindFact(undefined)).toEqual({ text: '—' });
    expect(archiveBehindFact({ verdict: 'disabled' })).toEqual({ text: '—' });
    expect(archiveBehindFact({ verdict: 'warning', backlog_chunks: 1, eta_seconds: 600 })).toEqual({
      text: '1 chunk to catch up',
      detail: 'about 10 min of work',
    });
    expect(archiveBehindFact({ verdict: 'warning', backlog_chunks: 3 })).toEqual({
      text: '3 chunks to catch up',
      detail: undefined,
    });
    expect(archiveBehindFact({ verdict: 'healthy' })).toEqual({ text: 'nothing verified yet' });
    expect(
      archiveBehindFact({ verdict: 'healthy', verified_through: '2026-10-02T03:04:05Z' }),
    ).toEqual({ text: 'Up to date', detail: 'through 2026-10-02 03:04 UTC' });
  });

  it('names the target, its prefix and its Object Lock', () => {
    expect(archiveTargetFact(undefined)).toEqual({ text: 'none' });
    expect(archiveTargetFact({ target: 'local', local_dir: '/srv/archive', prefix: 'fw' })).toEqual({
      text: 'Directory /srv/archive / fw',
    });
    expect(archiveTargetFact({ target: 's3', bucket: 'example-bucket', prefix: 'fw' })).toEqual({
      text: 'Bucket example-bucket / fw',
      detail: 'no Object Lock',
    });
    expect(
      archiveTargetFact({
        target: 's3',
        bucket: 'example-bucket',
        object_lock_days: 30,
        object_lock_mode: 'COMPLIANCE',
      }),
    ).toEqual({ text: 'Bucket example-bucket', detail: 'Object Lock COMPLIANCE 30 days' });
  });

  it('counts the errors and the warnings', () => {
    expect(archiveIssueCounts(undefined)).toBe('');
    expect(archiveIssueCounts({ verdict: 'healthy' })).toBe('');
    expect(archiveIssueCounts({ verdict: 'error', errors: 2, warnings: 1 })).toBe(
      '2 errors, 1 warning',
    );
    expect(archiveIssueCounts({ verdict: 'warning', warnings: 3 })).toBe('3 warnings');
  });
});
