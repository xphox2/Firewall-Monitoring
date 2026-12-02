import { describe, expect, it } from 'vitest';
import {
  archiveChangedDraft,
  archiveChangedKeys,
  archiveFolders,
  archiveStreamWarnings,
  archiveTestChecklist,
  checkState,
  checkStateWord,
  underAllowedRoot,
  type ArchiveSettingField,
  type ArchiveSettingsResponse,
  type ArchiveTestResult,
} from './archive-settings';

describe('checkState', () => {
  it('does not draw a warn check as a pass', () => {
    // probe.go:131-137 — Warn is a finding that does not stop the archive.
    expect(checkState({ name: 'location', ok: true, warn: true })).toBe('warn');
    expect(checkStateWord('warn')).toBe('WARNING');
  });

  it('draws a failed check as a failure', () => {
    expect(checkState({ name: 'write', ok: false })).toBe('bad');
    expect(checkStateWord('bad')).toBe('FAIL');
  });

  it('draws a clean check as a pass', () => {
    expect(checkState({ name: 'write', ok: true })).toBe('ok');
    expect(checkStateWord('ok')).toBe('PASS');
  });
});

describe('archiveTestChecklist', () => {
  it('fails the test when the STAGING directory failed', () => {
    // The bug: staging_ok was ignored, so a failed staging directory showed
    // as a green, passed test.
    const result: ArchiveTestResult = {
      ok: true,
      target: 's3',
      message: 'Listed bucket/prefix/.',
      staging: 'Staging directory /archive/staging: cannot list: permission denied',
      staging_ok: false,
    };
    const list = archiveTestChecklist(result, 30);
    expect(list.passed).toBe(false);
    expect(list.headline).toBe('Test found a problem');
    const staging = list.items.find((i) => i.name === 'Staging directory');
    expect(staging?.state).toBe('bad');
    expect(staging?.detail).toContain('permission denied');
  });

  it('passes when the target and the staging directory both pass', () => {
    const list = archiveTestChecklist(
      {
        ok: true,
        target: 's3',
        message: 'Listed bucket/prefix/.',
        staging: 'Staging directory /archive/staging is writable with enough free space.',
        staging_ok: true,
      },
      30,
    );
    expect(list.passed).toBe(true);
    expect(list.headline).toBe('Test passed');
  });

  it('shows the Object Lock line for an S3 target', () => {
    const on = archiveTestChecklist(
      { ok: true, target: 's3', message: 'listed' },
      30,
    );
    const lockOn = on.items.find((i) => i.name === 'Object Lock');
    expect(lockOn?.state).toBe('ok');
    expect(lockOn?.detail).toContain('30 days');

    const off = archiveTestChecklist({ ok: true, target: 's3', message: 'listed' }, 0);
    const lockOff = off.items.find((i) => i.name === 'Object Lock');
    expect(lockOff?.state).toBe('warn');
  });

  it('does not show an Object Lock line for a local directory', () => {
    const list = archiveTestChecklist({ ok: true, target: 'local', message: 'writable' }, 30);
    expect(list.items.find((i) => i.name === 'Object Lock')).toBeUndefined();
  });

  it('lists the directory checks with their warn state', () => {
    const list = archiveTestChecklist({
      ok: true,
      target: 'local',
      message: 'writable',
      checks: [
        { name: 'write', ok: true, detail: 'wrote and read back a test file' },
        { name: 'location', ok: true, warn: true, detail: 'outside the allowed root' },
        { name: 'mount', ok: false, detail: 'not a mount point' },
      ],
      staging_checks: [{ name: 'write', ok: true }],
    });
    expect(list.dirChecks.map((c) => c.state)).toEqual(['ok', 'warn', 'bad']);
    expect(list.stagingChecks).toHaveLength(1);
  });

  it('shows the filesystem warnings as warnings', () => {
    const list = archiveTestChecklist({
      ok: true,
      target: 's3',
      message: 'listed',
      warnings: ['The archive target is on the same filesystem as the database volume.'],
    });
    const fs = list.items.find((i) => i.name === 'Filesystem');
    expect(fs?.state).toBe('warn');
  });
});

describe('underAllowedRoot', () => {
  it('respects the path boundary', () => {
    expect(underAllowedRoot('/archive', '/archive')).toBe(true);
    expect(underAllowedRoot('/archive/staging', '/archive')).toBe(true);
    // A bare string prefix would say true here.
    expect(underAllowedRoot('/archive-staging', '/archive')).toBe(false);
    expect(underAllowedRoot('/other', '/archive')).toBe(false);
  });

  it('is false without a root', () => {
    expect(underAllowedRoot('/archive', '')).toBe(false);
    expect(underAllowedRoot(undefined, '/archive')).toBe(false);
  });
});

describe('archiveFolders', () => {
  it('defaults a nil dirs slice to an empty list', () => {
    const folders = archiveFolders({ ok: true, root: '/archive', path: '/archive' });
    expect(folders.dirs).toEqual([]);
    expect(folders.truncated).toBe(false);
    expect(folders.ok).toBe(true);
  });

  it('keeps the parent, the note, the mount flag and the truncation', () => {
    const folders = archiveFolders({
      ok: true,
      root: '/archive',
      path: '/archive/staging',
      parent: '/archive',
      dirs: [{ name: 'staging', path: '/archive/staging' }],
      note: 'outside the root',
      root_mounted: false,
      truncated: true,
    });
    expect(folders.parent).toBe('/archive');
    expect(folders.note).toBe('outside the root');
    expect(folders.rootMounted).toBe(false);
    expect(folders.truncated).toBe(true);
  });

  it('copes with no response at all', () => {
    const folders = archiveFolders(undefined);
    expect(folders.dirs).toEqual([]);
    expect(folders.path).toBe('');
  });
});

describe('archiveStreamWarnings', () => {
  const settings: ArchiveSettingsResponse = {
    target: 's3',
    fields: [
      { key: 'ARCHIVE_SYSLOG_ENABLED', kind: 'bool', value: 'true', source: 'env' },
      { key: 'ARCHIVE_FLOWS_ENABLED', kind: 'bool', value: 'false', source: 'env' },
    ],
  };

  it('warns that switching a stream OFF deletes its raw rows', () => {
    const notes = archiveStreamWarnings(settings, { ARCHIVE_SYSLOG_ENABLED: 'false' });
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('Turning syslog OFF');
    expect(notes[0]).toContain('deleted without waiting for the archive');
    expect(notes[0]).toContain('sealed partial');
  });

  it('warns that switching a stream ON runs the preflight', () => {
    const notes = archiveStreamWarnings(settings, { ARCHIVE_FLOWS_ENABLED: 'true' });
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('Turning flows ON');
  });

  it('warns when REVERTING a switch falls back to an environment that has it off', () => {
    const stored: ArchiveSettingsResponse = {
      target: 's3',
      fields: [
        {
          key: 'ARCHIVE_SYSLOG_ENABLED',
          kind: 'bool',
          value: 'true',
          env_value: 'false',
          source: 'ui',
        },
      ],
    };
    const notes = archiveStreamWarnings(stored, {}, ['ARCHIVE_SYSLOG_ENABLED']);
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain('Turning syslog OFF');
  });

  it('says nothing when the draft leaves a stream alone', () => {
    expect(archiveStreamWarnings(settings, {})).toEqual([]);
    expect(archiveStreamWarnings(settings, { ARCHIVE_SYSLOG_ENABLED: 'true' })).toEqual([]);
  });
});

describe('archiveChangedKeys', () => {
  it('lists the stored and the reverted keys, sorted', () => {
    expect(archiveChangedKeys({ ARCHIVE_TARGET: 'local' }, ['ARCHIVE_S3_BUCKET'])).toEqual([
      'ARCHIVE_S3_BUCKET',
      'ARCHIVE_TARGET',
    ]);
  });
});

describe('archiveChangedDraft', () => {
  const fields: ArchiveSettingField[] = [
    { key: 'ARCHIVE_TARGET', kind: 'string', value: 's3', source: 'default' },
    { key: 'ARCHIVE_S3_BUCKET', kind: 'string', value: 'my-bucket', source: 'env' },
    { key: 'ARCHIVE_MIN_AGE_HOURS', kind: 'int', value: '24', source: 'default' },
    { key: 'ARCHIVE_SYSLOG_ENABLED', kind: 'bool', value: 'false', source: 'default' },
    { key: 'ARCHIVE_S3_SECRET_ACCESS_KEY', kind: 'secret', value: '', source: 'default' },
    { key: 'ARCHIVE_OBJECT_LOCK_DAYS', kind: 'int', value: '30', source: 'env' },
  ];

  /*
   * The form's value for a key: the operator's edit, or the value in
   * effect — the same thing the console's getArchVal does.
   */
  const valueOf =
    (edits: Record<string, string>) =>
    (key: string): string => {
      if (key in edits) return edits[key];
      const field = fields.find((f) => f.key === key);
      return field?.kind === 'secret' ? '' : (field?.value ?? '');
    };

  it('sends only the keys the operator changed', () => {
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_TARGET: 'local' }),
    });
    expect(draft.set).toEqual({ ARCHIVE_TARGET: 'local' });
    expect(draft.revert).toEqual([]);
  });

  it('sends nothing when the operator changed nothing', () => {
    const draft = archiveChangedDraft({ fields, valueOf: valueOf({}) });
    expect(draft.set).toEqual({});
    expect(draft.revert).toEqual([]);
  });

  it('compares a number by its value, not by its text', () => {
    // "024" is the same number as "24": sending it would store a change
    // that is not one.
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_MIN_AGE_HOURS: '024' }),
    });
    expect(draft.set).toEqual({});
  });

  it('sends a number that really changed', () => {
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_MIN_AGE_HOURS: '48' }),
    });
    expect(draft.set).toEqual({ ARCHIVE_MIN_AGE_HOURS: '48' });
  });

  it('ignores edge whitespace on a string', () => {
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_S3_BUCKET: '  my-bucket  ' }),
    });
    expect(draft.set).toEqual({});
  });

  it('ignores edge whitespace on a number', () => {
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_OBJECT_LOCK_DAYS: ' 30 ' }),
    });
    expect(draft.set).toEqual({});
  });

  it('sends a bool as its checkbox state, never blank', () => {
    // The server answers "X needs a value" for a blank bool, so a bool the
    // operator unchecked is sent as "false" and one nobody touched is not
    // sent at all.
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_SYSLOG_ENABLED: 'true' }),
    });
    expect(draft.set).toEqual({ ARCHIVE_SYSLOG_ENABLED: 'true' });
  });

  it('does not send a blank bool that nobody touched', () => {
    // The form's baseline for a bool is the value in effect; a blank one
    // (the field was never reported) must not become a "false" in the
    // request.
    const draft = archiveChangedDraft({
      fields: fields.filter((f) => f.key === 'ARCHIVE_SYSLOG_ENABLED'),
      valueOf: () => '',
    });
    expect(draft.set).toEqual({});
  });

  it('sends a secret only when the operator typed one', () => {
    expect(
      archiveChangedDraft({ fields, valueOf: valueOf({}) }).set,
    ).not.toHaveProperty('ARCHIVE_S3_SECRET_ACCESS_KEY');
    expect(
      archiveChangedDraft({
        fields,
        valueOf: valueOf({ ARCHIVE_S3_SECRET_ACCESS_KEY: 'typed' }),
      }).set,
    ).toEqual({ ARCHIVE_S3_SECRET_ACCESS_KEY: 'typed' });
  });

  it('puts a reverted key in revert and never in set', () => {
    // The server refuses a key that is both ("X is both set and reverted").
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_S3_BUCKET: 'new-bucket' }),
      revert: ['ARCHIVE_S3_BUCKET'],
    });
    expect(draft.set).not.toHaveProperty('ARCHIVE_S3_BUCKET');
    expect(draft.revert).toEqual(['ARCHIVE_S3_BUCKET']);
  });

  it('leaves a locked key out entirely', () => {
    const draft = archiveChangedDraft({
      fields,
      valueOf: valueOf({ ARCHIVE_S3_BUCKET: 'new-bucket' }),
      locked: ['ARCHIVE_S3_BUCKET'],
    });
    expect(draft.set).not.toHaveProperty('ARCHIVE_S3_BUCKET');
    expect(draft.revert).toEqual([]);
  });

  it('compares the lock mode in the case the form holds it', () => {
    const lockFields: ArchiveSettingField[] = [
      { key: 'ARCHIVE_OBJECT_LOCK_MODE', kind: 'string', value: 'GOVERNANCE', source: 'env' },
    ];
    // The form shows the upper case; the server may report the lower one.
    expect(
      archiveChangedDraft({
        fields: lockFields,
        valueOf: valueOf({ ARCHIVE_OBJECT_LOCK_MODE: 'governance' }),
      }).set,
    ).toEqual({});
    expect(
      archiveChangedDraft({
        fields: lockFields,
        valueOf: valueOf({ ARCHIVE_OBJECT_LOCK_MODE: 'COMPLIANCE' }),
      }).set,
    ).toEqual({ ARCHIVE_OBJECT_LOCK_MODE: 'COMPLIANCE' });
  });
});
