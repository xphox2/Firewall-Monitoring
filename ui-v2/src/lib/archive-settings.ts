/**
 * The raw archive's settings form: the Test connection checklist, the folder
 * picker and the save's result.
 *
 * The shapes come from the Go handlers:
 *
 *   - `internal/api/handlers/handlers_archive_settings.go` — the settings
 *     view (GET /admin/api/archive/settings), the Test connection answer
 *     (POST /admin/api/archive/settings/test) and the save's answer;
 *   - `internal/api/handlers/handlers_archive_local.go` — the folder picker
 *     (GET /admin/api/archive/settings/folders).
 *
 * The bug this file exists for: the Test connection answer carries
 * `staging`, `staging_ok` and `staging_checks`, and the V2 console read
 * neither — so a staging directory that FAILED was drawn as a green,
 * passed test. The checks also carry `warn`, which means "a finding that
 * does not stop the archive", not "passed".
 */

/** One check of a directory probe (internal/archive/local/probe.go). */
export interface ArchiveCheck {
  name: string;
  /** OK false is a failure. */
  ok: boolean;
  /** Warn is a finding that does not stop the archive. */
  warn?: boolean;
  detail?: string;
}

export interface ArchiveTestResult {
  ok: boolean;
  /** s3 or local. */
  target?: string;
  /** The refusal or failure reason. */
  message?: string;
  /** The target's directory probe (the local target only). */
  checks?: ArchiveCheck[];
  /** The staging directory's result. */
  staging?: string;
  /** Whether the staging directory passed. Absent when it was not probed. */
  staging_ok?: boolean;
  /** The staging directory's probe. */
  staging_checks?: ArchiveCheck[];
  /** The filesystem comparisons. */
  warnings?: string[];
}

export interface ArchiveFolder {
  name: string;
  path: string;
}

export interface ArchiveFoldersResponse {
  ok?: boolean;
  /** The allowed root (ARCHIVE_ALLOWED_ROOT). */
  root?: string;
  /** The directory being listed. */
  path?: string;
  /** The parent directory, when the listing is not at the root. */
  parent?: string;
  /** The subdirectories. */
  dirs?: ArchiveFolder[];
  /** Why the picker started somewhere else. */
  note?: string;
  /** Why the listing failed. */
  message?: string;
  /** Whether the allowed root is a mount point. */
  root_mounted?: boolean;
  fs_type?: string;
  free_bytes?: number;
  /** Only the first 500 subdirectories are listed. */
  truncated?: boolean;
}

export interface ArchiveSettingField {
  key: string;
  kind: 'string' | 'int' | 'bool' | 'secret';
  section?: string;
  location?: boolean;
  connection?: boolean;
  value: string;
  env_value?: string;
  source: 'ui' | 'env' | 'default';
  /** Secret only: whether a value is stored. */
  set?: boolean;
  /** Secret only: the key id's last four characters. */
  hint?: string;
}

export interface ArchiveSettingsResponse {
  target: 's3' | 'local';
  location_locked?: boolean;
  syslog_enabled?: boolean;
  flows_enabled?: boolean;
  /** Why the configuration in effect is refused ("" = valid). */
  problem?: string;
  /** The free space an enabled stream's staging directory needs. */
  staging_min_free?: number;
  /** ARCHIVE_ALLOWED_ROOT, set in the environment. */
  allowed_root?: string;
  /** Why the allowed root cannot be used. */
  allowed_root_problem?: string;
  /** The staging directory in effect is outside the allowed root. */
  staging_outside_root?: boolean;
  /** The database volume no archive directory may be in. */
  database_dir?: string;
  fields: ArchiveSettingField[];
}

export interface ArchiveSaveResult {
  settings?: ArchiveSettingsResponse;
  /** The server's warnings (a stream switched off, …). */
  warnings?: string[];
  message?: string;
}

// --- Test connection ------------------------------------------------------

/** The state of one line of the checklist. */
export type ArchiveCheckState = 'ok' | 'warn' | 'bad';

export interface ArchiveChecklistItem {
  state: ArchiveCheckState;
  /** The line's name: "Object Lock", "Staging directory", … */
  name: string;
  /** The line's detail. */
  detail?: string;
}

export interface ArchiveChecklist {
  /** Whether the whole test passed. */
  passed: boolean;
  /** The headline: "Test passed" or "Test found a problem". */
  headline: string;
  /** The main lines: the target, Object Lock, staging, the filesystem notes. */
  items: ArchiveChecklistItem[];
  /** The target directory's own checks. */
  dirChecks: ArchiveChecklistItem[];
  /** The staging directory's own checks. */
  stagingChecks: ArchiveChecklistItem[];
}

/**
 * The state of one probe check.
 *
 * `warn` is NOT a pass: it is a finding that does not stop the archive, and
 * drawing it as "PASS" told the operator a warning was a clean bill of
 * health.
 */
export function checkState(check: ArchiveCheck): ArchiveCheckState {
  if (!check.ok) return 'bad';
  if (check.warn) return 'warn';
  return 'ok';
}

/** The word the checklist shows for a state. */
export function checkStateWord(state: ArchiveCheckState): string {
  switch (state) {
    case 'ok':
      return 'PASS';
    case 'warn':
      return 'WARNING';
    default:
      return 'FAIL';
  }
}

/**
 * The Test connection answer as a checklist.
 *
 * The test passes only when the TARGET passed AND the staging directory
 * passed: `staging_ok === false` is a failure of the whole test, whatever
 * `ok` says.
 *
 * `objectLockDays` is the retention the form will apply: the object lock
 * line says what the bucket does, and the days come from the form (the
 * typed value, or the effective one).
 */
export function archiveTestChecklist(
  result: ArchiveTestResult,
  objectLockDays?: number,
): ArchiveChecklist {
  const local = result.target === 'local';
  const stagingFailed = result.staging_ok === false;

  const items: ArchiveChecklistItem[] = [
    {
      state: result.ok ? 'ok' : 'bad',
      name: local ? 'Archive directory' : 'Bucket reachable and listable',
      detail: result.message,
    },
  ];

  // The Object Lock line only says something about an S3 bucket: a local
  // directory has no Object Lock at all.
  if (!local && result.ok) {
    const days = Number(objectLockDays ?? 0);
    items.push(
      days > 0
        ? {
            state: 'ok',
            name: 'Object Lock',
            detail: `enabled on the bucket; ${days} days applied to every object`,
          }
        : {
            state: 'warn',
            name: 'Object Lock',
            detail: 'off: anyone holding the key can delete the archive',
          },
    );
  }

  if (result.staging !== undefined || result.staging_ok !== undefined) {
    items.push({
      state: stagingFailed ? 'bad' : 'ok',
      name: 'Staging directory',
      detail: result.staging,
    });
  }

  for (const warning of result.warnings ?? []) {
    items.push({ state: 'warn', name: 'Filesystem', detail: warning });
  }

  const toItem = (c: ArchiveCheck): ArchiveChecklistItem => ({
    state: checkState(c),
    name: c.name,
    detail: c.detail,
  });

  return {
    passed: result.ok && !stagingFailed,
    headline: result.ok && !stagingFailed ? 'Test passed' : 'Test found a problem',
    items,
    dirChecks: (result.checks ?? []).map(toItem),
    stagingChecks: (result.staging_checks ?? []).map(toItem),
  };
}

// --- The folder picker ----------------------------------------------------

/**
 * Whether a path is at or below the allowed root.
 *
 * On a path BOUNDARY, not a bare string prefix: `/archive-staging` must not
 * read as being under `/archive`.
 */
export function underAllowedRoot(path: string | undefined | null, root?: string | null): boolean {
  if (!path || !root) return false;
  return path === root || path.startsWith(root.replace(/\/$/, '') + '/');
}

/** The picker's listing, defaulted: a Go nil slice must never be `.map`ped. */
export function archiveFolders(res: ArchiveFoldersResponse | undefined | null): {
  path: string;
  root: string;
  parent?: string;
  dirs: ArchiveFolder[];
  note?: string;
  message?: string;
  rootMounted?: boolean;
  fsType?: string;
  freeBytes?: number;
  truncated: boolean;
  ok: boolean;
} {
  return {
    path: res?.path ?? '',
    root: res?.root ?? '',
    parent: res?.parent,
    dirs: res?.dirs ?? [],
    note: res?.note,
    message: res?.message,
    rootMounted: res?.root_mounted,
    fsType: res?.fs_type,
    freeBytes: res?.free_bytes,
    truncated: Boolean(res?.truncated),
    ok: res?.ok !== false,
  };
}

// --- The save -------------------------------------------------------------

/** The streams a draft can switch on or off. */
const STREAM_SWITCHES: Array<{ key: string; name: string }> = [
  { key: 'ARCHIVE_SYSLOG_ENABLED', name: 'syslog' },
  { key: 'ARCHIVE_FLOWS_ENABLED', name: 'flows' },
];

/**
 * The consequences of switching a stream on or off, for the save's
 * confirmation.
 *
 * Switching one OFF is the dangerous half: its raw rows are then deleted
 * without waiting for the archive, and every month until it is switched back
 * on is sealed partial. The operator must be told that before saving, not
 * after.
 */
export function archiveStreamWarnings(
  before: ArchiveSettingsResponse | undefined | null,
  after: Record<string, string>,
  revert: string[] = [],
): string[] {
  const fields = before?.fields ?? [];
  // The value in effect NOW (before the draft is applied).
  const currentOf = (key: string): boolean => {
    const field = fields.find((f) => f.key === key);
    return (field?.value ?? '') === 'true';
  };
  // The value the draft would leave behind.
  const afterOf = (key: string): boolean => {
    if (after[key] !== undefined) return after[key] === 'true';
    // A reverted switch falls back to the environment's value, which can be
    // OFF while the stored one is ON.
    if (revert.includes(key)) {
      return (fields.find((f) => f.key === key)?.env_value ?? '') === 'true';
    }
    return currentOf(key);
  };
  const notes: string[] = [];
  for (const { key, name } of STREAM_SWITCHES) {
    const was = currentOf(key);
    const now = afterOf(key);
    if (was === now) continue;
    if (now) {
      notes.push(
        `Turning ${name} ON: the server runs the target preflight and checks the staging directory before it saves.`,
      );
    } else {
      notes.push(
        `Turning ${name} OFF: its raw rows are then deleted without waiting for the archive, and every month until it is switched back on is sealed partial.`,
      );
    }
  }
  return notes;
}

/** The keys a draft changes, sorted. */
export function archiveChangedKeys(
  set: Record<string, string>,
  revert: string[],
): string[] {
  const keys = new Set<string>([...Object.keys(set), ...revert]);
  return Array.from(keys).sort();
}

// --- The draft the form sends ---------------------------------------------

/** The value of a field as its control holds it (V1's `norm`). */
export function normalizeArchiveValue(key: string, value: string): string {
  const v = value == null ? '' : String(value);
  if (key === 'ARCHIVE_OBJECT_LOCK_MODE') return v.toUpperCase();
  if (key === 'ARCHIVE_SEAL_REVERIFY') return v.toLowerCase();
  return v;
}

/** The draft: the keys the form CHANGES, and the keys it REVERTS. */
export interface ArchiveDraft {
  /** The keys to store, with their new values. */
  set: Record<string, string>;
  /** The keys whose stored value is removed (the environment's applies again). */
  revert: string[];
}

export interface ArchiveDraftInput {
  /** Every field the server reported. */
  fields: ArchiveSettingField[];
  /** The value the form currently holds for a key. */
  valueOf: (key: string) => string;
  /** The keys the operator marked for revert. */
  revert?: string[];
  /** The keys the server has locked (their location is fixed). */
  locked?: string[];
}

/**
 * Whether a field's value really CHANGED.
 *
 * The comparison is by VALUE, not by text:
 *
 *   - a numeric field that reads "030" against the stored "30" is the same
 *     number, so it is not a change;
 *   - a string with edge whitespace is the same string;
 *   - the lock mode is stored in the case the server has it in and the
 *     form shows the upper case (or the other way round), so both sides
 *     are normalised before they are compared.
 *
 * Sending the difference would store a change that is not one, and the
 * form would report a modified field nobody touched.
 */
export function archiveValueChanged(
  key: string,
  kind: ArchiveSettingField['kind'],
  next: string,
  current: string,
): boolean {
  const a = normalizeArchiveValue(key, String(next ?? '').trim());
  const b = normalizeArchiveValue(key, String(current ?? '').trim());
  if (a === b) return false;
  if (kind === 'int' && a !== '' && b !== '') {
    const na = Number(a);
    const nb = Number(b);
    if (Number.isFinite(na) && Number.isFinite(nb)) return na !== nb;
  }
  return true;
}

/**
 * The draft the form sends: the keys the operator CHANGED.
 *
 * The V1 console sent only the changed keys
 * (cmd/api/static/js/admin-archive-settings.js, `draft()`), and the server
 * applies them ON TOP of the configuration in effect. Sending every field
 * instead is not the same thing: the server refuses a blank bool or int
 * ("ARCHIVE_MIN_AGE_HOURS needs a value"), so a field nobody touched could
 * fail the whole request.
 *
 * The rules, one by one:
 *
 *   - a key marked for revert goes into `revert` and NEVER into `set`: the
 *     server refuses a key that is both ("X is both set and reverted");
 *   - a locked key (its location is fixed) is left out entirely;
 *   - a secret is sent only when the operator typed one — the stored value
 *     is never returned, so any typed value is a change;
 *   - a bool is the checkbox's state ("true"/"false"), never a blank: the
 *     server answers "needs a value" for a blank bool;
 *   - everything else is sent when it differs from the value in effect.
 */
export function archiveChangedDraft(input: ArchiveDraftInput): ArchiveDraft {
  const set: Record<string, string> = {};
  const revert: string[] = [];
  const reverted = new Set(input.revert ?? []);
  const locked = new Set(input.locked ?? []);

  for (const field of input.fields ?? []) {
    if (reverted.has(field.key)) {
      revert.push(field.key);
      continue;
    }
    if (locked.has(field.key)) continue;

    const current = input.valueOf(field.key) ?? '';

    if (field.kind === 'secret') {
      const typed = current.trim();
      if (typed !== '') set[field.key] = typed;
      continue;
    }

    // A bool is the checkbox's state, never the raw text: the server answers
    // "needs a value" for a blank bool. Everything else is the trimmed text.
    const value =
      field.kind === 'bool' ? (current === 'true' ? 'true' : 'false') : current.trim();

    // V1 compares the form's value with the value IN EFFECT, so a field
    // nobody touched is never sent — by VALUE, not by text: "030" against
    // "30" is the same number, and edge whitespace is not a change.
    if (archiveValueChanged(field.key, field.kind, value, field.value ?? '')) {
      set[field.key] = value;
    }
  }

  return { set, revert: revert.sort() };
}
