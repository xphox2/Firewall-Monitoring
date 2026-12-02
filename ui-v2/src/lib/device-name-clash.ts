/**
 * The device NAME clashes the server answers with a 409.
 *
 * Names are unique among ACTIVE devices only, so two different 409s can come
 * back from the device routes:
 *
 *   - CREATE with a name a RETIRED device still holds. The server answers
 *     409 with the retired device's id, so the console can offer to restore
 *     it (same id, history reattaches) or to create a NEW device that reuses
 *     the name (the create is re-posted with `reuse_name: true`).
 *     internal/api/handlers/handlers_devices.go — CreateDevice, ~:112-172.
 *   - RESTORE a device whose name an ACTIVE device holds meanwhile. The
 *     server answers a plain 409 "device name already in use", and the
 *     console asks for a new name and re-posts the restore with it.
 *     internal/api/handlers/handlers_devices.go — RestoreDevice, ~:690-712.
 *
 * Both are parsed here so the console's handling is a pure function of the
 * response and can be pinned by a unit test.
 */

/** The details of a create that collided with a retired device's name. */
export interface RetiredNameClash {
  /** The id of the retired device that holds the name. */
  retiredDeviceId: number;
  /** When it was retired, if the server said. */
  retiredAt?: string | null;
  /** How many retired devices share the name. */
  retiredCount?: number;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === 'object') return value as Record<string, unknown>;
  return null;
}

/** The HTTP status of an error, or 0 when it is not an HTTP error. */
export function errorStatus(err: unknown): number {
  const rec = asRecord(err);
  if (!rec) return 0;
  const status = rec.status;
  return typeof status === 'number' ? status : 0;
}

/** The error message, or '' when there is none. */
export function errorMessage(err: unknown): string {
  const rec = asRecord(err);
  if (!rec) return '';
  return typeof rec.message === 'string' ? rec.message : '';
}

/**
 * The retired-name advisory of a failed CREATE, or null.
 *
 * The server puts the retired device's id in the 409 body next to the error
 * (internal/api/handlers/handlers_devices.go — CreateDevice), so the console
 * can tell "this name belongs to a retired device" from "an active device
 * already holds it".
 */
export function parseRetiredNameClash(err: unknown): RetiredNameClash | null {
  if (errorStatus(err) !== 409) return null;
  const details = asRecord(asRecord(err)?.details);
  if (!details) return null;
  const id = details.retired_device_id;
  if (typeof id !== 'number' || !isFinite(id)) return null;
  const clash: RetiredNameClash = { retiredDeviceId: id };
  if (typeof details.retired_at === 'string') clash.retiredAt = details.retired_at;
  if (typeof details.retired_count === 'number') clash.retiredCount = details.retired_count;
  return clash;
}

/**
 * Whether a failed RESTORE was refused because an ACTIVE device holds the
 * name.
 *
 * The restore route answers 409 for three different reasons ("device is not
 * retired", "a purge job is running for this device", "device name already
 * in use"); only the last one can be fixed by renaming, so the message is
 * matched and not the status.
 */
export function isNameInUseConflict(err: unknown): boolean {
  if (errorStatus(err) !== 409) return false;
  return /already in use/i.test(errorMessage(err));
}

/**
 * The name the console offers as the default when a restore has to be
 * renamed (V1's default: `<name>-old`,
 * cmd/api/static/js/admin-device-detail.js:242).
 */
export function defaultRestoreName(name: string | null | undefined): string {
  return `${name || 'device'}-old`;
}
