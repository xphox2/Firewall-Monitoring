/**
 * The console's display timezone.
 *
 * The zone is the SERVER's answer, not the browser's: `/admin/api/display-settings`
 * returns the configured `display_timezone` to every role, and the shell
 * hydrates it once so every page formats timestamps in it.
 *
 * A stale `display_timezone` left in localStorage by the classic console must
 * never win over the server value, so the value the formatters read is the
 * one the shell last received from the server — never the stored one. The
 * classic console reads the same localStorage key, so the shell keeps
 * writing it (that is how the two consoles stay in step), but it never
 * TRUSTS it.
 */

/** The zone the server falls back to when no row is configured. */
export const DEFAULT_DISPLAY_TIMEZONE = 'America/New_York';

/**
 * The localStorage key the classic console uses. The shell writes it (so the
 * classic console follows the server value) and never reads it.
 */
export const DISPLAY_TIMEZONE_STORAGE_KEY = 'display_timezone';

/**
 * The query key of the shell's display-settings query. The System -> Display
 * tab invalidates it after a save, so the shell refetches the server value.
 */
export const DISPLAY_SETTINGS_QUERY_KEY = ['display-settings', 'timezone'] as const;

/**
 * The `/admin/api/display-settings` payload, after the API client has
 * unwrapped the `{ success, data }` envelope.
 */
export interface DisplaySettings {
  display_timezone?: string;
}

/** Trims a timezone, or null when there is nothing usable. */
export function normalizeTimezone(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * True when the runtime can format in that zone. A misconfigured value must
 * not throw on every timestamp; it falls back to the browser's own zone.
 */
export function isSupportedTimezone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

/**
 * The timezone out of a `/admin/api/display-settings` payload.
 *
 * The payload is the settings map (the API client unwraps the envelope), so
 * the field is `display_timezone`. Anything else — a missing field, a blank
 * string, a zone the runtime cannot format — yields null, and the caller
 * falls back to the server's own default.
 */
export function readDisplayTimezone(payload: unknown): string | null {
  if (!payload || typeof payload !== 'object') return null;
  const raw = (payload as { display_timezone?: unknown }).display_timezone;
  const tz = normalizeTimezone(raw);
  if (!tz) return null;
  if (tz === 'local') return tz;
  return isSupportedTimezone(tz) ? tz : null;
}

/**
 * The zone to APPLY, whatever a caller supplied.
 *
 * A blank or unusable value becomes the server's own default rather than
 * the browser's own zone: the console renders every timestamp in the
 * CONFIGURED zone, and "no configured zone" is America/New_York on the
 * server too. A zone the runtime cannot format would make every
 * `Intl.DateTimeFormat` call throw, so it is refused the same way.
 */
export function resolveDisplayTimezone(raw: unknown): string {
  const tz = normalizeTimezone(raw);
  if (!tz) return DEFAULT_DISPLAY_TIMEZONE;
  if (tz === 'local') return tz;
  return isSupportedTimezone(tz) ? tz : DEFAULT_DISPLAY_TIMEZONE;
}
