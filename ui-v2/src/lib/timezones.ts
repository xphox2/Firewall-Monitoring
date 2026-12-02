import { isSupportedTimezone, normalizeTimezone } from './display-timezone';

/**
 * The timezone picker.
 *
 * The server stores whatever it is sent (it checks the length only), and the
 * value is then pushed into every console's timestamp formatting. A typo
 * would be saved and every timestamp would silently fall back to another
 * zone. So the picker offers a fixed list, and a hand-typed zone is checked
 * against the runtime's own zone database before it can be saved.
 */

/** The zones the classic console offered, west to east. */
export const TIMEZONE_CHOICES = [
  'Pacific/Midway',
  'Pacific/Honolulu',
  'America/Anchorage',
  'America/Los_Angeles',
  'America/Phoenix',
  'America/Denver',
  'America/Chicago',
  'America/New_York',
  'America/Halifax',
  'America/St_Johns',
  'America/Sao_Paulo',
  'America/Argentina/Buenos_Aires',
  'Atlantic/South_Georgia',
  'Atlantic/Azores',
  'UTC',
  'Europe/London',
  'Europe/Paris',
  'Europe/Berlin',
  'Europe/Helsinki',
  'Europe/Moscow',
  'Asia/Dubai',
  'Asia/Karachi',
  'Asia/Kolkata',
  'Asia/Dhaka',
  'Asia/Bangkok',
  'Asia/Shanghai',
  'Asia/Tokyo',
  'Australia/Sydney',
  'Pacific/Auckland',
  'Pacific/Fiji',
] as const;

/** Why a zone cannot be saved, or null when it can. */
export function timezoneError(raw: unknown): string | null {
  const tz = normalizeTimezone(raw);
  if (!tz) return 'Choose a timezone.';
  if (tz.length > 64) return 'A timezone name is at most 64 characters.';
  if (!isSupportedTimezone(tz)) {
    return `"${tz}" is not a timezone this browser knows. Use an IANA name such as Europe/Berlin.`;
  }
  return null;
}

/** `America/New York (EST)`; the bare name when the zone cannot be formatted. */
export function timezoneLabel(tz: string, now: Date = new Date()): string {
  const name = tz.replace(/_/g, ' ');
  try {
    const parts = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      timeZoneName: 'short',
    }).formatToParts(now);
    const short = parts.find((p) => p.type === 'timeZoneName')?.value;
    return short ? `${name} (${short})` : name;
  } catch {
    return name;
  }
}

/**
 * The picker's options.
 *
 * A stored zone that is not in the list (set through the API, or by an
 * older console) is kept as an extra option, so opening the page never
 * silently changes the value.
 */
export function timezoneOptions(
  current: string | null | undefined,
  now: Date = new Date(),
): Array<{ value: string; label: string }> {
  const options = TIMEZONE_CHOICES.map((tz) => ({ value: tz as string, label: timezoneLabel(tz, now) }));
  const tz = normalizeTimezone(current);
  if (tz && !options.some((o) => o.value === tz)) {
    options.unshift({
      value: tz,
      label: isSupportedTimezone(tz) ? timezoneLabel(tz, now) : `${tz} (not a known timezone)`,
    });
  }
  return options;
}
