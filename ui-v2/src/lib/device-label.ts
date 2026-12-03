import { formatDay } from './utils';

/**
 * A device's name for pickers and chips: the plain name while it is active,
 * `name (retired YYYY-MM-DD)` once it is retired — so a rule, a filter or a
 * tunnel still bound to a retired device is labelled honestly, and two
 * retirements can be told apart. (V1's `deviceOptionLabel`.)
 */
export function deviceOptionLabel(
  device: { name?: string | null; retired_at?: string | null } | null | undefined,
): string {
  if (!device) return '';
  const name = device.name != null ? String(device.name) : '';
  return `${name}${retiredSuffix(device.retired_at)}`;
}

/** ` (retired YYYY-MM-DD)` for a retired device, '' for an active one. */
export function retiredSuffix(retiredAt: string | null | undefined): string {
  if (!retiredAt) return '';
  const day = formatDay(retiredAt);
  return day ? ` (retired ${day})` : ' (retired)';
}

/**
 * The two letters of a device's avatar on its page (V1: the first two
 * characters of the name, upper-cased). Code points, not UTF-16 units, so a
 * name that starts with an emoji or an accented letter is not cut in half.
 */
export function deviceInitials(name: string | null | undefined): string {
  const text = (name ?? '').trim();
  if (!text) return '?';
  return Array.from(text).slice(0, 2).join('').toUpperCase();
}
