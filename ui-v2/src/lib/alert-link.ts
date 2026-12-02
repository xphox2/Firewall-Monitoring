/**
 * The alert deep links.
 *
 * Every notification link used to point at `<base>/admin/#alert/<id>` — a
 * hash fragment the legacy console owned. The V2 console uses a QUERY
 * parameter instead (`?alert=<id>`): it survives a copy/paste, it names the
 * alert in the address bar, and it is the form the server emits now.
 *
 * The old hash form is still accepted: `rewriteLegacyAlertHash` turns it
 * into the query form BEFORE the router renders, so a link that is already
 * sitting in an operator's inbox keeps working after `/admin` moved to V2.
 */

/** An alert id: a positive integer, like the server's ids. */
function toAlertId(value: string | null | undefined): number | null {
  const raw = String(value ?? '').trim();
  if (!/^\d+$/.test(raw)) return null;
  const id = Number(raw);
  return Number.isSafeInteger(id) && id > 0 ? id : null;
}

/** The alert id in a `#alert/<id>` fragment, or null. */
export function parseAlertHash(hash: string | null | undefined): number | null {
  const raw = String(hash ?? '').trim();
  const match = /^#alert\/(\d+)$/.exec(raw);
  return match ? toAlertId(match[1]) : null;
}

/** The alert id in an `?alert=<id>` query parameter, or null. */
export function parseAlertParam(value: string | null | undefined): number | null {
  return toAlertId(value);
}

/**
 * `<base>/alerts?alert=<id>` — the deep link that opens one alert.
 *
 * `base` is the router's base (`__FWMON_BASE__`), so the link lands on the
 * V2 console's alerts page and not on the legacy `/admin` one.
 */
export function buildAlertDeepLink(base: string, id: number): string {
  const root = String(base ?? '').replace(/\/+$/, '');
  return `${root}/alerts?alert=${id}`;
}

/**
 * The legacy hash rewritten into the V2 deep link, or null when the hash is
 * not an alert hash (a settings hash, say) and must be left alone.
 */
export function rewriteLegacyAlertHash(
  hash: string | null | undefined,
  base: string,
): string | null {
  const id = parseAlertHash(hash);
  return id === null ? null : buildAlertDeepLink(base, id);
}
