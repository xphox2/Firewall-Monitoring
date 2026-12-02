/**
 * The classic console's URLs, mapped onto this console's routes.
 *
 * A bookmark, a chat message or a ticket can still hold a classic URL. Two
 * things used to be dropped on the redirect: the query string (a filtered
 * audit or NOC link opened unfiltered) and the settings `#section` anchor
 * (every `/settings#…` link landed on Storage).
 */

/** Where each classic Settings section lives now. */
const SETTINGS_SECTION_TARGETS: Record<string, string> = {
  access: '/configuration/system?tab=users',
  users: '/configuration/system?tab=users',
  account: '/configuration/system?tab=profile',
  alerting: '/configuration/alerting',
  detection: '/configuration/alerting?tab=thresholds',
  notifications: '/configuration/integrations',
  reports: '/configuration/system?tab=reports',
  display: '/configuration/system?tab=display',
  retention: '/configuration/storage',
};

/** The default: the section the classic Settings page opened on. */
export const SETTINGS_DEFAULT_TARGET = '/configuration/storage';

/** The route for `/settings#<section>`. An unknown section is the default. */
export function settingsHashTarget(hash: string | null | undefined): string {
  const section = String(hash ?? '')
    .replace(/^#/, '')
    .trim()
    .toLowerCase();
  return SETTINGS_SECTION_TARGETS[section] ?? SETTINGS_DEFAULT_TARGET;
}

/**
 * An alias target with the incoming query string kept.
 *
 * The target's own parameters win (the alias decides the tab); every other
 * incoming parameter is carried over, and so is the hash.
 */
export function aliasTarget(
  target: string,
  search: string | null | undefined,
  hash: string | null | undefined = '',
): string {
  const [path, targetQuery = ''] = target.split('?');
  const merged = new URLSearchParams(String(search ?? '').replace(/^\?/, ''));
  for (const [key, value] of new URLSearchParams(targetQuery)) merged.set(key, value);
  const query = merged.toString();
  const fragment = String(hash ?? '');
  return `${path}${query ? `?${query}` : ''}${fragment && fragment !== '#' ? fragment : ''}`;
}

/**
 * The route for the classic `/connections` page and `/connections/<id>`.
 *
 * `/connections/<id>` opens that connection in the connections tab. The bare
 * path keeps its query: the classic map took `?focus=site:<id>`,
 * `?focus=device:<id>` and `?focus=site:unassigned`, and the map here reads
 * the same parameter, so a focus link lands on the MAP (the default tab)
 * with the focus intact instead of on the connections list without it.
 */
export function connectionsAliasTarget(
  id: string | null | undefined,
  search: string | null | undefined,
  hash: string | null | undefined = '',
): string {
  const connection = String(id ?? '').replace(/\/+$/, '');
  if (connection) {
    const params = new URLSearchParams(String(search ?? '').replace(/^\?/, ''));
    // A focus belongs to the map; it means nothing next to one connection.
    params.delete('focus');
    params.set('tab', 'connections');
    params.set('conn', connection);
    return aliasTarget(`/topology?${params.toString()}`, '', hash);
  }
  const incoming = new URLSearchParams(String(search ?? '').replace(/^\?/, ''));
  if (incoming.has('focus')) {
    incoming.delete('tab');
    // The map reads the focus as written (`site:3`); keep the colon readable.
    const focus = incoming.get('focus') ?? '';
    incoming.delete('focus');
    const rest = incoming.toString();
    const fragment = String(hash ?? '');
    return `/topology?focus=${encodeURIComponent(focus).replace(/%3A/gi, ':')}${rest ? `&${rest}` : ''}${
      fragment && fragment !== '#' ? fragment : ''
    }`;
  }
  return aliasTarget('/topology?tab=connections', search, hash);
}
