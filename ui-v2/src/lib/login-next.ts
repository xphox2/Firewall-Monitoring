/**
 * Where sign-in goes next.
 *
 * The sign-in page is `/admin/login?next=<page>`: the server's auth redirect
 * and the console's own 401 handling both send the operator there with the
 * page they were on, so signing in returns to it.
 *
 * The parameter is attacker-controlled - anyone can mail a link to
 * `/admin/login?next=https://evil.example` - so it is followed only when it
 * names a page of THIS console on THIS origin. Anything else (another
 * origin, a protocol-relative `//host`, a backslash form browsers read as
 * one, a `javascript:` URL, a path that leaves the console once its dot
 * segments are resolved) falls back to the console's front page.
 */

/** The console's URL prefix, as the server serves it. */
export const CONSOLE_PATH = '/admin/v2';

/** The sign-in page. */
export const LOGIN_PATH = '/admin/login';

function isConsolePath(pathname: string): boolean {
  return pathname === CONSOLE_PATH || pathname.startsWith(`${CONSOLE_PATH}/`);
}

/**
 * The page to land on after sign-in: `raw` as path+search+hash when it is a
 * console page on this origin, else the console's front page.
 *
 * The URL parser does the work: it resolves `raw` the way the browser will
 * when it navigates, so what is checked is what is followed (`/\host`,
 * `%2F%2Fhost` and dot segments included).
 */
export function safeNext(raw: string | null | undefined, origin: string = window.location.origin): string {
  if (!raw) return CONSOLE_PATH;
  let url: URL;
  try {
    url = new URL(raw, origin);
  } catch {
    return CONSOLE_PATH;
  }
  if (url.origin !== origin || !isConsolePath(url.pathname)) return CONSOLE_PATH;
  return `${url.pathname}${url.search}${url.hash}`;
}

/**
 * The sign-in URL for a page that found its session gone.
 *
 * A console page is carried as `next`, so the operator lands back on it;
 * any other page gets the bare sign-in URL (the sign-in page would ignore
 * it anyway).
 */
export function loginUrlFor(location: { pathname: string; search: string; hash: string }): string {
  if (!isConsolePath(location.pathname)) return LOGIN_PATH;
  const here = `${location.pathname}${location.search}${location.hash}`;
  return `${LOGIN_PATH}?${new URLSearchParams({ next: here }).toString()}`;
}
