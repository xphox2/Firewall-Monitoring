import React, { lazy, Suspense } from 'react';
import ReactDOM from 'react-dom/client';
import { ErrorBoundary } from './components/ui/error-boundary';
import { reloadForStaleChunk } from './lib/stale-chunk';
import { buildAlertDeepLink, parseAlertHash, rewriteLegacyAlertHash } from './lib/alert-link';
import { installClientErrorReporter } from './lib/client-error';
import { CONSOLE_PATH, LOGIN_PATH } from './lib/login-next';
import './styles/globals.css';

// A deploy replaces the JS bundles while a tab can still be open. Vite fires
// this when a lazy preload fails (the chunk from the previous build is gone);
// reload once so the new entry and its hashed chunks load together instead of
// surfacing "does not provide an export named …" to the operator.
window.addEventListener('vite:preloadError', (event) => {
  event.preventDefault();
  reloadForStaleChunk('failed to fetch dynamically imported module');
});
window.addEventListener('unhandledrejection', (event) => {
  reloadForStaleChunk(event.reason);
});

/*
 * Browser errors reach the server log.
 *
 * An uncaught error or an unhandled rejection is otherwise visible only in
 * the operator's own devtools. `POST /api/client-error` writes one log line
 * per report; the reporter is capped per page load and never throws.
 */
installClientErrorReporter();

/*
 * The sign-in page.
 *
 * The server serves this same shell at `/admin/login`, so the page is told
 * apart here, BEFORE anything else looks at the address: the console's
 * alert-link rewrite below would otherwise move a sign-in page that carries
 * `#alert/<id>` onto the console, which has no session yet.
 *
 * An old notification link (`/admin/#alert/<id>`) reaches the sign-in page
 * with its hash intact when the operator is signed out. The hash becomes the
 * page to land on after sign-in - the alert's deep link - replacing any
 * `next` the redirect carried (the hash names the more specific page).
 */
const isLoginPage = window.location.pathname === LOGIN_PATH;
if (isLoginPage) {
  const alertId = parseAlertHash(window.location.hash);
  if (alertId !== null) {
    const params = new URLSearchParams(window.location.search);
    params.set('next', buildAlertDeepLink(CONSOLE_PATH, alertId));
    window.history.replaceState(null, '', `${LOGIN_PATH}?${params.toString()}`);
  }
} else {
  /*
   * The old notification links.
   *
   * Every notification link used to point at `<base>/admin/#alert/<id>`, and
   * such links are still sitting in inboxes. The server redirects `/admin`
   * to the console, and the browser keeps the fragment across the redirect,
   * so the link arrives here as `/admin/v2/#alert/<id>`. The hash is
   * rewritten into the query form before the router renders —
   * `/admin/v2/alerts?alert=<id>` — which opens that alert's drawer on
   * whatever tab is active.
   *
   * The rewrite is a replaceState, so the browser's back button does not walk
   * through the dead link.
   */
  const legacyAlertLink = rewriteLegacyAlertHash(window.location.hash, __FWMON_BASE__);
  if (legacyAlertLink) {
    window.history.replaceState(null, '', legacyAlertLink);
  }
}

/*
 * Both apps are loaded on demand, so each page downloads only its own: the
 * sign-in page never fetches the console's workspaces, and the console never
 * fetches the sign-in screen. A chunk that a deploy replaced fails here like
 * any lazy chunk does, and the stale-chunk reload above (and the error
 * boundary) recover it on both pages.
 */
const Root = isLoginPage
  ? lazy(() => import('./login/LoginApp').then((m) => ({ default: m.LoginApp })))
  : lazy(() => import('./App').then((m) => ({ default: m.App })));

const rootEl = document.getElementById('v2-root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary>
        <Suspense fallback={null}>
          <Root />
        </Suspense>
      </ErrorBoundary>
    </React.StrictMode>,
  );
}
