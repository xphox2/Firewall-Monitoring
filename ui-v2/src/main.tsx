import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './App';
import { ErrorBoundary } from './components/ui/error-boundary';
import { reloadForStaleChunk } from './lib/stale-chunk';
import { rewriteLegacyAlertHash } from './lib/alert-link';
import { installClientErrorReporter } from './lib/client-error';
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
 * The legacy alert deep link.
 *
 * Every notification link used to point at `<base>/admin/#alert/<id>`, a
 * hash fragment the LEGACY console owned. `/admin` still serves that
 * console today, and it handles `#alert/<id>` itself — so a link that
 * lands there needs no rewriting.
 *
 * This code runs where the V2 app is the one being served: under
 * `/admin/v2/`, and under `/admin` as well once `/admin` redirects to V2.
 * There the hash is rewritten into the V2 form before the router renders —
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

const rootEl = document.getElementById('v2-root');
if (rootEl) {
  ReactDOM.createRoot(rootEl).render(
    <React.StrictMode>
      <ErrorBoundary>
        <App />
      </ErrorBoundary>
    </React.StrictMode>,
  );
}
