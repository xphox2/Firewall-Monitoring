# Public wallboard JavaScript — conventions

This directory holds the public wallboard's script (`public-dashboard.js`,
loaded by `web/public/index.html`) and the third-party libraries it uses
(Chart.js, chartjs-plugin-zoom, GridStack — see `VENDOR.md`). The files are
embedded into the API binary via `//go:embed` and served directly — there is
**no build/transpile step** for this directory.

The admin console is not here: its React/TypeScript source is `ui-v2/`, and
its built bundle is committed under `cmd/api/static/v2/` (see
`web/admin/README.md`).

## Language standard: ES2020 (AUDIT-131)

**Target ES2020 (ES11).** This is settled by the project's documented browser
baseline — **Chrome/Edge 105+, Safari 15.4+, Firefox 121+** (see the README
"Browser Support" section, AUDIT-168) — all of which fully support ES2020
(`let`/`const`, arrow functions, template literals, `async`/`await`, spread/
rest, optional chaining, nullish coalescing, `Promise.allSettled`, etc.).

- ✅ Use modern syntax freely.
- ❌ Do **not** add ES5-compatibility workarounds. In particular the
  bracket-notation `promise['catch'](…)` / `promise['finally'](…)` form (a relic
  of IE11 reserved-word handling) is **legacy** — write `promise.catch(…)` /
  `promise.finally(…)`. The cleanup sweep that converted every call site to
  dot notation landed in **AUDIT-132** (v0.10.365); don't reintroduce the
  bracket form.
- No bundler is wired for this directory, so keep each first-party file a
  self-contained script (an IIFE) rather than an ES module.

## Other conventions

- **No inline `onclick="…"`.** Use `addEventListener` — the CSP `script-src`
  is strict (nonce-locked, no `unsafe-inline`), so inline handlers won't run.
- **Escape before `innerHTML`.** Any server value that reaches the DOM as HTML
  goes through the file's `escapeHtml()`.
- **Vendored libraries are pinned.** Their versions and upstreams are in
  `VENDOR.md`; update them there when a file is replaced.
