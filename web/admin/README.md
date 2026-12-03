# Admin console shell (`web/admin/`)

`admin-v2.html` is the only document here: the HTML shell of the admin
console. It is embedded into the server binary via `//go:embed` and rendered
by `cmd/api` (`cmd/api/console_routes.go`) through `middleware.RenderHTML`, so
every inline `<script>` carries the per-request CSP nonce.

- `GET /admin/v2` and `GET /admin/v2/*` serve it for every console page; the
  React app (source in `ui-v2/`, built bundle committed under
  `cmd/api/static/v2/`) reads the path and draws the page.
- `GET /admin/login` serves the same shell; the app sees the path and shows
  its sign-in screen instead of the console.
- The old page URLs (`/admin`, `/admin/devices/7`, …) redirect to the same
  path under `/admin/v2` (`registerLegacyRedirects`), so bookmarks and links in
  old alert e-mails keep working.

The shell loads only `admin-fonts.css` (the self-hosted fonts and the flag
face), `v2.css` and `v2.js`; everything else is a lazy chunk the bundle
fetches itself. The public wallboard has its own page, `web/public/index.html`.
