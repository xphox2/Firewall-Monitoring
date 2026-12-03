# Vendored browser libraries (AUDIT-160)

The public wallboard (`web/public/index.html`) ships a handful of third-party
JavaScript/CSS libraries as **committed, pre-minified artifacts** rather than
pulling them from a CDN or an `npm install` at build time. This is deliberate:
the server embeds `web/` and `cmd/api/static/` via `//go:embed`, so the page
must work fully offline/air-gapped with no external fetch and no Node build
step at deploy time.

The trade-off AUDIT-160 flagged is provenance: a committed minified blob has no
record of *which* upstream version it is or where to get the matching source.
This file is that record, and the only place the versions are pinned. When
refreshing a library, update its row here and prefer the upstream's official
minified release so the banner/version stays embedded.

All vendored libraries below are **MIT-licensed**, matching this project's MIT
license — no copyleft obligations. Each minified file retains its upstream
copyright/license banner.

| File | Library | Version | Upstream | License |
|---|---|---|---|---|
| `js/chart.umd.min.js` | Chart.js | 4.4.7 | https://github.com/chartjs/Chart.js | MIT |
| `js/chartjs-plugin-zoom.min.js` | chartjs-plugin-zoom | 2.0.1 | https://github.com/chartjs/chartjs-plugin-zoom | MIT |
| `js/gridstack-all.min.js` | GridStack.js | 10.3.1 | https://github.com/gridstack/gridstack.js | MIT |
| `css/gridstack.min.css` | GridStack.js | 10.3.1 | https://github.com/gridstack/gridstack.js | MIT |

> **App-owned (NOT vendored), for clarity:** `js/public-dashboard.js` and
> `css/admin-fonts.css` are this project's own source. The admin console's
> libraries (uPlot, Cytoscape.js and its fcose layout stack, Tailwind CSS, …)
> are npm dependencies of `ui-v2/` (pinned in `ui-v2/package-lock.json`) and
> are bundled into `cmd/api/static/v2/`; they are not vendored here.
