# Third-Party Notices

Firewall-Mon includes the following third-party software, fonts and data. Each component is listed with its license terms; full license texts follow the inventory.

---

## Browser-side assets

### Public wallboard (vendored under `cmd/api/static/`)

### Chart.js — MIT

- **Version**: 4.4.7
- **Copyright**: (c) 2024 Chart.js Contributors
- **Source**: https://github.com/chartjs/Chart.js
- **File**: `cmd/api/static/js/chart.umd.min.js`

### @kurkle/color — MIT

Bundled inside Chart.js UMD; included by reference.

- **Version**: 0.3.2
- **Copyright**: (c) 2023 Jukka Kurkela
- **Source**: https://github.com/kurkle/color

### chartjs-plugin-zoom — MIT

- **Version**: 2.0.1
- **Copyright**: (c) 2016-2023 chartjs-plugin-zoom Contributors
- **Source**: https://github.com/chartjs/chartjs-plugin-zoom
- **File**: `cmd/api/static/js/chartjs-plugin-zoom.min.js`

### Gridstack.js — MIT

- **Version**: 10.3.1
- **Copyright**: (c) Gridstack contributors
- **Source**: https://github.com/gridstack/gridstack.js
- **Files**: `cmd/api/static/js/gridstack-all.min.js`, `cmd/api/static/css/gridstack.min.css`

### Admin console (npm dependencies of `ui-v2/`, bundled into `cmd/api/static/v2/`)

The console is built by Vite from `ui-v2/`; the libraries below are pinned in
`ui-v2/package-lock.json` and ship inside the committed bundle under
`cmd/api/static/v2/` (its file names carry a content hash, so they are not
listed one by one).

### uPlot — MIT

- **Version**: 1.6.32
- **Copyright**: (c) 2022 Leon Sorokin
- **Source**: https://github.com/leeoniya/uPlot
- **Files**: bundled into `cmd/api/static/v2/` (dependency `uplot` in `ui-v2/package.json`)

### Cytoscape.js — MIT

- **Version**: 3.34.4
- **Copyright**: (c) 2016-2026 The Cytoscape Consortium
- **Source**: https://github.com/cytoscape/cytoscape.js
- **Files**: bundled into `cmd/api/static/v2/` (dependency `cytoscape` in `ui-v2/package.json`)

### cytoscape-fcose — MIT

- **Version**: 2.2.0
- **Copyright**: (c) 2018-present iVis-at-Bilkent
- **Source**: https://github.com/iVis-at-Bilkent/cytoscape.js-fcose
- **Files**: bundled into `cmd/api/static/v2/` (dependency `cytoscape-fcose` in `ui-v2/package.json`)

### cose-base — MIT

- **Version**: 2.2.0 (pulled in by cytoscape-fcose 2.2.0)
- **Copyright**: (c) 2019-present iVis@Bilkent
- **Source**: https://github.com/iVis-at-Bilkent/cose-base
- **Files**: bundled into `cmd/api/static/v2/` (transitive dependency, `ui-v2/package-lock.json`)

### layout-base — MIT

- **Version**: 2.0.1 (pulled in by cose-base 2.2.0)
- **Copyright**: (c) 2019 iVis@Bilkent
- **Source**: https://github.com/iVis-at-Bilkent/layout-base
- **Files**: bundled into `cmd/api/static/v2/` (transitive dependency, `ui-v2/package-lock.json`)
- **Note**: embeds an SVD routine derived from JAMA; see the package's own LICENSE.

### Tailwind CSS — MIT

Its generated utility classes are compiled into `cmd/api/static/v2/v2.css`. Build-time only.

- **Version**: 4.3.3 (see `ui-v2/package.json`)
- **Copyright**: (c) Tailwind Labs, Inc.
- **Source**: https://github.com/tailwindlabs/tailwindcss

### Inter (font) — SIL Open Font License 1.1

- **Copyright**: Copyright (c) The Inter Project Authors (Rasmus Andersson)
- **Source**: https://github.com/rsms/inter
- **File**: `cmd/api/static/fonts/inter-latin.woff2`

### JetBrains Mono (font) — SIL Open Font License 1.1

- **Copyright**: Copyright (c) JetBrains s.r.o. and contributors
- **Source**: https://github.com/JetBrains/JetBrainsMono
- **File**: `cmd/api/static/fonts/jetbrains-mono-latin.woff2`

### Archivo (font) — SIL Open Font License 1.1

- **Copyright**: Copyright 2020 The Archivo Project Authors (https://github.com/Omnibus-Type/Archivo)
- **Source**: https://github.com/Omnibus-Type/Archivo
- **File**: `cmd/api/static/fonts/archivo-latin.woff2`

### Twemoji Country Flags (font) — CC-BY-4.0

- **Version**: country-flag-emoji-polyfill 0.1.10 (font internally named "Twemoji Mozilla" 0.6.0)
- **Copyright**: Copyright 2019 Twitter, Inc and other contributors
- **Attribution and changes**: Twemoji graphics © 2019 Twitter, Inc and other contributors (CC BY 4.0, https://creativecommons.org/licenses/by/4.0/) → "Twemoji Mozilla" 0.6.0 COLR font by Mozilla (https://github.com/mozilla/twemoji-colr) → flag-only subset by TalkJS (country-flag-emoji-polyfill 0.1.10); redistributed unmodified.
- **Source**: https://www.npmjs.com/package/country-flag-emoji-polyfill, https://github.com/talkjs/country-flag-emoji-polyfill, https://github.com/mozilla/twemoji-colr, https://github.com/twitter/twemoji
- **License**: https://creativecommons.org/licenses/by/4.0/
- **File**: `cmd/api/static/fonts/twemoji-country-flags.woff2`
- Only the font is vendored; the package's MIT-licensed JavaScript is not used.

---

## Bundled data (embedded in the server binary)

### DB-IP Lite databases — CC-BY-4.0

IP Geolocation by DB-IP. Used for the default free country/ASN enrichment tier; attribution is provided in this file and `NOTICE` (there is no in-app credit).

- **Source**: https://db-ip.com
- **License**: https://creativecommons.org/licenses/by/4.0/
- **Files**: `internal/classify/geoipdata/dbip-country-lite.mmdb`, `internal/classify/geoipdata/dbip-asn-lite.mmdb`

---

## Server-side Go dependencies (`go.mod`)

### Direct dependencies

| Package | Version | License |
|---|---|---|
| [github.com/aws/aws-sdk-go-v2](https://github.com/aws/aws-sdk-go-v2) (core, `credentials`, `service/s3` and the internal modules they pull in) | v1.47.1 / v1.20.6 / v1.114.0 | Apache-2.0 |
| [github.com/aws/smithy-go](https://github.com/aws/smithy-go) | v1.28.2 | Apache-2.0 |
| [github.com/gin-gonic/gin](https://github.com/gin-gonic/gin) | v1.10.1 | MIT |
| [github.com/glebarez/sqlite](https://github.com/glebarez/sqlite) | v1.11.0 | MIT |
| [github.com/golang-jwt/jwt/v5](https://github.com/golang-jwt/jwt) | v5.2.2 | MIT |
| [github.com/gosnmp/gosnmp](https://github.com/gosnmp/gosnmp) | v1.43.2 | BSD-2-Clause |
| [github.com/jackc/pgx/v5](https://github.com/jackc/pgx) | v5.10.0 | MIT |
| [github.com/prometheus/client_golang](https://github.com/prometheus/client_golang) | v1.23.2 | Apache-2.0 |
| [github.com/thoj/go-ircevent](https://github.com/thoj/go-ircevent) | v0.0.0-20210723090443-73e444401d64 | BSD-3-Clause |
| [github.com/wcharczuk/go-chart/v2](https://github.com/wcharczuk/go-chart) | v2.1.2 | MIT |
| [go.opentelemetry.io/otel](https://github.com/open-telemetry/opentelemetry-go) | v1.44.0 | Apache-2.0 |
| [go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp](https://github.com/open-telemetry/opentelemetry-go) | v1.44.0 | Apache-2.0 |
| [go.opentelemetry.io/otel/sdk](https://github.com/open-telemetry/opentelemetry-go) | v1.44.0 | Apache-2.0 |
| [go.opentelemetry.io/otel/trace](https://github.com/open-telemetry/opentelemetry-go) | v1.44.0 | Apache-2.0 |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | v0.51.0 | BSD-3-Clause |
| [golang.org/x/net](https://pkg.go.dev/golang.org/x/net) | v0.55.0 | BSD-3-Clause |
| [golang.org/x/time](https://pkg.go.dev/golang.org/x/time) | v0.5.0 | BSD-3-Clause |
| [gorm.io/driver/postgres](https://gorm.io/) | v1.6.0 | MIT |
| [gorm.io/gorm](https://gorm.io/) | v1.31.1 | MIT |

Test-only (imported by `_test.go` files and the `internal/archive/s3/s3test` test-support package; not linked into any shipped binary):

| Package | Version | License |
|---|---|---|
| [github.com/johannesboyne/gofakes3](https://github.com/johannesboyne/gofakes3) | v1.2.0 | MIT |

### Indirect dependencies

The above pull in ~60 indirect dependencies; the full list and their versions are in `go.mod`. License terms for each are available at `https://pkg.go.dev/<module-path>?tab=licenses`. Notable transitive dependencies include `bytedance/sonic` (Apache-2.0), `modernc.org/sqlite` (BSD-3-Clause), `google/uuid` (BSD-3-Clause), `prometheus/client_model` / `prometheus/common` (Apache-2.0), and `klauspost/cpuid` (MIT).

---

## License texts

### MIT License

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

Applies to: Chart.js, @kurkle/color, chartjs-plugin-zoom, uPlot, Cytoscape.js, cytoscape-fcose, cose-base, layout-base, Gridstack.js, Tailwind CSS, gin, glebarez/sqlite, golang-jwt, jackc/pgx/v5, wcharczuk/go-chart, gorm, gofakes3 (test-only).

### BSD-2-Clause

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

Applies to: gosnmp.

### BSD-3-Clause

```
Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its contributors
   may be used to endorse or promote products derived from this software
   without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

Applies to: thoj/go-ircevent, golang.org/x/crypto, golang.org/x/net, golang.org/x/time.

### Apache License 2.0

Full text: https://www.apache.org/licenses/LICENSE-2.0.txt

Applies to: prometheus/client_golang, the `go.opentelemetry.io/otel*` modules (otel, otel/sdk, otel/trace, and the OTLP HTTP trace exporter), and aws-sdk-go-v2 / smithy-go (their NOTICE text is reproduced in `NOTICE`).

### SIL Open Font License 1.1

Full text: https://openfontlicense.org/

Applies to: Inter, JetBrains Mono, Archivo.

### Creative Commons Attribution 4.0 International

Full text: https://creativecommons.org/licenses/by/4.0/legalcode

Applies to: Twemoji Country Flags, DB-IP Lite databases.

---

## Adding new third-party code

If you vendor a new browser-side asset or add a new direct Go dependency, append it to the corresponding section above with: name, version, license, copyright, source URL, and (for vendored files) the file path. Group new entries by license under the existing headings so the license texts remain comprehensive for everything in the inventory.
