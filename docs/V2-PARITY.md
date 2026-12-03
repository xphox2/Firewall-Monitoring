# Admin UI V2 — feature parity with the classic console

**Status: preview.** The V2 console at `/admin/v2` is route-complete but not
feature-complete. This page is the single source of truth for what is missing,
so an operator (or a reviewer) never has to guess whether a thin screen is a bug
or an unbuilt feature.

**Audit baseline:** v0.11.333 (296 audited units). **Current state:** v0.11.469.
The baseline table is kept for history; the current-state table and the remaining
gaps list below are the actionable view.

## Current state (v0.11.469)

| Area | State | Remaining |
|---|---|---|
| Dashboard / NOC | At parity: KPIs, server runtime telemetry, host CPU/memory/root-disk/DB-volume trend, NOC wallboard with feed pause and site drill-down | — |
| Events | At parity: analytics + rollup charts, distributions, structured event/security inspectors, security class/severity filters and paging | — |
| Flows | At parity: SSE stats progress stream + Cancel/Esc, 24h default + 16-key URL-synced filters and chips, GeoIP flags + ASN chips, 3-mode bandwidth chart (Throughput/Transfer/Combined) with hover readout, 8 clickable ranking cards with partial badges, reclassification + summary status lines, detections detail drawer + ack, conversations default view, paginated samples + Load more, and 22 classic + 3 v2 CSV columns | — |
| Syslog / Traps | At parity: stats charts, range pills, severity filtering, structured inspectors | — |
| Threat Intel | At parity: lookup verdict, feed switch/status, indicator search/add/delete, storm tuning | — |
| Topology / Connections / IPSec | Interactive Cytoscape map with alert rings and click-to-expand link/tunnel bundles + five-tab connection detail + structured IPSec preview + live preflight/deploy/rollback/recheck progress panel | — |
| Devices | At parity: charts, traffic, config diff/split with paired modifications, revision view+delete, HA, SD-WAN, ping SLA, security/licences, per-core resources, operational panels | — |
| Collectors / Sites | At parity: probe approve/reject/commands/registration, site CRUD with region/country/timezone/parent hierarchy | — |
| Alerts | At parity: filters, stats + per-type volume trend, by-type distribution, bulk ack/snooze, paging, linked flow detections, parsed syslog fields, incidents | — |
| Alerting | At parity: rules, profiles, tri-state matrix, assignments, overview, effective-coverage view, simulator | — |
| Storage / Archive | At parity: retention matrix, archive status + health, archive settings/preflight, gate release/re-engage, parked-chunk reset, restore jobs | — |
| Integrations | At parity: SMTP/webhooks/IRC servers, channels, commands, advanced credentials | — |
| System | At parity: users (disable/reset/passkeys), token expiry/status, audit paging/filters, TOTP wizard + decline, passkey registration/rename, member-since | — |
| Maintenance | At parity: scoping to all/device/site, per-alert-type suppression and daily/weekly/monthly recurrence | — |

## Historical audit baseline (v0.11.333)

### How to read this

Every V1 feature unit (chart, table, form, action, panel) was compared against
V2:

- **Implemented** — equivalent behaviour and depth.
- **Partial** — works, but a subset (fewer columns, no paging, no analytics).
- **Stub** — renders raw JSON or a placeholder.
- **Missing** — no V2 surface.

### Scoreboard (v0.11.333)

| Area | Implemented | Partial | Stub | Missing | Units |
|---|---:|---:|---:|---:|---:|
| Dashboard / NOC | 1 | 6 | 1 | 10 | 18 |
| Events | 1 | 8 | 1 | 17 | 27 |
| Flows | 0 | 7 | 1 | 20 | 28 |
| Syslog | 2 | 2 | 1 | 9 | 14 |
| Traps | 0 | 1 | 0 | 7 | 8 |
| Threat Intel | 1 | 5 | 1 | 2 | 9 |
| Topology / Connections / IPSec | 0 | 4 | 2 | 21 | 27 |
| Devices | 2 | 14 | 1 | 20 | 37 |
| Collectors / Sites | 5 | 5 | 0 | 7 | 17 |
| Alerts | 0 | 7 | 0 | 9 | 16 |
| Alerting | 5 | 7 | 1 | 13 | 26 |
| Storage / Archive | 7 | 4 | 0 | 8 | 19 |
| Integrations | 8 | 1 | 0 | 4 | 13 |
| System | 11 | 7 | 0 | 12 | 30 |
| Maintenance | 1 | 3 | 0 | 3 | 7 |
| **Total** | **44** | **81** | **9** | **162** | **296** |

## Since the v0.11.333 audit

- **v0.11.335** — Event rule create/edit/delete with a condition builder, source-specific
  dampening and preview. Event rule **profile** management (create/clone, On/Off/Inherit
  matrix, site/device assignments) is still classic-only.
- **v0.11.336** — Device telemetry charts (system/network/CPU over 8 ranges), per-interface
  traffic (SNMP + sFlow) and per-tunnel traffic (VPN group). Device config diff, HA,
  SD-WAN, ping SLA, security/licence panels and per-core CPU/disk/load remain classic-only.
- **v0.11.337** — Device config diff viewer (revision compare, verdict, object + line diff,
  search/severity filters, revision download). Remaining device gaps: HA, SD-WAN, ping SLA,
  AV/IPS/web-filter, licences, per-core CPU/disk/load, config revision in-place viewer.
- **v0.11.338** — Device operational panels (per-core CPU, filesystems, load average, security
  counters, licences, HA, SD-WAN, ping SLA, recent alerts). Device page remaining gaps: in-place
  revision viewer and split/tree diff views.
- **v0.11.339** — Alerts triage (filters, stats + volume chart, bulk ack/snooze, pagination,
  detail drawer, incidents open/resolved). Remaining alert gaps: parsed syslog fields, linked
  flow detections, per-type trend breakdowns.
- **v0.11.340** — User administration (disable/enable, reset password, remove passkeys, status),
  API token expiry/status and audit paging/filters.
- **v0.11.341** — 2FA enrollment/disable wizard and passkey registration/removal (with the
  real WebAuthn ceremony and required re-auth). Remaining: decline-with-risk, passkey rename,
  and the profile "member since" line.
- **v0.11.342** — Maintenance scoping (all/device/site) and per-alert-type suppression from the
  server registry. Recurrence remains unexposed in both consoles.
- **v0.11.343** — IRC channels/commands CRUD and advanced server credentials (NickServ/SASL,
  auto-reconnect). The Integrations area is now at parity.
- **v0.11.344** — Event-rule profile CRUD + tri-state toggle matrix. Remaining: profile
  assignments to sites/devices and the effective profile view.
- **v0.11.345** — Live NOC wallboard (vitals, site/device health, named-event feed, threats
  last 60s). Remaining: feed pause/hover hold, per-site drill-down snapshots, and NOC focus
  links from the topology map.
- **v0.11.346** — Structured Threat Intel (lookup verdict card, feed master switch and status,
  indicator search/paging/add/delete, storm tuning on the real field).
- **v0.11.347** — Config revision viewer, split diff and confirmed revision delete. The Device
  area is now at parity except cosmetic word-diff pairing in split view.
- **v0.11.348** — Flow analytics (filters, throughput chart, byte-ranked distributions, degraded
  window disclosure, conversation drill-down, samples inspector, CSV export).
- **v0.11.349** — Event-rule profile assignments (sites/devices) with unassign; Alerting is now
  at parity apart from linked detections and parsed syslog fields in triage.
- **v0.11.350** — Event analytics charts + distributions, structured event and security-event
  inspectors, security class/severity filters and paging. Remaining: syslog/trap detail stubs,
  dashboard host trends, topology/connection detail, storage/system leftovers.
- **v0.11.351** — Syslog and trap stats charts, range pills, severity filtering and structured
  inspectors; traps list gained a server-side `hours` window.
- **v0.11.352** — Interactive Cytoscape topology map (site compounds, connection/tunnel edges,
  filters, zoom/fit, device drill-through).
- **v0.11.353** — Five-tab connection detail (KPIs, tunnel tables, L2 evidence, phase-2
  correlation, traffic chart). Remaining: graph bundle/VLAN expansion and alert overlays.
- **v0.11.354** — Alert linked flow detections, source-address chip and by-type distribution;
  the last classic-only banner was removed. Remaining alert sub-gaps are named inline.
- **v0.11.355** — Structured IPSec preview (findings + per-end CLI) and event-rule tester result.
- **v0.11.356** — Parity document refreshed (current-state table + historical baseline).
- **v0.11.357** — In-app DB-IP credit removed; attribution kept in NOTICE / THIRD-PARTY-NOTICES.
- **v0.11.358** — Per-alert-type volume trends (`alert_type` on /alerts/stats, type selector on the
  volume card). The only remaining alert sub-gap is structured syslog-field parsing.
- **v0.11.359** — Server resource trend (CPU/memory/root disk/DB volume) on the dashboard, with
  unprobed volume buckets kept as gaps.
- **v0.11.360** — Account leftovers: 2FA decline-with-risk, passkey rename, member-since.
- **v0.11.361** — Parsed syslog fields for syslog-sourced alerts (fixed the dead `metric_name`
  gate in both consoles). The alert area is now at parity.
- **v0.11.362** — NOC site drill-down snapshots and live-feed pause/hover-hold. The NOC is at
  parity.
- **v0.11.363** — Archive gate release/re-engage and parked-chunk reset in the storage page.
  Storage/archive is at parity.
- **v0.11.364** — Full site fields (region/country/timezone/parent hierarchy). Collectors/Sites is
  at parity.
- **v0.11.365** — Split diff pairs delete/insert runs side by side.
- **v0.11.366** — Topology alert rings (alerts-only) and tunnel bundling. The topology backlog is
  now VLAN sublanes only.
- **v0.11.367** — Effective coverage view (resolved profile chain, per-type decided-by, rules in
  order).
- **v0.11.368** — Click-to-expand link/tunnel bundles with member sublanes and connection
  drill-through. No functional parity gaps remain.
- **v0.11.370** — Topology layout persistence: the map reconciles in place (polls never reset the
  viewport), nodes are draggable, and Save/Reset layout keep or discard positions per browser.
- **v0.11.371** — Ops hardening: V2 chunks are content-hashed and a tab holding a previous build
  reloads once instead of failing on a stale module export.
- **v0.11.372** — The preview notice now states feature parity instead of listing classic-only pages.
- **v0.11.373** — Structured effective alert-policy simulator (status, thresholds, mode, cooldown,
  severity, channels, escalation, provenance); raw JSON only behind a disclosure.
- **v0.11.374** — Structured device capability matrix (feature verdicts and per-field observation
  states); no raw-JSON dumps remain.
- **v0.11.375** — Recurring maintenance windows (daily/weekly/monthly) in both consoles, evaluated
  server-side by the shared `ActiveAt` helper.
- **v0.11.465** — Flows workspace rebuilt to match `/admin/flows` (see declared differences below;
  previously claimed at parity in v0.11.348 while missing GeoIP flags, ASN chips, click-to-filter
  rankings, URL-synced filters/chips, SSE progress + Cancel/Esc, 3-mode bandwidth toggle,
  reclassification status, detections detail drawer, conversations default view, samples pagination,
  and 7 CSV columns).
- **v0.11.466** — Filter bars on Events, Syslog, Alerts, Traps and Threat Intel are compact wrapping
  rows again (they had one dropdown per line).
- **v0.11.467** — The IPSec wizard's preview and "Find on device" no longer crash the Topology
  workspace when the server sends an empty list as null.
- **v0.11.468** — IPSec Preflight, Deploy, Rollback and Recheck open a live progress panel (per-end
  cards, phase timer, failure banner with Copy, inline Rollback/Reset, View progress); the server
  now advances deploys in the background.
- **v0.11.469** — The IPSec progress panel's tests read frames recorded from the real server (a Go
  golden fixture), and its guardrails ignore comments; no user-visible change.
- **v0.11.476** — Re-audit against the classic console: closes the gaps that lost an ability or
  data or showed false information across alerts, alerting, devices, topology, collectors,
  storage, profile and system. The table above predates the re-audit.
- **v0.11.477** — Second re-audit batch: workflow gaps (URL-kept filters, NOC links, chart
  timezone, confirmations, role gating, restores, backfill resume/cancel) and most cosmetic ones.
- **v0.11.478** — Row-by-row verification of every audited unit; closes the remaining partial
  and open rows (shared loading/cancel behaviour on every list and chart, role gating everywhere,
  IPsec wizard field findings and link diagram, config-diff grouping and word highlights).

## Remaining gaps

A unit-by-unit re-audit of the classic console at v0.11.475 found that the
"at parity" entries in the current-state table above were wrong. v0.11.476
closed the gaps that cost an operator an ability, lost data or showed false
information; v0.11.477 closed the workflow gaps; v0.11.478 closed what an
independent row-by-row verification of every audited unit still found partial
or open (see the CHANGELOG). The remaining differences are deliberate:

- Map: edges are coloured by status, not by connection type; tunnel labels do
  not carry phase-2 counts or a dial-up tag; overlay links are not drawn inside
  their carrier; no flash on a status change.
- Alerts and events: no "acknowledged = all" view; analytics cards are not
  hidden by device capability.
- Event rules: no one-time migration banner; no deep links to a profile's
  drawers; rules are sortable by source rather than grouped.
- Shell: timestamps are always 24-hour; no debug-logging switch.
- Threat intel: indicators carry no flag or ASN chip.
- Connection detail: there is no separate full-page view; the drawer is the
  full detail and has its own link (`/admin/v2/connections/<id>`).
- A one-time secret on screen (a collector key, 2FA recovery codes) is
  protected against reload, the command palette and the console's own links,
  but not against the browser's Back button.

The classic console stays the default until the cut-over.

### Flows — declared differences from v1 (`/admin/flows`)

- **Detections on range change:** the Detections card is hidden until the new range
  answers (v1 keeps the previous range's rows dimmed).
- **Samples loading:** Flow Samples load when the **Flow Samples** tab is shown, not
  in the background while hidden.
- **Load more after failure or cancel:** **Load more** is disabled after a failed or
  cancelled new-filter load over previous rows until **Retry** or **Refresh**
  succeeds for the active filter.
- **Top ASNs organisation name:** filled best-effort from page GeoIP lookups and
  loaded samples (the stats endpoint emits bare `AS<n>` keys; classic `/admin/flows`
  shows bare `AS<n>` only).
- **CSV columns:** exported CSV appends three extra v2 columns (`app_category`,
  `direction`, `tcp_flags`) after classic's 22 columns.
- **Refresh while running:** Refresh is disabled while a refreshed report is still
  running; Cancel in the loading panel stops it.

The interactive map covers sites, connections, IPSec tunnels, filters,
zoom/fit, device drill-through, alert rings, and click-to-expand link/tunnel
bundles; expanded members carry type + port labels, LLDP/FDB/ARP and VLAN
evidence is in the connection detail, and clicking a link opens that drawer.
Single-member pairs are drawn directly instead of as a one-item bundle (a
deliberate improvement: the only member is visible without a click).

Maintenance recurrence is now available in both consoles (daily, weekly with
weekday selection, monthly).

No raw-JSON dumps remain. Event, security-event, syslog, trap, flow-sample,
connection detail, IPSec preview, the event-rule tester, the effective-policy
simulator and the device capability matrix are structured; their raw payloads
remain available only behind collapsed disclosures for debugging.

## Where V2 points at V1

No `ClassicFallback` notices and no inline classic-only sub-gap notes remain.
The shell still carries a `PREVIEW` pill and a dismissible notice, and the
classic sidebar links to `/admin/v2` with a `Preview` badge. The remaining
differences are listed under "Remaining gaps" above.
