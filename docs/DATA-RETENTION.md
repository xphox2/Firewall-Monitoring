# Data Retention & Data Flow Disclosure

This document describes what data the Firewall-Monitoring central server
stores, how long it keeps it, and how an operator can honor data-subject
requests (GDPR Art. 15-17, CCPA §1798.100-1798.130).

> Every fact below is grounded in the code: retention knobs are the
> `RETENTION_*` env vars in `internal/config/config.go`, applied by
> `CleanupOldData` in `internal/database/cleanup.go`. The deployment is
> **single-tenant** — there is no `tenant_id` partitioning of data.

## How retention works

A background cleanup cycle deletes rows older than a per-table cutoff. The
cutoff is resolved by `RetentionConfig.Days(perType)`:

- A **positive** `RETENTION_<TABLE>_DAYS` value is used as-is.
- **`0` or unset** falls back to **`RETENTION_DEFAULT_DAYS`** (default **90**).
- **Status-table exception (v0.11.24):** the per-poll status tables
  `vpn_status`/`ha_status`/`security_stats`/`sdwan_health` fall back to
  **`RETENTION_STATUS_DAYS`** (the knob their chart siblings
  `system_status`/`interface_stats` use), not directly to the default.
- **One exception:** `RETENTION_SYSLOG_CRITICAL_DAYS` — here **`0` means keep
  forever** (severity 0-5 syslog is never auto-deleted unless you set a
  positive value). This is the historical cause of `syslog_messages` bloat;
  set it to e.g. `30` in production.
- **Calendar months for raw syslog (0.11.306):** `RETENTION_SYSLOG_MONTHS=N`
  (0-120, default 0 = off) keeps raw syslog of **every** severity for N
  calendar months and replaces `RETENTION_SYSLOG_CRITICAL_DAYS`,
  `RETENTION_SYSLOG_INFO_DAYS` and `RETENTION_SYSLOG_DAYS`, which are then
  ignored (a startup NOTICE names them). The cutoff is the same UTC time N
  months earlier, clamped to that month's last day: on 31 March one month
  keeps back to 28 (29) February, so a month is 28-31 days and never less
  than a calendar month. See [Syslog retention](#syslog-retention) for the
  precedence.

High-volume time-series tables are monthly range-partitioned (AUDIT-028/146),
so cleanup drops whole old partitions where it can (instant space reclaim) and
falls back to batched `DELETE` for the straddling tail. Since v0.11.24 this
partition-drop fast path also applies to `syslog_messages`: a monthly
partition whose entire range is older than **both** syslog windows (the max
of the critical and informational retention) is dropped wholesale; if any
severity class is kept forever (`RETENTION_SYSLOG_CRITICAL_DAYS=0`), syslog
partitions are never dropped and only the severity-scoped deletes run. With
`RETENTION_SYSLOG_MONTHS=1` a monthly leaf is dropped once its whole month is
older than the cutoff (October's leaf on 1 December) and, with the raw archive
enabled, only once its `max(id)` is at or below the archive's verified id.

## Settings → Retention (admin GUI, 0.11.318)

The operator-tunable data-retention knobs are settable in **Settings →
Retention → Data Retention**, read through over the environment exactly like
the per-severity syslog retention. Precedence, highest first:

1. the value stored in `system_settings` (set on the page),
2. the matching `RETENTION_*` environment variable,
3. the built-in default.

Nothing is seeded or written back — an install that never saves the form keeps
exactly the retention it has today. The settings keys are the environment keys
lower-cased:

| Setting key | Env key | Unit | `0` means |
|---|---|---|---|
| `retention_default_days` | `RETENTION_DEFAULT_DAYS` | days | the built-in 90 |
| `retention_syslog_months` | `RETENTION_SYSLOG_MONTHS` | months | off (day windows apply) |
| `retention_flow_days` | `RETENTION_FLOW_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_flow_rollup_days` | `RETENTION_FLOW_ROLLUP_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_flow_detection_days` | `RETENTION_FLOW_DETECTION_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_agent_drops_days` | `RETENTION_AGENT_DROPS_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_trap_days` | `RETENTION_TRAP_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_status_days` | `RETENTION_STATUS_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_ping_days` | `RETENTION_PING_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_alert_days` | `RETENTION_ALERT_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_unack_alert_days` | `RETENTION_UNACK_ALERT_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_denied_event_days` | `RETENTION_DENIED_EVENT_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_interface_errors_days` | `RETENTION_INTERFACE_ERRORS_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_processor_stats_days` | `RETENTION_PROCESSOR_STATS_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_process_stats_days` | `RETENTION_PROCESS_STATS_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_irc_message_log_days` | `RETENTION_IRC_MESSAGE_LOG_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_vpn_status_days` | `RETENTION_VPN_STATUS_DAYS` | days | `RETENTION_STATUS_DAYS` |
| `retention_ha_status_days` | `RETENTION_HA_STATUS_DAYS` | days | `RETENTION_STATUS_DAYS` |
| `retention_security_stats_days` | `RETENTION_SECURITY_STATS_DAYS` | days | `RETENTION_STATUS_DAYS` |
| `retention_sdwan_health_days` | `RETENTION_SDWAN_HEALTH_DAYS` | days | `RETENTION_STATUS_DAYS` |
| `retention_license_info_days` | `RETENTION_LICENSE_INFO_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_incident_days` | `RETENTION_INCIDENT_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_net_event_days` | `RETENTION_NET_EVENT_DAYS` | days | **30 — this table's floor, never the default** |
| `retention_sec_event_days` | `RETENTION_SEC_EVENT_DAYS` | days | `RETENTION_DEFAULT_DAYS` |
| `retention_sec_config_change_days` | `RETENTION_SEC_CONFIG_CHANGE_DAYS` | days | **forever** |
| `retention_net_event_rollup_days` | `RETENTION_NET_EVENT_ROLLUP_DAYS` | days | `RETENTION_DEFAULT_DAYS` |

`SyslogDays` / `SyslogInfoDays` / `SyslogCriticalDays` are deliberately not
here — they are already settable per severity via `syslog_retention_days_*` —
nor are the summary knobs. A blank value clears the override and inherits.

## Retention by table

| Data | Table | Knob | Default | Contains PII? |
|---|---|---|---|---|
| System status (CPU/mem/disk/sessions) | `system_status` | `RETENTION_STATUS_DAYS` | 0 → 90 | No |
| Interface counters | `interface_stats` | `RETENTION_STATUS_DAYS` | 0 → 90 | No |
| Interface addresses | `interface_addresses` | `RETENTION_STATUS_DAYS` | 0 → 90 | No |
| Hardware sensors (temp/fan/voltage) | `hardware_sensors` | `RETENTION_STATUS_DAYS` | 0 → 90 | No |
| VPN tunnel status | `vpn_status` | `RETENTION_VPN_STATUS_DAYS` | 0 → `RETENTION_STATUS_DAYS` (0 → 90) | Tunnel names + remote gateway IPs may identify sites/partners |
| HA cluster status | `ha_status` | `RETENTION_HA_STATUS_DAYS` | 0 → `RETENTION_STATUS_DAYS` (0 → 90) | No |
| Security/UTM counters | `security_stats` | `RETENTION_SECURITY_STATS_DAYS` | 0 → `RETENTION_STATUS_DAYS` (0 → 90) | No |
| SD-WAN health | `sdwan_health` | `RETENTION_SDWAN_HEALTH_DAYS` | 0 → `RETENTION_STATUS_DAYS` (0 → 90) | No |
| License/support expiry snapshots | `license_info` | `RETENTION_LICENSE_INFO_DAYS` | 365 | No |
| Processor stats | `processor_stats` | `RETENTION_PROCESSOR_STATS_DAYS` | 30 | No |
| Process stats (SSH top-N) | `process_stats` | `RETENTION_PROCESS_STATS_DAYS` | 30 | Process names may reflect customer workloads |
| Interface errors/discards | `interface_errors` | `RETENTION_INTERFACE_ERRORS_DAYS` | 30 | No |
| Flow records — sFlow **and, since v0.11.20, NetFlow v5/v9 + IPFIX** (5-tuple, counts; incl. unsampled ASA NSEL denied-flow events; origin labeled by `flow_source`) | `flow_samples` | `RETENTION_FLOW_DAYS` | 365 — an upper bound only: the 5-minute rollup cycle folds raw rows older than 1 h into `flow_rollups` and deletes them, so raw samples live about an hour (see the note below) | **Yes** — src/dst IPs are PII in some jurisdictions |
| Flow rollups (per-conversation 5m/1h/1d aggregates; since v0.11.26 also carry the allow/deny `firewall_event`, since v0.11.263 the conversation's `service_port` and classification revision `class_rev`) | `flow_rollups` | `RETENTION_FLOW_ROLLUP_DAYS` | 365 | **Yes** — src/dst IP conversation pairs are kept a full year by default |
| Flow detections (detection-engine findings; ages on `detected_at`) | `flow_detections` | `RETENTION_FLOW_DETECTION_DAYS` | 90 | **Yes** — flagged src/dst IPs + detection message |
| Flow interface counters (sFlow `if_counters`; the table `RETENTION_FLOW_DAYS` governs in practice, since raw `flow_samples` are rolled up long before) | `flow_if_counters` | `RETENTION_FLOW_DAYS` | 365 | No |
| Flow agent sample-drop windows (ages on `window_start`) | `flow_agent_drops` | `RETENTION_AGENT_DROPS_DAYS` | 30 | No |
| SNMP traps | `trap_events` | `RETENTION_TRAP_DAYS` | 0 → 90 | Source IP may identify a site |
| Ping results | `ping_results` | `RETENTION_PING_DAYS` | 0 → 90 | No |
| Syslog (all severities, when set) | `syslog_messages` | `RETENTION_SYSLOG_MONTHS` (calendar months; replaces the three day knobs) | 0 = off | **Yes** — usernames, URLs, auth events |
| Syslog (severity 6-7, info) | `syslog_messages` | `RETENTION_SYSLOG_INFO_DAYS` | 7 | **Yes** — usernames, URLs, auth events |
| Syslog (severity 0-5, critical) | `syslog_messages` | `RETENTION_SYSLOG_CRITICAL_DAYS` | **0 = forever** | **Yes** — set a positive value in prod |
| Syslog summaries | `syslog_summaries` | `RETENTION_SYSLOG_INFO_DAYS` | 7 | Aggregated, low PII |
| Acknowledged alerts | `alerts` | `RETENTION_ALERT_DAYS` | 0 → 90 | No |
| Unacknowledged alerts | `alerts` | `RETENTION_UNACK_ALERT_DAYS` | 90 | No |
| **Resolved** incidents (ages on `resolved_at`; open incidents are never auto-deleted) | `incidents` | `RETENTION_INCIDENT_DAYS` | 0 → 90 | No |
| IRC bot message log | `irc_message_logs` | `RETENTION_IRC_MESSAGE_LOG_DAYS` | 7 | Operator's own ops-channel chatter |
| Login attempts | `login_attempts` | `RETENTION_DEFAULT_DAYS` | 90 | Username + client IP |
| Batch idempotency keys | `processed_batches` | (fixed) | 2 | No |
| Normalized network events (v0.11.295, migration v72; one typed row per traffic-class syslog line, written by the syslog ingest since 0.11.296 while `NORMALIZE_ENABLED` is on) | `net_events` | `RETENTION_NET_EVENT_DAYS` | 30 — **0 means 30**, not the default | **Yes** — src/dst IPs, MACs, user names, URL hosts, DNS names |
| Normalized security events (findings, auth, VPN sessions, device health) | `sec_events` | `RETENTION_SEC_EVENT_DAYS` | 365 | **Yes** — admin users, source IPs, signatures |
| Normalized config-change events (class `config_change` inside `sec_events`) | `sec_events` | `RETENTION_SEC_CONFIG_CHANGE_DAYS` | **0 = forever** | Admin user + source IP of every change |
| Net event rollups (per device / rule / action / direction / app category / ruleset per UTC day) | `net_event_rollups` | `RETENTION_NET_EVENT_ROLLUP_DAYS` | 365 | No (counts only; no addresses) |
| Rule catalog, observed-field counters | `fw_rules`, `device_field_observed` | (none) | kept; removed with the device purge | No |

### Normalized event tables (v0.11.295)

`net_events` is RANGE-partitioned by **day** (every other partitioned table is
monthly) and its retention is **partition-drop only**: a leaf whose whole day is
older than `RETENTION_NET_EVENT_DAYS` is dropped (instant, returns space), and
no row `DELETE` ever runs over the table — this is the traffic-class volume
that made the batched syslog `DELETE` a multi-hour job. Leaves are created from
`RETENTION_NET_EVENT_DAYS` days back through seven days ahead, so the one-time
30-day backfill (v0.11.297, `POST /admin/api/normalize/backfill` /
`fwmon-api normalize-backfill`; never earlier than the oldest leaf, at most 30
days, resumable, one transaction per batch so it is exactly-once beside the
live ingest — see docs/OPERATIONS.md) writes into droppable leaves; the `net_events_default` child
holds only what no leaf accepted (a clock-skewed collector, or a day whose leaf
did not exist yet) and is trimmed with the batched-delete loop. Each leaf
carries the primary key, `(ts)` and `(device_id, ts)`, plus — since 0.11.320 —
`(rule_key, ts)`, `(src_ip, ts)` and `(dst_ip, ts)` for the Events page's
endpoint/rule filters (about 0.9 GB a day on a production fleet; migration v80
dropped them after their one reader moved to `net_event_rollups`, and migration
v82 re-added them now that the raw rows are read by endpoint and rule again).
If a day's
leaf is missing while its rows already sit in the default child, the partition
pass creates the leaf standalone, moves the rows out in batches and attaches
it in one locked transaction that also sweeps up any row that arrived
meanwhile — otherwise the leaf could never be created. `sec_events` keeps a window per
class: `config_change` rows are kept forever by default (operator decision: in
the same table, not a separate one) while the other classes follow
`RETENTION_SEC_EVENT_DAYS`; a monthly leaf is dropped only once both windows
have passed it. The 5-minute rollup tick folds each completed hour of
`net_events` into `net_event_rollups` and, once a UTC day is complete,
recomputes that day exactly — hour by hour, never one statement over the whole
day — and sets `distinct_src_exact` (`distinct_src` is a lower bound until
then, and stays one, flagged, if the day exceeded the in-memory distinct budget
or its recompute failed three cycles running;
`fwmon_net_event_rollup_day_skips_total` counts the latter). Raw syslog
retention is unchanged by any of this.

**Byte counts are session totals, not per-log deltas (0.11.329).** FortiOS
repeats a session's cumulative `sentbyte`/`rcvdbyte` on every `accept`
(start/update) traffic log, so ingest stores bytes only on records that end the
session (`close`, `client-rst`/`server-rst`, `timeout`, `deny`, `ip-conn`,
`dns`); an open session reports no byte count until it closes. Summing every
log instead counted a long-lived session once per update — one production
session logged its 63 GB total roughly 700 times a day — and inflated the
`net_events` / `net_event_rollups` byte sums and the Events page's Policy Bytes
chart by orders of magnitude. Counts (hits, distinct sources, app categories)
are unaffected. On an install that collected rows before 0.11.329 the
already-written rollup bytes cannot be corrected from the aggregates; set
`net_event_rollup_bytes_valid_from` while repairing (see
[OPERATIONS.md](OPERATIONS.md#repairing-the-pre-011329-policy-bytes-history))
so the byte series starts at the first rebuilt day.

**Raw archive retention gate (0.11.304).** With `ARCHIVE_SYSLOG_ENABLED` /
`ARCHIVE_FLOWS_ENABLED` on, the windows above still decide *when* a raw
`syslog_messages`, `flow_samples` or `flow_if_counters` row may go, but it is
only deleted (by retention, by a partition drop, by the severity 6/7
aggregation or by the flow rollup) once the archive has verified the chunk
holding it. A lagging archive therefore makes these tables grow past their
window instead of losing data; `SERVER_DISK_HIGH` pages before the disk fills,
and the operator's escapes are in [OPERATIONS.md](OPERATIONS.md#raw-archive-the-retention-gate).
With archiving disabled nothing changes. The device purge is not gated.

### Tables that are NOT auto-pruned

- **`config_revisions`** — firewall config-backup history is kept **forever by
  design** (each new revision is appended; old revisions are never deleted).
  **PII/secrets:** FortiOS configs backed up *without* the "mask sensitive
  fields" option can contain `set password`/PSK material; the collector tags
  masked revisions `backup_quality: "masked"`. Treat this table as sensitive.
- **`audit_logs`** — the admin-action trail (AUDIT-078) is intentionally
  append-only and not auto-pruned (very low volume).
- **Open `incidents`** — an incident row is live state until the device
  recovers (or the device is deleted, which closes its open incidents); only
  **resolved** incidents age out per the table above.
- **`uptime_records`** — reboot/uptime history; low-volume (rows accrue per
  device state change, not per poll) and not auto-pruned.
- **`threat_intel`** — not touched by `CleanupOldData`, but the poller prunes
  feed-sourced rows whose TTL has expired (`PruneExpiredThreatIntel`,
  `THREAT_FEEDS_TTL_DAYS`); manually added entries with no expiry are kept
  forever. Contains third-party-reported bad IPs, not subject telemetry.
- **Bounded upsert tables** — `ping_stats` (one running aggregate row per
  device+target) and `probe_heartbeats` (one row per probe, overwritten on
  each heartbeat) never grow with time and need no pruning.
- **Inventory/configuration state** — `devices`, `sites`, `probes`,
  `device_connections`, `device_tunnels`, admin users/API tokens, alert
  policies/rules, maintenance windows, IRC server/channel config, and
  settings are durable records managed through the UI/API, not time-series;
  they are never auto-deleted.

## Data residency

- All data lives in the database configured by the `DB_*` env vars
  (`DB_TYPE`, `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`,
  `DB_SSL_MODE`). Production is **PostgreSQL**; the test backend is SQLite.
- For multi-region needs, run one server per region — there is no built-in
  geo-sharding.
- **Encryption at rest** is the operator's responsibility: enable
  filesystem/volume encryption (LUKS, AWS EBS encryption, etc.) on the DB host.

## Data-subject rights

> **Honest scope:** the server does **not** ship a one-click subject-export
> or per-subject erasure endpoint. The mechanisms below are what exists today.

- **Erasure (Art. 17):** `DELETE /api/probes/:id` removes the **probe row
  only** — it does **not** cascade to that probe's device/telemetry rows.
  `POST /admin/api/devices/:id/retire` **retires** the device (v0.11.239): the row
  is kept with a `retired_at` marker, polling and ingest stop, and every
  telemetry/alert/incident/config-history row is preserved so it can be
  restored under the same id. Nothing is erased by a retire. **Per-device
  erasure is the purge** (v0.11.243): `POST /admin/api/devices/:id/purge`
  on a retired device — admin-only, name-confirmed, password + 2FA
  re-authenticated, audit-logged — runs a background job that deletes every
  row keyed to the device (telemetry, alerts, incidents, config history,
  device-scoped rules and windows, shared IPSec tunnel intents, connection
  links) and then the device row; progress is reported per table and the
  job is resumable and cancellable. Rows are removed from the live tables;
  the space is reclaimed by autovacuum, and backups taken before the purge
  still contain the data (rotate them per your own erasure policy). See
  [OPERATIONS.md](OPERATIONS.md#permanently-deleting-a-retired-device-purge).
- **Access / portability (Art. 15/20):** export the relevant rows directly
  from the database (e.g. `pg_dump --table=... ` or a scoped `COPY ... TO`).
- **Rectification (Art. 16):** not generally applicable to telemetry; device
  labels are editable via the admin UI.

## What the server does NOT collect

- No packet captures, no decrypted traffic, no application payloads, no DNS
  query names, no certificate private keys.
- It does not exfiltrate data to any third party — see below.

## Outbound connections / third-party processors

Every outbound destination is **opt-in**: nothing below is contacted unless
the operator sets the named configuration. The full list (verified against
`internal/notifier`, `internal/irc`, `internal/threatfeed`, and
`internal/tracing` — see also [PRIVACY.md](../PRIVACY.md)):

**Alert / report delivery** — payloads contain alert type, message, severity,
metric name, threshold, current value, and the device ID (device names and
IPs appear inside the message text); scheduled reports contain the report's
device/traffic summaries.

- **SMTP email** (`EMAIL_ENABLED` + `SMTP_*`) — alerts and scheduled reports
  to the operator's own mail relay.
- **Slack webhook** (`SLACK_WEBHOOK_URL`) — to the operator-configured Slack
  incoming-webhook URL (Slack, a third-party SaaS).
- **Discord webhook** (`DISCORD_WEBHOOK_URL`) — to the operator-configured
  Discord webhook URL (Discord, a third-party SaaS).
- **Microsoft Teams webhook** (`TEAMS_WEBHOOK_URL`, v0.11.7) — to the
  operator's Teams tenant incoming-webhook URL (Microsoft, a third-party
  SaaS).
- **PagerDuty Events API v2** (`PAGERDUTY_ROUTING_KEY`, v0.11.7) — alert
  trigger/resolve events to the **hardcoded** endpoint
  `https://events.pagerduty.com/v2/enqueue` (PagerDuty, a third-party SaaS).
- **Opsgenie Alerts API** (`OPSGENIE_API_KEY`, v0.11.7) — alert
  create/close calls to the **hardcoded** endpoint
  `https://api.opsgenie.com/v2/alerts` (Atlassian Opsgenie, a third-party
  SaaS).
- **Generic webhook** (`WEBHOOK_URL`, optional HMAC signing via
  `WEBHOOK_SECRET`) — JSON alert payloads to any operator-chosen URL.
- **IRC bot** (configured in the admin UI) — alert lines to the operator's
  own IRC server/ops channel.

Webhook deliveries go through an SSRF-guarded HTTP client, and the settings
pages' "Test" buttons dial the same destinations as live delivery.

**Monitoring of the operator's own devices** (not third parties): SNMP
polling and ICMP ping to the monitored firewalls. (SSH-based capture —
process top-N, config backup — is performed by the remote collector, a
separate binary on the operator's own network, which pushes the results in.)

**Opt-in external fetches / exports:**

- **Threat-intelligence feeds** (`THREAT_FEEDS_ENABLED`, default **on** — set `false` to disable,
  v0.10.514) — outbound HTTPS `GET`s to public blocklist URLs (blocklist.de,
  CINS, Spamhaus DROP, Emerging Threats, Tor exit list, plus any
  `THREAT_FEEDS_EXTRA_URLS`). Only the HTTP request itself leaves the server
  (no monitoring data is sent); IP lists are downloaded into `threat_intel`.
- **OpenTelemetry tracing** (`OTEL_TRACES_ENABLED`, default off) — request
  spans (routes, timings, trace IDs — no packet or syslog payloads) exported
  over OTLP/HTTP to the operator-configured `OTEL_EXPORTER_OTLP_ENDPOINT`.

There is **no** third-party analytics, error-tracking, or telemetry service in
the data path, and no automatic update checks or phone-home.

## Breach response

1. Rotate probe registration keys (`POST /api/probes/:id/regenerate-key`) — the
   probes re-register and pick up the replacement.
2. If a server credential or TLS key is involved, rotate it (see
   `docs/CERT-ROTATION.md`).
3. Notify affected parties per your obligations (GDPR Art. 33: 72 hours).
4. Review `audit_logs` and `login_attempts` for the compromise window.

## Tuning guidance

The defaults balance disk against forensic value. For high-volume deployments,
the biggest wins are: set `RETENTION_SYSLOG_CRITICAL_DAYS` to a finite value
(e.g. `30`), and lower `RETENTION_FLOW_ROLLUP_DAYS` (e.g. `30`) — `flow_rollups`
and `syslog_messages` dominate database size. `RETENTION_FLOW_DAYS` has little
effect on size: raw `flow_samples` are folded into `flow_rollups` and deleted by
the 5-minute rollup cycle once older than 1 h, so in practice it only governs
`flow_if_counters`. Privacy-minded deployments should also note that rollups
retain per-conversation src/dst IP pairs for the full `RETENTION_FLOW_ROLLUP_DAYS`
window (default 365) even though the raw `flow_samples` rows are gone after about an
hour (the rollup cycle aggregates them in hour windows once they are older than 1 h).

## Syslog retention

> **Syslog retention is per severity (v0.11.183+).** Each severity has its own
> window, set in **Settings → Retention**. A severity left blank inherits the
> default; **0 keeps it forever**. The older two-band model
> (`RETENTION_SYSLOG_CRITICAL_DAYS` / `RETENTION_SYSLOG_INFO_DAYS` split at a
> configurable boundary) still applies as the fallback for any severity that has
> not been given a window, so an operator who changes nothing keeps exactly the
> retention they have today.
>
> Precedence, highest first: the severity's own window on the Retention page,
> then the page's default window, then `RETENTION_SYSLOG_MONTHS` when it is
> above 0 (one calendar-month window for every severity), then the two-band
> env model. A window set on the page therefore still wins over months. In
> months mode severities 6-7 stay raw for the month as well and are summarised
> into `syslog_summaries` only after it (instead of after 7 days): under 2 GB a
> month more on a fleet where severity 5 dominates.
>
> Two things worth knowing before shortening a window on a large table. The first
> cleanup afterwards deletes everything that just fell outside it — on a fleet
> where one severity dominates, that can be tens of millions of rows. It is safe
> and resumable (10k rows per transaction, with a pause between), but it runs for
> **hours**. And `DELETE` returns space to the table's free list for reuse, not to
> the operating system: the database will stop growing, it will not shrink.

