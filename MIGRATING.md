# Probe ↔ Server Wire-Format Compatibility

> **Audience:** operators upgrading either side of a probe/server pair —
> the `fwmon-api` server in this repo (`xphox2/Firewall-Monitoring`) and the
> `firewall-collector` probe binary (`xphox2/Firewall-Collector`).
>
> **Source of truth for the supported range:** the exported
> `relay.SchemaVersionMin` / `relay.SchemaVersionMax` consts in
> `internal/relay/relay.go`. This file is the human-readable mirror, and
> `docs/SUPPORT-MATRIX.md` holds the per-version compatibility table.
>
> **Source of truth for the telemetry wire shapes:** the server-side receiver
> types in `internal/models` (e.g. `models.FlowSample`, bound in
> `internal/api/handlers/handlers_data.go`) and the sender types in the
> Firewall-Collector repo's `internal/relay` package. `internal/relay` in
> *this* repo holds only the schema-version consts above and the v4
> command-channel DTOs — it is not the wire-shape reference.

## Why this doc exists

The collector probe and the central server communicate via a set of
hand-maintained JSON DTOs — the server-side receiver shapes live in
`internal/models` (bound in `internal/api/handlers/handlers_data.go`) and the
sender shapes in the Firewall-Collector repo's `internal/relay` package — over
the `/api/probes/...` REST endpoints. The
two binaries are deployed and upgraded **independently**, so a server-side
change that adds a required field, shifts a field's semantics, or removes an
endpoint could break a deployed collector with no graceful signal.

The first guard against that is the **`schema_version` field on the
`POST /api/probes/register` handshake**. This doc tells you which collector
versions can talk to which server versions, and what to do when a
**426 (Upgrade Required)** shows up in your probe logs.

## What the version number means

`schema_version` is the **probe↔server relay wire-format version**, exchanged
in the `POST /api/probes/register` request and response bodies. It is **not**
the semantic version of either binary; it is a small integer bumped in
lockstep with this file whenever the relay handshake changes shape. The
current maximum is **`7`**; v1 through v6 remain fully supported.

When a probe registers it sends its `schema_version`. The server validates it
against `[relay.SchemaVersionMin, relay.SchemaVersionMax]` (currently `1`-`7`)
and, since server v0.11.75, **persists the selected version on the probe row**
(`probes.schema_version`) — version-gated downstream features key off the
stored value. Three outcomes:

| Probe sends | Server response | What happens next |
|---|---|---|
| `schema_version` absent | 200 OK, treated as v1 | The probe registers as before (pre-handshake collectors). |
| `schema_version: 1`–`7` | 200 OK, selected version echoed + persisted | The probe registers normally. |
| anything outside `1-7` | **426 Upgrade Required**, header `X-Probe-Schema-Version-Supported: 1-7` | The probe refuses to register. The body names the rejected version and points here. |

Version history:

- **v1** — the original relay format (pre-handshake collectors default here).
- **v2** — sFlow interface counter samples (`/api/probes/:id/flow-counters`).
- **v3** — `disk_usage` + `load_average` telemetry endpoints.
- **v4** — the **server→collector command channel**: the heartbeat response
  carries `pending_commands` and the collector reports outcomes to
  `POST /api/probes/:id/command-result`. This is the FIRST schema version
  where data flows **down** the relay beyond device sync — command payloads
  are encrypted at rest on the server and may later carry credentials, so the
  relay **must** run over HTTPS. The server only attaches `pending_commands`
  for probes whose **registered** `schema_version` is ≥ 4; a v3 collector
  never sees the field, and a v4 collector against a v3 server gates its
  result sends the same way.
- **v5** — **L2 topology snapshots** for the port-to-port connection map:
  ARP + MAC-table (FDB) rows to `POST /api/probes/:id/topology-entries` and
  LLDP/CDP neighbor rows to `POST /api/probes/:id/topology-neighbors`. These
  are STATE snapshots — the server REPLACES a device's rows per
  (device, entry_type/protocol) scope on every batch — so the collector never
  spools them (a replayed old snapshot would revert newer state) and gates
  both sends on a negotiated ≥ 5.
- **v6** — the **syslog framing contract** (server 0.11.296, collector
  1.3.50): no new endpoint or payload. A v6 collector guarantees the `format`
  hint on every syslog row and correct RFC 3164 / RFC 5424 / Meraki header
  columns, so the server normalizes its rows without the re-framing fallback
  it still applies to v5 rows. Deploy the server first; a 1.3.50 collector
  against an older server renegotiates down to v5. `SchemaVersionMin` stays
  at 1 — dropping the fallback is a later transition release. The skip is
  per row, gated on the row carrying the `format` hint: a collector upgraded
  straight from < 1.3.48 to 1.3.50 replays a spool its old parser framed
  positionally (no hint), and those rows are still re-framed under the v6
  registration.
- **v7** — **VPN inventory snapshots** (server 0.11.471, collector 1.3.54):
  `POST /api/probes/:id/vpn-inventory` with
  `{"device_id", "source": "snmp"|"ssh_config", "taken_at", "tunnels": [...]}`
  — one collector writer's complete listing of a device's ipsec tunnels,
  sent after every successful config-level read (including an empty `[]`;
  a missing or `null` list is refused with 400) and never spooled.
  `vpn_status` rows gain a `source` tag. The server ends a tunnel's
  evidence once it is missing from two consecutive listings of its own
  writer, instead of waiting out the 3 h horizon. Deploy the server first;
  a 1.3.54 collector against an older server renegotiates down to v6 and
  sends no inventory. A collector registered at v6 does not renegotiate
  until it re-registers, so restart it after the server upgrade.

The consts in `internal/relay/relay.go` are the single source of truth —
shipping a future version only requires bumping `SchemaVersionMax` there and
adding a row to `docs/SUPPORT-MATRIX.md`.

## Server support

`schema_version` validation on `/api/probes/register` landed in server
**v0.10.382**. Older servers don't read the field at all: a probe that sends
`schema_version` against a pre-v0.10.382 server is accepted (the unknown JSON
field is ignored by Go's `encoding/json`), so advertising it is always
backward-safe.

## Upgrade rollout order

The happy-path rolling upgrade is **server first, then probe**:

1. **Stage the new server.** Build the new `fwmon-api`, run it through
   staging, deploy to prod. Existing probes are unaffected — the new server
   treats an absent `schema_version` as v1.
2. **Watch the logs.** Confirm the new server is happy with the current
   probes (no 426s; register + heartbeat + ingestion all working).
3. **Roll the probes.** Update the collector on the remote sites. Each probe
   registers with the new server, gets its selected `schema_version` echoed
   back, and proceeds.

If you do the **wrong** order (a probe whose `schema_version` is newer than
the server supports) you will see exactly one class of error: the probe gets a
426, logs `Probe schema_version N not supported (server supports 1-6)`, and
its register fails. Roll the server forward (or the probe back) and the probe
registers. There is **no data loss** — the probe keeps unsent data in its
on-disk queue until the server can accept it again.

## Database migration pre-flight: server 0.11.298 (migration v74)

v74 adds `syslog_messages.format` (`smallint`, nullable, no default, no
index). On PostgreSQL 11+ that is a catalog change only — no table rewrite on
a plain heap or a partitioned parent — but it needs a brief ACCESS EXCLUSIVE
lock on `syslog_messages` (and on every leaf when partitioned). While the
ALTER waits for that lock, every syslog insert waits behind it, so each
attempt is capped at 2 s (`lock_timeout` and `statement_timeout`) and retried
every 5 s, 30 times (about 3.5 minutes) before the migration fails.

Readers the queued lock does **not** cancel will hold it off:
an anti-wraparound autovacuum, a `pg_dump`, a `psql` session left idle in a
transaction, a long report query. Before deploying:

```sql
-- sessions touching syslog_messages (or a leaf), oldest transaction first
SELECT pid, state, now() - xact_start AS xact_age, left(query, 80) AS query
FROM pg_stat_activity
WHERE xact_start IS NOT NULL AND pid <> pg_backend_pid()
ORDER BY xact_start;

-- vacuums in progress (an anti-wraparound one reads as "to prevent wraparound"
-- in pg_stat_activity.query and is not cancelled by a lock waiter)
SELECT p.pid, p.relid::regclass, p.phase, a.query
FROM pg_stat_progress_vacuum p JOIN pg_stat_activity a USING (pid);
```

Wait for, or end (`SELECT pg_terminate_backend(<pid>)`), anything old that
holds `syslog_messages` before you restart. Restart the API and the poller
together (they share the migration lock; the poller's normalized-event
backfill, while one runs, issues reads of up to 120 s each).

If the processes crash-loop with `migrate v74 add syslog_messages.format
(attempt 30/30): ... SQLSTATE 55P03` (or `57014`), a blocker outlasted the
retries: find it with the queries above, wait for it or terminate it, and
the next restart applies v74 in milliseconds. An interrupted attempt leaves
nothing behind: the ALTER is one transaction, and until it commits the table
is unchanged.

## Database migration: server 0.11.317 (migration v81)

v81 changes no table. The raw archive's lag alert thresholds
(`archive_lag_alert_hours_syslog`, `_flows`, `_counters`) now mean hours
**late** past the schedule of a table's next chunk, default 3, instead of
hours of age (default 26 for syslog and counters). v81 rewrites a stored
syslog or counters value once, using the `ARCHIVE_MIN_AGE_HOURS` in effect
(the admin value first, else the environment, else 2): ⌈value + 1 − 24 −
minimum age − 1/6⌉ hours, at least 3 — it never alerts sooner than before
(26 becomes 3 at the default). 0 stays 0, absent keys stay absent, the flow
value is kept, and the marker setting `archive_lag_alert_hours_unit` = `late`
is written in the same transaction, so nothing is converted twice. Each
rewrite is logged (`migrate v81: … h of age → … h late`). Check the Alerting
page afterwards: it shows the values in force.

## Database migration: server 0.11.314 (migration v80)

v80 drops three unused indexes from every `net_events` leaf —
`idx_<leaf>_rule_key_ts`, `idx_<leaf>_src_ip_ts`, `idx_<leaf>_dst_ip_ts` — and
returns their space at once (no table rewrite, no VACUUM needed). Each
`DROP INDEX` is its own transaction and needs a brief ACCESS EXCLUSIVE lock on
its leaf; while it waits, inserts into that leaf (today's) wait behind it, so
each attempt is capped at 2 s (`lock_timeout` and `statement_timeout`) and an
index whose lock was not granted is retried every 5 s, 12 rounds, and v80
stops starting drops after 90 s in all — so even with every leaf held the
processes wait on the migration lock about 1.5 minutes at most. The same pre-flight as v74 applies: a long reader of a leaf
(`pg_dump`, an idle-in-transaction session, a running normalized-event
backfill read of up to 120 s) only delays that leaf's drops.

An index still held after the last round is **not** an error: the startup
continues and logs `WARNING: migrate v80: N of M unused net_events index(es)
not dropped ... : <names>`. The daily retention pass tries again (one round,
15 s at most, logged as `cleanup: retired net_events index sweep`), and a
daily leaf's leftovers also go with the leaf when retention drops it. To
reclaim the space sooner, drop the logged names by hand when the database is
quiet:

```sql
SET lock_timeout = '2s';
DROP INDEX IF EXISTS idx_net_events_default_rule_key_ts;  -- one per logged name
```

**Rolling back** to 0.11.313 or earlier rebuilds the three indexes on every
leaf at the next startup (its partition pass creates them `IF NOT EXISTS`):
about 0.9 GB per retained day, and each build holds a SHARE lock on its leaf
(inserts into today's leaf wait for that build). Check free disk space first.

## Database migration: server 0.11.320 (migration v82)

v82 re-creates three indexes on every `net_events` leaf —
`idx_<leaf>_rule_key_ts`, `idx_<leaf>_src_ip_ts`, `idx_<leaf>_dst_ip_ts` — that
v80 dropped in 0.11.314 (above). The admin Events page (0.11.319) reads
`net_events` by source IP, destination IP and rule key, which is what makes
those indexes worth their write amplification again (~0.9 GB a day on a
production fleet).

Each `CREATE INDEX IF NOT EXISTS` is its own transaction and takes a SHARE lock
on its leaf (blocks writers, not readers), so each build's lock wait is capped
at 2 s (`lock_timeout`) and an index whose lock was not granted is retried every
5 s, 12 rounds, with v82 stopping after 90 s of *starting* new builds. A single
build is never cut off — building an index on a 5M-row leaf takes minutes, so
v82 lifts `statement_timeout` for the build rather than bounding it (unlike
v80's fast drops). An index still unbuilt after the last round is **not** an
error: startup continues and logs `WARNING: migrate v82: N of M net_events
index(es) not built ...` — the partition pass (`EnsurePartitions`, `CREATE
INDEX IF NOT EXISTS`) runs immediately after migrations on the same boot and
backfills them, and repeats on every daily pass. v82 is idempotent: a re-run
finds no missing index.

This is a one-time build cost on upgrade (a retained leaf at a time, the whole
set spread across the migration window and the partition pass) plus the ongoing
write amplification of three more indexes per daily leaf.

## Database migration: server 0.11.472 (migration v87)

v87 adds `vpn_inventories.listed_at` (timestamptz) and `listed_tunnels`
(text): each collector writer's most recent NON-EMPTY tunnel listing, kept
through any run of empty listings so the 10-minute empty-list debounce
protects only the tunnels that listing still had. Both columns are nullable
and added with `ADD COLUMN IF NOT EXISTS` (metadata-only, no table rewrite;
`vpn_inventories` holds one row per device and writer).

The migration backfills them from the stored snapshots: the current listing
when it is non-empty, otherwise the previous one when it exists and is
non-empty. A writer whose two stored listings are both empty gets them from
its next non-empty listing; until then it keeps the 0.11.471 behaviour
(debounce only). The backfill touches only rows still NULL, so a re-run is a
no-op. Rolling back to 0.11.471 leaves the columns unused and harmless.

## Header / field reference

For operators debugging a `curl` or a probe that won't register:

- Request body field: `schema_version` (integer, optional).
- Response body field on success: `schema_version` (integer, the version the
  server selected for this probe).
- Response header on 426: `X-Probe-Schema-Version-Supported: <min>-<max>`.
- Response body on 426:
  `{"success": false, "error": "Probe schema_version N not supported (server supports <min>-<max>); see MIGRATING.md", "message": "..."}`.

## Related

- `internal/relay/relay.go` — source of truth for the consts.
- `internal/api/handlers/handlers_probes.go` — the `RegisterProbe` handler
  that does the validation.
- `docs/SUPPORT-MATRIX.md` — the per-version collector ↔ server table.
