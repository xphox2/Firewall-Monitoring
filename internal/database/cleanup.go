package database

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"firewall-mon/internal/config"
	"firewall-mon/internal/configdiff"
	"firewall-mon/internal/models"
	"firewall-mon/internal/normalize"

	"gorm.io/gorm"
)

// BatchAlreadyProcessed reports whether a (probeID, batchID) idempotency key
// has already been recorded (AUDIT-042). batchID == "" is never considered
// processed (no idempotency requested).
func (d *Database) BatchAlreadyProcessed(probeID uint, batchID string) bool {
	if batchID == "" {
		return false
	}
	var count int64
	if err := d.db.Model(&models.ProcessedBatch{}).
		Where("probe_id = ? AND batch_id = ?", probeID, batchID).
		Count(&count).Error; err != nil {
		// Fail open: a dedup-store read error must not drop a legitimate batch.
		log.Printf("BatchAlreadyProcessed: probe %d batch %s: %v", probeID, batchID, err)
		return false
	}
	return count > 0
}

// MarkBatchProcessed records a (probeID, batchID) idempotency key after a batch
// has been successfully ingested (AUDIT-042). A unique-index conflict (the key
// was recorded concurrently) is treated as success — the goal state is "this
// key is recorded".
func (d *Database) MarkBatchProcessed(probeID uint, batchID string) error {
	if batchID == "" {
		return nil
	}
	err := d.db.Create(&models.ProcessedBatch{
		ProbeID: probeID, BatchID: batchID, Timestamp: time.Now(),
	}).Error
	if err != nil && (strings.Contains(err.Error(), "UNIQUE") || strings.Contains(err.Error(), "duplicate")) {
		return nil // already recorded — that's the desired state
	}
	if err != nil {
		return fmt.Errorf("mark batch processed: %w", err)
	}
	return nil
}

// cleanupDeleteBatchSize is the row cap per cleanup DELETE. A package var (not
// a const) so tests can shrink it to exercise the multi-batch loop without
// seeding 10k+ rows.
var cleanupDeleteBatchSize = 10000

// batchedDeleteOlderThan deletes rows with `timestamp < cutoff` in bounded
// batches instead of one giant DELETE (AUDIT-038). A single
// `DELETE FROM interface_stats WHERE timestamp < ?` on a 100M-row table takes a
// long row lock, bloats the table, and blocks concurrent writes. Each batch
// deletes at most cleanupDeleteBatchSize rows (`id IN (SELECT id ... LIMIT N)`,
// a form valid on both Postgres and SQLite) so locks stay short; on Postgres a
// per-batch `SET LOCAL lock_timeout` bounds lock waits, and a 100ms sleep
// between batches yields to other writers.
// cleanupOrderBy decides whether a retention table's batch subquery may be
// ORDERED by its time column. It is a PERFORMANCE gate with a large blast radius
// in BOTH directions; correctness does not depend on it either way.
//
// Ordering wins only where the time column LEADS an index: there PostgreSQL walks
// that index from the oldest live row and stops at LIMIT. Where the only time
// index is composite — (device_id, timestamp) on most per-poll tables — PG16 has
// no skip scan, so `WHERE ts < c ORDER BY ts LIMIT n` must read EVERY matching row
// and top-N sort it, per batch, while the unordered form stops after n.
//
// Both directions measured on production, EXPLAIN (ANALYZE, BUFFERS), same
// predicate, LIMIT 10000:
//
//	syslog_messages  (156M rows, standalone timestamp index)
//	  unordered  4,755 ms  184,814 reads  Seq Scan, 1,617,026 rows filtered
//	  ordered       40 ms    1,137 reads  Index Scan        ->  118x FASTER
//
//	interface_stats  (15.6M rows, only (device_id, timestamp); 10.9M past cutoff)
//	  unordered      7 ms      265 reads  Seq Scan, stops at LIMIT
//	  ordered    5,417 ms  432,663 reads  Parallel Seq Scan + top-N heapsort
//	                                                        ->  765x SLOWER
//
// Ungated, this change would have traded one table's timeout for roughly 98
// minutes of scan time per pass on another — while holding the poller's lock. The
// gate is therefore keyed on evidence, not on which tables look big:
// interface_stats is not small (5.2 GB, and this file elsewhere calls it a
// 100M-row table), it simply has no timestamp-leading index.
//
// Membership was read off production rather than inferred from the models:
//
//	SELECT c.relname, a.attname FROM pg_class c
//	JOIN pg_index i ON i.indrelid = c.oid
//	JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = i.indkey[0]
//	WHERE c.relnamespace = 'public'::regnamespace;
//
// Re-run that after adding an index or a table. Omitting a table is safe — it
// keeps exactly the plan it had before v0.11.254.
func cleanupOrderBy(table, timeColumn string) string {
	if timeIndexedCleanupTables[table] {
		return timeColumn
	}
	return ""
}

// timeIndexedCleanupTables is the set whose time column leads an index on
// production. Deliberately EXCLUDES interface_stats, system_status, flow_rollups,
// alerts and the per-poll status tables — see cleanupOrderBy.
var timeIndexedCleanupTables = map[string]bool{
	"syslog_messages":      true,
	"syslog_summaries":     true,
	"syslog_ingest_hourly": true,
	"trap_events":          true,
	"flow_samples":         true,
	"denied_events":        true,
	"flow_detections":      true, // detected_at
	"flow_agent_drops":     true, // window_start
	"ping_results":         true,
	"server_metrics":       true,
	"irc_message_logs":     true,
	"processed_batches":    true,
	"audit_logs":           true, // created_at
	// v72: every leaf of sec_events carries the plan's (ts) index, and the
	// rollup table's unique key leads with `day`.
	"sec_events":        true, // ts
	"net_event_rollups": true, // day
}

func (d *Database) batchedDeleteOlderThan(model interface{}, table string, cutoff time.Time) error {
	return d.batchedDeleteOlderThanWhere(model, table, cutoff, "")
}

// batchedDeleteOlderThanWhere is batchedDeleteOlderThan with an extra predicate
// ANDed onto the `timestamp < cutoff` selector. Used by the syslog cleanup,
// whose dual critical/informational retention windows need a severity filter
// (the band boundary is operator-configurable; see SyslogCriticalBelow) —
// previously those deletes were single unbounded DELETEs on syslog_messages
// (the table that dominates DB size), which on a populated prod table take one
// long lock touching millions of rows, block ingestion, burst the WAL, and can
// be killed by statement_timeout then re-attempted every cleanup tick
// (crash-loop shape). Routing them through the same 10k-row batched loop with
// `lock_timeout='5s'` and an inter-batch sleep keeps each statement short.
func (d *Database) batchedDeleteOlderThanWhere(model interface{}, table string, cutoff time.Time, extraWhere string, args ...interface{}) error {
	return d.batchedDeleteOlderThanOn(model, "timestamp", cleanupOrderBy(table, "timestamp"), cutoff, extraWhere, args...)
}

// batchedDeleteOlderThanOn is the column-parameterized core of the batched
// cleanup deletes. Most tables age on `timestamp`, but flow_detections ages on
// `detected_at` and flow_agent_drops on `window_start` (H4 of the 2026-07-01
// audit). timeColumn is always a compile-time literal from this package, never
// caller/user input.
//
// v0.11.254: this loop carries the same three defences batchedDeleteWhere got
// for the device purge, because retention met the identical wall on the identical
// table. Observed on production 2026-09-24:
//
//	cleanup.go:107 ERROR: canceling statement due to statement timeout (SQLSTATE 57014)
//	main.go:248: Data cleanup error: failed to cleanup syslog_message
//	(severities [0 1 2 3 4 5], 30d): batched delete (batch size 10000)
//
// One 57014 aborted the whole table's cleanup, the 24h ticker retried the
// identical statement, and syslog_messages drifted to 36 days of history under a
// 30-day policy — 156.6M rows, 161 GB, the volume climbing ~18 GB/week. That is
// the shape of the 2026-07-26 disk-full outage, where retention had also been
// silently failing.
//
//   - ORDER BY timeColumn. This is the defence that stops the timeouts arising,
//     as opposed to merely surviving them. Measured against the live 161 GB
//     syslog_messages with EXPLAIN (ANALYZE, BUFFERS) — same predicate, same
//     LIMIT 10000:
//
//     unordered  4,755 ms  184,814 buffer reads  Seq Scan; 1,617,026 rows
//     removed by filter
//     ordered       40 ms    1,137 buffer reads  Index Scan on
//     idx_syslog_messages_timestamp
//
//     118x — and the unordered number is the FIRST batch of a pass. It grows as
//     the scanned prefix fills with what earlier batches deleted, so each batch
//     costs more than the last until one crosses the timeout. Ordered, the scan
//     resumes at the oldest live row and the cost stays flat.
//
//     This holds only where timeColumn LEADS an index, which it does on every
//     table that has actually timed out (syslog_messages has a standalone
//     timestamp index). A table whose only time index is composite — (device_id,
//     timestamp) on the small per-poll tables — gets a sort instead. None of those
//     has ever timed out; if one does, order by that index's leading columns
//     rather than reaching for a longer timeout.
//
//   - SET LOCAL statement_timeout = '120s', tx-scoped, over the DSN's 30s. A
//     background 24h job can afford a slow batch; losing the whole pass to one
//     cannot be afforded.
//
//   - 57014 halves the batch (floor batchDeleteFloor) and retries; 55P03 sleeps
//     and retries the same batch. Either way the pass makes progress instead of
//     abandoning the table until tomorrow. A halved batch grows back — doubled
//     after batchDeleteGrowAfter consecutive full batches, never past the
//     configured size — so one slow stretch of the heap does not pin the rest
//     of the table's pass at the floor. ONE grow-back per pass: where the full
//     size times out consistently and the halved one does not, growing back
//     after every run of successes would burn the 120 s statement_timeout
//     plus a rollback every few batches — hours added to a pass under the
//     maintenance lock — so after a grow-back the pass stays at whatever
//     size the next timeout leaves it.
//
// LOCK-HOLD NOTE, because a pass that finishes instead of bailing costs something.
// runRetentionCleanup holds maintenanceLockKey (cmd/poller) for the whole pass,
// and the rollup + syslog aggregation tick, which shares that NON-BLOCKING key,
// is skipped for as long as it runs. That is deliberate: promotion and retention
// both delete from flow_samples/flow_rollups, and aggregation reads
// syslog_messages while retention deletes from it.
//
// Until v0.11.256 the pass held pollerWorkLockKey instead, shared with the
// monitoring cycle, flow-detect, ipsec-telemetry and the feed sync, so every
// monitoring tick during a pass was SKIPPED — 13 minutes of no alert evaluation
// per day on production, hours during a backlog. Moving cleanup and rollup to
// their own key freed those tasks while keeping the pair serialized; see
// maintenanceLockKey for what now runs alongside retention and the two points
// of contact (40P01 on alerts, handled below; partition DDL, execCronDDL).
//
// A complete pass has always held its lock for however long it took; what
// v0.11.254 changed is that a TIMING-OUT table retries — at worst 6 attempts, so
// 5 halvings (10000, 5000, 2500, 1250, 625, 500), x 120s plus bounded lock waits
// — where before it returned in seconds having done nothing. The ordered
// subquery above makes those timeouts rare.
func (d *Database) batchedDeleteOlderThanOn(model interface{}, timeColumn, orderBy string, cutoff time.Time, extraWhere string, args ...interface{}) error {
	return d.batchedDeleteOlderThanPred(model, timeColumn, orderBy, cutoff, func() (string, []interface{}) { return extraWhere, args })
}

// batchedDeleteOlderThanGated is batchedDeleteOlderThanWhere for an archived
// table: before every batch it re-reads the archive gate (gateFn; nil = off)
// and ANDs `id <= V` onto extraWhere, so a V that moved, or an override that
// ended or was cleared, applies from the next batch. Off, the statement is
// byte-identical to batchedDeleteOlderThanWhere's.
func (d *Database) batchedDeleteOlderThanGated(model interface{}, table string, cutoff time.Time, gateFn func() archiveGateState, extraWhere string, args ...interface{}) error {
	return d.batchedDeleteOlderThanPred(model, "timestamp", cleanupOrderBy(table, "timestamp"), cutoff, func() (string, []interface{}) {
		if gateFn == nil {
			return extraWhere, args
		}
		return gateFn().andID(extraWhere, args)
	})
}

// batchedDeleteOlderThanPred is the loop of batchedDeleteOlderThanOn with the
// extra predicate produced by pred before every batch attempt.
func (d *Database) batchedDeleteOlderThanPred(model interface{}, timeColumn, orderBy string, cutoff time.Time, pred func() (string, []interface{})) error {
	batchSize := cleanupDeleteBatchSize
	lockRetries := 0
	fullBatches := 0 // consecutive full batches since the last halving
	grewBack := false
	for {
		var affected int64
		extraWhere, args := pred()
		err := d.db.Transaction(func(tx *gorm.DB) error {
			if cleanupBatchHook != nil {
				if e := cleanupBatchHook(batchSize); e != nil {
					return e
				}
			}
			if d.dialect.IsPostgres() {
				if e := tx.Exec("SET LOCAL lock_timeout = '5s'").Error; e != nil {
					return e
				}
				if e := tx.Exec("SET LOCAL statement_timeout = '120s'").Error; e != nil {
					return e
				}
			}
			sub := retentionBatchQuery(tx, model, timeColumn, orderBy, cutoff, extraWhere, args, batchSize)
			res := tx.Where("id IN (?)", sub).Delete(model)
			affected = res.RowsAffected
			return res.Error
		})
		if err != nil {
			switch {
			case sqlState(err) == "57014": // statement_timeout: this batch is too big for this heap
				if batchSize > batchDeleteFloor {
					next := batchSize / 2
					if next < batchDeleteFloor {
						next = batchDeleteFloor
					}
					log.Printf("cleanup: batch of %d hit statement_timeout; retrying with %d", batchSize, next)
					batchSize = next
					fullBatches = 0
					continue
				}
			case lockRetryable(err): // see lockRetryable
				if lockRetries < batchDeleteLockRetries {
					lockRetries++
					wait := batchDeleteLockRetrySleep * time.Duration(1+lockRetries%5)
					log.Printf("cleanup: batch hit %s (%d/%d); retrying in %s",
						sqlState(err), lockRetries, batchDeleteLockRetries, wait)
					time.Sleep(wait)
					continue
				}
			}
			return fmt.Errorf("batched delete (batch size %d): %w", batchSize, err)
		}
		lockRetries = 0
		if affected < int64(batchSize) {
			return nil // last (partial) batch — nothing more to delete
		}
		if batchSize < cleanupDeleteBatchSize && !grewBack {
			fullBatches++
			if fullBatches >= batchDeleteGrowAfter {
				next := min(batchSize*2, cleanupDeleteBatchSize)
				log.Printf("cleanup: %d batches of %d succeeded; growing back to %d (once per pass)", fullBatches, batchSize, next)
				batchSize = next
				fullBatches = 0
				grewBack = true
			}
		}
		time.Sleep(batchDeleteInterSleep)
	}
}

// retentionBatchQuery is the id subquery of one retention batch: the rows of
// model older than cutoff (on timeColumn) matching extraWhere, in orderBy
// order, at most batch of them. Separate so the PostgreSQL plan tests EXPLAIN
// the exact statement.
func retentionBatchQuery(tx *gorm.DB, model interface{}, timeColumn, orderBy string, cutoff time.Time, extraWhere string, args []interface{}, batch int) *gorm.DB {
	sub := tx.Model(model).Select("id").Where(timeColumn+" < ?", cutoff)
	if extraWhere != "" {
		sub = sub.Where(extraWhere, args...)
	}
	// orderBy is empty or a compile-time literal from this package; see
	// cleanupOrderBy for why it is not always set.
	if orderBy != "" {
		sub = sub.Order(orderBy)
	}
	return sub.Limit(batch)
}

// Batch-loop tunables shared by batchedDeleteWhere (device purge) and
// batchedDeleteOlderThanOn (retention). Package vars so the tests can shrink the
// floor and the sleeps without seeding thousands of rows or waiting seconds per
// retry.
var (
	// batchDeleteFloor is the smallest batch the 57014 (statement timeout)
	// halving retry will go to before giving up.
	batchDeleteFloor = 500
	// batchDeleteGrowAfter is how many consecutive full batches a halved
	// retention batch must complete before it is doubled again (capped at
	// cleanupDeleteBatchSize; once per pass). Without it one timeout pinned
	// the rest of the table's pass at the halved size.
	batchDeleteGrowAfter = 4
	// batchDeleteLockRetries bounds the 55P03 (lock timeout) retries of ONE batch,
	// e.g. when the poller's partition DROP is queued ahead of the delete.
	batchDeleteLockRetries = 10
	// batchDeleteLockRetrySleep is the base of the 1-5 s sleep between 55P03
	// retries (base * (1 + attempt%5)).
	batchDeleteLockRetrySleep = time.Second
	// batchDeleteInterSleep yields to other writers between batches.
	batchDeleteInterSleep = 100 * time.Millisecond
	// cronDDLLockTimeout bounds how long a retention-cron partition DDL may queue
	// for its ACCESS EXCLUSIVE lock on the parent; every insert on that parent
	// queues behind it meanwhile. See execCronDDL.
	cronDDLLockTimeout = 5 * time.Second
	// dropLockRetries bounds the 55P03 retries of one partition DROP. Deliberately
	// NOT batchDeleteLockRetries (10): each attempt is another insert stall.
	dropLockRetries = 3
	// purgeBatchHook, when non-nil, runs before every batch and can fail it
	// (test seam for the "Nth batch errors" path). Never set in production.
	purgeBatchHook func(table string, batchNo int) error
	// cleanupBatchHook is the same seam for the retention loop, used to inject
	// 57014/55P03 without needing a real Postgres slow enough to produce them.
	// Never set in production.
	cleanupBatchHook func(batchSize int) error
)

// batchedDeleteWhere deletes every row of table matching `where` (args bound)
// in bounded batches, for the device purge worker (v0.11.243).
//
// This loop and batchedDeleteOlderThanOn (retention) now share their defences —
// the ordered subquery, the tx-scoped 120s statement_timeout and the 57014/55P03
// retries — because in v0.11.254 retention met the same wall on the same table.
// Still unique to this one: it is context-cancellable and reports progress per
// batch, which an operator-triggered multi-hour purge needs and a background
// daily pass does not. The reasoning below is unchanged; only the claim that
// retention lacked it is gone.
//
//   - The subquery is `SELECT id FROM <t> WHERE <where> ORDER BY <orderBy>
//     LIMIT ?`. The ORDER BY matters on prod: without it the planner may
//     seq-scan a 134M-row syslog_messages and rescan dead tuples every batch;
//     ordering on the table's (device_id, <ts>) index column walks the index.
//   - Each batch is one transaction via WithContext(ctx), so a cancelled ctx
//     cancels the in-flight statement. On Postgres the tx sets
//     `SET LOCAL lock_timeout='5s'` and `SET LOCAL statement_timeout='120s'`
//     (bounded and tx-scoped like execMaintenanceDDL; the DSN default is 30 s).
//   - SQLSTATE 57014 (statement timeout): halve the batch (floor
//     batchDeleteFloor) and retry. 55P03 (lock timeout): sleep 1-5 s and retry
//     the same batch up to batchDeleteLockRetries times. Any other error returns.
//   - ctx is checked before every batch; batchDeleteInterSleep between batches.
//
// table, where and orderBy are ALWAYS compile-time literals from purge.go
// (devicePurgeTables) or a relation name read back from pg_inherits — never
// caller/user input; the only bound value is the device id in args. progress
// (optional) receives the rows deleted by each batch. Returns nil once a batch
// deletes fewer rows than its size (nothing more matches).
func (d *Database) batchedDeleteWhere(ctx context.Context, table, where, orderBy string, batch int, args []interface{}, progress func(rows int64)) error {
	if batch <= 0 {
		batch = cleanupDeleteBatchSize
	}
	sql := fmt.Sprintf("DELETE FROM %s WHERE id IN (SELECT id FROM %s WHERE %s ORDER BY %s LIMIT ?)", table, table, where, orderBy)
	lockRetries := 0
	for batchNo := 1; ; batchNo++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if purgeBatchHook != nil {
			if err := purgeBatchHook(table, batchNo); err != nil {
				return err
			}
		}
		var affected int64
		bound := make([]interface{}, 0, len(args)+1)
		bound = append(bound, args...)
		bound = append(bound, batch)
		err := d.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if d.dialect.IsPostgres() {
				if e := tx.Exec("SET LOCAL lock_timeout = '5s'").Error; e != nil {
					return e
				}
				if e := tx.Exec("SET LOCAL statement_timeout = '120s'").Error; e != nil {
					return e
				}
			}
			res := tx.Exec(sql, bound...)
			affected = res.RowsAffected
			return res.Error
		})
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err() // the cancel is the cause, not the driver error it surfaced as
			}
			switch {
			case sqlState(err) == "57014": // statement_timeout: the batch is too big for this table's heap
				if batch > batchDeleteFloor {
					next := batch / 2
					if next < batchDeleteFloor {
						next = batchDeleteFloor
					}
					log.Printf("device-purge: %s batch of %d hit statement_timeout; retrying with %d", table, batch, next)
					batch = next
					batchNo--
					continue
				}
			case lockRetryable(err): // see lockRetryable
				if lockRetries < batchDeleteLockRetries {
					lockRetries++
					wait := batchDeleteLockRetrySleep * time.Duration(1+lockRetries%5)
					log.Printf("device-purge: %s batch hit %s (%d/%d); retrying in %s", table, sqlState(err), lockRetries, batchDeleteLockRetries, wait)
					if !sleepCtx(ctx, wait) {
						return ctx.Err()
					}
					batchNo--
					continue
				}
			}
			return fmt.Errorf("batched delete %s (batch size %d): %w", table, batch, err)
		}
		lockRetries = 0
		if progress != nil && affected > 0 {
			progress(affected)
		}
		if affected < int64(batch) {
			return nil // last (partial) batch — nothing more matches
		}
		if !sleepCtx(ctx, batchDeleteInterSleep) {
			return ctx.Err()
		}
	}
}

// lockRetryable reports whether a failed delete batch should be retried as-is,
// after a sleep, by both batch loops (retention and device purge):
//
//   - 55P03 lock_timeout: a partition DROP or VACUUM FULL holds the table.
//   - 40P01 deadlock_detected: since v0.11.256 the alert engine's multi-row
//     auto-resolve UPDATE (resolveOpenAlertRows) runs concurrently with the
//     unordered retention batch on `alerts`, and PG aborts one side. The
//     victim's transaction is rolled back whole, so retrying the same batch is
//     safe. Unretried, one deadlock returned from CleanupOldData and skipped
//     every table after alerts until the next day.
//
// 57014 is deliberately not here: a statement timeout means the batch is too
// big, and the loops halve it instead.
func lockRetryable(err error) bool {
	switch sqlState(err) {
	case "55P03", "40P01":
		return true
	}
	return false
}

// sleepCtx sleeps for dur or until ctx is done; false means ctx ended first.
func sleepCtx(ctx context.Context, dur time.Duration) bool {
	if dur <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// dropPartitionsOlderThan drops whole monthly partitions of a RANGE-partitioned
// table whose entire range is older than cutoff (AUDIT-028) — instant
// space reclamation, vs. row-by-row DELETE that bloats. It only ever drops a
// partition whose upper bound (the exclusive `TO ('YYYY-MM-DD')`) is <= cutoff,
// so the current/future and the straddling partition are never touched (the
// caller still runs batchedDeleteOlderThan for the straddling tail). handled
// reports whether the table was partitioned (false → caller relies on batched
// DELETE). Postgres-only; no-op on SQLite.
//
// A DROP of a leaf takes ACCESS EXCLUSIVE on the PARENT, and while it waits for
// a reader every insert on that parent queues behind it. Since v0.11.256 the
// monitoring cycle and flow detection keep running during retention (they are
// no longer serialized behind it), so each DROP runs under cronDDLLockTimeout
// and a 55P03 is retried dropLockRetries times. If it still cannot get the lock
// the table's remaining expired children are left for the next pass — a
// parent-level blocker would time every one of them out, each costing another
// insert stall — and the function returns a FLOOR: the upper bound of the newest
// expired child it did not drop. Every row in an un-dropped child is < floor and
// every row in the straddling partition is >= floor, so the caller ANDs
// `timestamp >= floor` onto its batched DELETE: the stuck month is not
// row-deleted (a month of syslog at 10k rows per batch is hours, all of it
// holding the maintenance lock), yet the daily trim of every other partition
// still runs, so even a permanent blocker (a leaked idle-in-transaction session)
// bounds growth to the stuck month(s) instead of freezing the table. Rows in the
// DEFAULT partition older than floor are deferred with them, for one pass.
// floor is zero when nothing was left behind; the caller then adds no predicate.
//
// Any other DROP error returns (zero, true, err) and the caller falls through
// to the parent-wide batched DELETE, as before.
func (d *Database) dropPartitionsOlderThan(table string, cutoff time.Time) (floor time.Time, handled bool, err error) {
	return d.dropPartitionsOlderThanGated(table, cutoff, nil)
}

// dropPartitionsOlderThanGated is dropPartitionsOlderThan under the archive's
// retention gate (archive_gate.go). With the gate on, an expired leaf is
// dropped only if its max(id) is at or below V — checked first without a lock
// (a held leaf costs no ACCESS EXCLUSIVE), then again inside the DROP's
// transaction with the parent locked as the DROP locks it, so no row above V
// can arrive in between (a collector replay with old timestamps routes into an
// old leaf). A held leaf is kept and logged; it sets no floor, so the caller's
// row DELETE (which ANDs `id <= V` too) still trims its archived rows. gate is
// re-read before every leaf (an override can end, V can move); nil, or a gate
// that is off, is exactly dropPartitionsOlderThan.
func (d *Database) dropPartitionsOlderThanGated(table string, cutoff time.Time, gateFn func() archiveGateState) (floor time.Time, handled bool, err error) {
	if !d.dialect.IsPostgres() {
		return time.Time{}, false, nil
	}
	var isPartitioned bool
	if err := d.db.Raw(`SELECT EXISTS (
		SELECT 1 FROM pg_partitioned_table pt
		JOIN pg_class c ON c.oid = pt.partrelid WHERE c.relname = ?)`, table).Scan(&isPartitioned).Error; err != nil {
		return time.Time{}, false, err
	}
	if !isPartitioned {
		return time.Time{}, false, nil
	}

	type childPart struct {
		Name  string
		Bound string
		upper time.Time
	}
	var children []childPart
	if err := d.db.Raw(`
		SELECT c.relname AS name, pg_get_expr(c.relpartbound, c.oid) AS bound
		FROM pg_inherits i
		JOIN pg_class c ON c.oid = i.inhrelid
		JOIN pg_class parent ON parent.oid = i.inhparent
		WHERE parent.relname = ?`, table).Scan(&children).Error; err != nil {
		return time.Time{}, true, err
	}
	var expired []childPart
	for _, ch := range children {
		// L-18 sibling: the name comes from the catalog and is spliced into
		// LOCK/SELECT/DROP below. A relation created out of band with a
		// quoted, unusual name is left alone (its rows age out through the
		// row-delete, like a gate-kept partition) rather than failing the
		// nightly retention pass.
		if !safeRelName.MatchString(ch.Name) {
			log.Printf("cleanup: partition %q of %s kept: its name is not a plain identifier, so it is never spliced into DDL", ch.Name, table)
			continue
		}
		upper, ok := parsePartitionUpperBound(ch.Bound)
		if !ok {
			continue // unparseable (DEFAULT partition, custom bound) — leave it
		}
		if upper.After(cutoff) {
			continue // range reaches into the retention window — keep it
		}
		ch.upper = upper
		expired = append(expired, ch)
	}
	// Oldest first, so that stopping at a give-up leaves a contiguous run of the
	// newest expired children and floor is simply the last one's upper bound.
	// pg_inherits has no inherent order.
	sort.Slice(expired, func(i, j int) bool { return expired[i].upper.Before(expired[j].upper) })
	for i, ch := range expired {
		var gate archiveGateState
		if gateFn != nil {
			gate = gateFn()
		}
		if gate.on {
			maxID, perr := archivePartitionMaxID(d.db, ch.Name)
			if perr != nil || maxID > gate.v {
				log.Printf("cleanup: partition %s kept: archive gate (max id %d, verified through %d, err %v); its archived rows are row-deleted",
					ch.Name, maxID, gate.v, perr)
				continue
			}
		}
		dropErr := d.dropPartitionWithLockRetry(table, ch.Name, gate)
		if errors.Is(dropErr, errArchivePartitionHeld) {
			log.Printf("cleanup: partition %s kept: a row above the archive's verified-through id %d arrived before the drop", ch.Name, gate.v)
			continue
		}
		if dropErr == nil {
			log.Printf("cleanup: dropped old partition %s (range entirely before %s)", ch.Name, cutoff.Format("2006-01-02"))
			continue
		}
		if sqlState(dropErr) != "55P03" {
			return time.Time{}, true, fmt.Errorf("drop old partition %s: %w", ch.Name, dropErr)
		}
		kept := len(expired) - i
		floor = expired[len(expired)-1].upper
		log.Printf("WARNING: cleanup: DROP lock-timed-out on %s (%s, %d attempts): %d expired partition(s) of %s "+
			"kept until the next pass; rows before %s are not row-deleted meanwhile",
			ch.Name, cronDDLLockTimeout, 1+dropLockRetries, kept, table, floor.Format("2006-01-02"))
		return floor, true, nil
	}
	return time.Time{}, true, nil
}

// dropPartitionWithLockRetry drops one leaf of parent under cronDDLLockTimeout,
// retrying a 55P03 dropLockRetries times. The returned error is the last
// attempt's. With the archive gate on, each attempt is dropArchivedPartition.
func (d *Database) dropPartitionWithLockRetry(parent, name string, gate archiveGateState) error {
	var err error
	for attempt := 0; attempt <= dropLockRetries; attempt++ {
		if attempt > 0 {
			time.Sleep(batchDeleteLockRetrySleep)
		}
		if gate.on {
			err = d.dropArchivedPartition(parent, name, gate.v)
		} else {
			err = d.execCronDDL(fmt.Sprintf(`DROP TABLE IF EXISTS %s`, name))
		}
		if err == nil || sqlState(err) != "55P03" {
			return err
		}
	}
	return err
}

// dropArchivedPartition is execCronDDL's DROP of leaf with the gate's check
// inside the same transaction: the parent is locked ACCESS EXCLUSIVE first
// (ONLY the parent — the lock the DROP takes on it anyway, under the same
// lock_timeout; inserts reach a leaf through the parent, so none can land in
// leaf meanwhile), then leaf's max(id) must be <= v, else
// errArchivePartitionHeld and nothing is dropped. parent and leaf are relation
// names from this package and pg_inherits, never input.
func (d *Database) dropArchivedPartition(parent, leaf string, v int64) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Exec("SET LOCAL statement_timeout = 0").Error; err != nil {
			return fmt.Errorf("lift statement_timeout: %w", err)
		}
		if err := tx.Exec(fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", cronDDLLockTimeout.Milliseconds())).Error; err != nil {
			return fmt.Errorf("set lock_timeout: %w", err)
		}
		if err := tx.Exec(fmt.Sprintf("LOCK TABLE ONLY %s IN ACCESS EXCLUSIVE MODE", parent)).Error; err != nil {
			return err
		}
		maxID, err := archivePartitionMaxID(tx, leaf)
		if err != nil {
			return err
		}
		if maxID > v {
			return errArchivePartitionHeld
		}
		return tx.Exec(fmt.Sprintf(`DROP TABLE IF EXISTS %s`, leaf)).Error
	})
}

// andFloor ANDs `timestamp >= floor` onto a batched-delete predicate, to keep
// the rows of partitions dropPartitionsOlderThan could not drop out of the
// row-delete. A zero floor returns where/args untouched, so on a normal day the
// DELETE is byte-identical to the one it replaces (and SQLite never sees it).
func andFloor(where string, args []interface{}, floor time.Time) (string, []interface{}) {
	return andFloorOn("timestamp", where, args, floor)
}

// andFloorOn is andFloor over a named time column (sec_events ages on `ts`).
// column is always a compile-time literal from this package.
func andFloorOn(column, where string, args []interface{}, floor time.Time) (string, []interface{}) {
	if floor.IsZero() {
		return where, args
	}
	if where == "" {
		return column + " >= ?", []interface{}{floor}
	}
	return where + " AND " + column + " >= ?", append(append([]interface{}{}, args...), floor)
}

// parsePartitionUpperBound pulls the exclusive upper bound date out of a
// monthly RANGE partition's bound expression, e.g.
// "FOR VALUES FROM ('2026-01-01') TO ('2026-02-01')" → 2026-02-01.
//
// Even though EnsurePartitions creates the bounds with date-only literals,
// Postgres renders the bound of a timestamp/timestamptz-typed partition key
// WITH a time component (and possibly a timezone), e.g.
// "... TO ('2026-02-01 00:00:00')" or "... TO ('2026-02-01 00:00:00+00')".
// Parsing only "2006-01-02" therefore failed on every real partition, so
// dropPartitionsOlderThan treated them all as unparseable and never dropped
// anything. Accept the date-only, timestamp, and timestamptz renderings, and
// fall back to the leading YYYY-MM-DD date (which is all a monthly bound needs).
func parsePartitionUpperBound(bound string) (time.Time, bool) {
	return parsePartitionBound(bound, "TO ('")
}

// statusFallback resolves a per-table retention knob for the charted per-poll
// status tables (LC-20): the table's own knob when set, otherwise the shared
// statusDays window its chart siblings (system_status/interface_stats) use.
func statusFallback(perTable, statusDays int) int {
	if perTable > 0 {
		return perTable
	}
	return statusDays
}

// SyslogSeverityBoundaryKey is the system_settings key for the syslog
// critical/informational band boundary. Severities BELOW it are retained for
// SyslogCriticalDays; severities at or above it for SyslogInfoDays.
const SyslogSeverityBoundaryKey = "syslog_critical_below_severity"

// syslogSeverityBoundaryDefault preserves the historic hard-coded split
// (severity 0-5 critical, 6-7 informational) so an upgrade changes nothing
// until an operator moves it.
const syslogSeverityBoundaryDefault = 6

// SyslogCriticalBelow returns the severity boundary between the critical and
// informational retention bands.
//
// It exists because the split was hard-coded at 6, which put NOTICE (5) in the
// critical band. On a real fleet notice-level messages are ~97% of all syslog by
// volume, so the long critical window was being spent almost entirely on noise
// while the genuinely critical severities (0-3) amounted to a few megabytes.
// Lowering this to 5 moves that bulk onto the short informational window.
//
// CLAMPED TO [1, 6], and the upper bound is not cosmetic. Aggregation
// (RunSyslogAggregationCycle) summarises-then-deletes severity >= 6 on its own
// 5-minute cadence and deliberately does NOT read this setting. A boundary above
// 6 would therefore promise severity 6 the long critical window here while
// aggregation kept deleting it at the informational age — the setting would
// silently break the guarantee it advertises. The lower bound keeps at least
// EMERG in the critical band.
//
// Three bands result: below the boundary = critical, boundary..5 = retained for
// the informational window but never aggregated, 6+ = aggregated then deleted.
func (d *Database) SyslogCriticalBelow() int {
	n := d.GetIntSetting(SyslogSeverityBoundaryKey, syslogSeverityBoundaryDefault)
	if n < 1 {
		return 1
	}
	if n > syslogSeverityBoundaryDefault {
		return syslogSeverityBoundaryDefault
	}
	return n
}

// SyslogSummaryRetentionKey sets how long aggregated syslog summaries are kept.
// 0 = keep forever.
const SyslogSummaryRetentionKey = "syslog_summary_retention_days"

// syslogSummaryRetentionDefault is a year. Summaries exist precisely so the
// long-window view survives after the raw rows behind them are gone, so their
// window has to be LONGER than the raw one, not equal to it. They are also
// tiny — a correctly-grouped production day is ~1.2k rows against ~5.6M raw.
const syslogSummaryRetentionDefault = 365

// syslogSummaryBandFloor is the lowest severity that can ever be aggregated,
// given SyslogAggregateFrom is clamped at 5. Pruning spans this STATIC band
// rather than following the current aggregation floor: if the floor is raised
// (say 5 back to 6), summaries already written at severity 5 would otherwise
// never be visited again and would live forever in a table that is a plain heap
// on most deployments, so partition-drop cannot mop them up either. A delete for
// a severity with no rows costs nothing.
const syslogSummaryBandFloor = 5

// SyslogSummaryRetentionDays returns the retention window for syslog_summaries.
//
// This is the SOLE owner of summary pruning, and that is the fix for a defect
// that made the whole aggregation pipeline pointless. Pruning used to reuse the
// per-severity RAW windows (sevDays[sev]) — but a summary is CREATED from rows
// already older than that same window, so every summary was born already past
// its own prune cutoff and was destroyed by the next cleanup. Production proved
// it: 282 summary rows, every one stamped at exactly the 7-day raw cutoff,
// against a syslog_summaries table that had never held a row for longer than a
// day since the deployment existed.
//
// sevDays now governs only when raw rows are aggregated (syslog_agg.go) and
// deleted; how long the resulting summaries live is this setting alone.
//
// A window SHORTER than an aggregated severity's raw window recreates the
// born-dead behaviour. That is not rejected here — an operator may legitimately
// want summaries kept briefly — but it is called out in the settings UI.
func (d *Database) SyslogSummaryRetentionDays() int {
	n := d.GetIntSetting(SyslogSummaryRetentionKey, syslogSummaryRetentionDefault)
	if n < 0 {
		return syslogSummaryRetentionDefault
	}
	return n
}

// FlowSummaryRetentionKey sets how long the flow summary tables are kept.
// 0 = keep forever. A SystemSetting rather than a RETENTION_* env var, matching
// SyslogSummaryRetentionKey — this is a user-facing knob, and the house rule is
// that new configuration is an admin-UI setting.
const FlowSummaryRetentionKey = "flow_summary_retention_days"

// flowSummaryRetentionDefault matches flow_rollups' own 365-day default rather
// than undercutting it. The summary is what makes a wide window answerable at
// all, so pruning it sooner than the data it summarises would reintroduce the
// exact failure it exists to fix: the 90-day pill falling back to raw. It can
// afford the window — the whole six months of production history fits in under
// a million rows, against 118M in flow_rollups.
const flowSummaryRetentionDefault = 365

// FlowSummaryRetentionDays returns the retention window for the flow summary
// tables.
func (d *Database) FlowSummaryRetentionDays() int {
	n := d.GetIntSetting(FlowSummaryRetentionKey, flowSummaryRetentionDefault)
	if n < 0 {
		return flowSummaryRetentionDefault
	}
	return n
}

// flowRollupRetentionFloor keeps the flow_rollups cutoff clear of the promotion
// ladder's reach.
//
// The cutoff applies to EVERY interval_type, so a window shorter than the ladder
// takes to finish reaps source rows before their destination row is written —
// silent history loss with no error, the failure mode window_agg.go's header
// records. The default of 365 days is nowhere near it, but nothing stopped an
// operator setting RETENTION_FLOW_ROLLUP_DAYS to 30 and quietly destroying the
// daily tier's newest day.
//
// v0.11.253 made this worth enforcing rather than merely documenting: promotion
// now defers a bucket that straddles its cutoff, so a 1h row can sit unpromoted
// for up to a full day past flowPromote1hTo1dAge instead of the ~5 minutes one
// ticker interval used to allow.
// It does not float a ladder STALL — an outage or a long backlog can leave rows
// unpromoted for longer than any fixed floor. That is the pre-existing "safe to
// drop even if promotion were broken" trade the caller documents, unchanged here.
//
// The > 0 test only guards against a caller that resolves its own default: every
// present caller goes through RetentionConfig.Days, which returns a positive
// number on every path, so zero cannot reach this today. It is kept because zero
// would be actively dangerous one line further on — the cleanup loop turns it
// into AddDate(0, 0, -0), a cutoff of now, which deletes the entire table.
func flowRollupRetentionFloor(configuredDays int) int {
	// The ladder's full reach, plus a day for the deferral and a day of slack.
	floor := int(flowPromote1hTo1dAge/(24*time.Hour)) + 2
	if configuredDays > 0 && configuredDays < floor {
		log.Printf("Retention: flow_rollups window of %d days is shorter than the rollup ladder's "+
			"reach; using %d instead, or retention would delete hourly rows before they are promoted",
			configuredDays, floor)
		return floor
	}
	return configuredDays
}

func (d *Database) CleanupOldData(ret config.RetentionConfig) error {
	// Resolve the operator-tunable data-retention knobs (Settings → Retention)
	// over the environment first, so every downstream read of `ret` — ret.Days,
	// ret.NetEventWindow, SyslogRetentionWindows(ret) and
	// cleanupNormalizedEventTables(ret) — sees the stored values, never the raw
	// environment config. Read-through: no value is seeded or written back.
	ret = d.ResolveRetention(ret)

	type cleanupEntry struct {
		model interface{}
		name  string
		days  int
	}

	statusDays := ret.Days(ret.StatusDays)
	flowDays := ret.Days(ret.FlowDays)
	trapDays := ret.Days(ret.TrapDays)
	pingDays := ret.Days(ret.PingDays)
	alertDays := ret.Days(ret.AlertDays)
	denyDays := ret.Days(ret.DeniedEventDays)
	defaultDays := ret.Days(0)

	entries := []cleanupEntry{
		{&models.SystemStatus{}, "system_status", statusDays},
		{&models.InterfaceStats{}, "interface_stats", statusDays},
		{&models.ProcessorStats{}, "processor_stats", ret.Days(ret.ProcessorStatsDays)},
		{&models.HardwareSensor{}, "hardware_sensors", statusDays},
		{&models.DiskUsage{}, "disk_usage", statusDays},
		{&models.ServerMetric{}, "server_metrics", statusDays},
		{&models.LoadAverage{}, "load_average", statusDays},
		{&models.TrapEvent{}, "trap_events", trapDays},
		{&models.LoginAttempt{}, "login_attempts", defaultDays},
		{&models.FlowSample{}, "flow_samples", flowDays},
		{&models.FlowInterfaceCounter{}, "flow_if_counters", flowDays},
		{&models.InterfaceAddress{}, "interface_addresses", statusDays},
		// L2 topology state tables (snapshot-replaced every topology cycle):
		// retention only sweeps rows of deleted/offline devices — active
		// devices refresh their timestamps every ~5 minutes.
		{&models.TopologyEntry{}, "topology_entries", statusDays},
		{&models.TopologyNeighbor{}, "topology_neighbors", statusDays},
		{&models.PingResult{}, "ping_results", pingDays},
		// AUDIT-029: the four tables that previously had no
		// retention knob and grew unbounded on long-running
		// deployments. Defaults are 30 days for the
		// error/processor/process stats (configurable per table)
		// and 7 days for IRC message logs (higher-volume,
		// lower-signal). The fields are on the RetentionConfig
		// struct and read from RETENTION_*_DAYS env vars (see
		// config.env.example). The retention is per-table so
		// operators can tune for their device mix without
		// affecting the other tables.
		{&models.InterfaceErrors{}, "interface_errors", ret.Days(ret.InterfaceErrorsDays)},
		{&models.ProcessStats{}, "process_stats", ret.Days(ret.ProcessStatsDays)},
		{&models.IRCMessageLog{}, "irc_message_logs", ret.Days(ret.IRCMessageLogDays)},
		// AUDIT-042: idempotency keys only matter for the probe's retry window
		// (seconds); 2 days is far more than enough and keeps the table tiny.
		{&models.ProcessedBatch{}, "processed_batches", 2},
		// v59: the syslog ingest meter's hourly buckets. The Retention page
		// reads the last 24 h; the Syslog page and the dashboard read their
		// fleet-wide counts from it for any window of 12 h or more (the
		// longest the page offers is 30 d, the API accepts up to 365 d). Kept
		// ~13 months: ≤ 192 rows/day, so ~75k rows at most.
		{&models.SyslogIngestHourly{}, "syslog_ingest_hourly", syslogIngestRetentionDays},
		// H4 of the 2026-07-01 audit: flow_rollups had no retention at all —
		// terminal '1d' rollups (one row per distinct conversation per day,
		// 10^5-10^6 rows/day on a busy network) accumulated forever. The
		// cutoff applies to every interval_type: 5m/1h rollups are consumed by
		// promotion long before a year, so anything older than the window —
		// whatever its interval — is stale and safe to drop even if promotion
		// were broken or disabled.
		{&models.FlowRollup{}, "flow_rollups", flowRollupRetentionFloor(ret.Days(ret.FlowRollupDays))},
		// v66: the flow summary ladder. Pruned on its own SystemSetting rather
		// than a RETENTION_* env var (see FlowSummaryRetentionKey); 0 keeps
		// forever and is skipped by the loop below. All three tables share the
		// window — they are written together per bucket, so keeping one longer
		// than the others would leave a window that reports totals with no
		// top-talkers, or vice versa.
		{&models.FlowSummary{}, "flow_summaries", d.FlowSummaryRetentionDays()},
		{&models.FlowSummaryTop{}, "flow_summary_tops", d.FlowSummaryRetentionDays()},
		{&models.FlowSummaryBucket{}, "flow_summary_buckets", d.FlowSummaryRetentionDays()},
		// LC-20 (2026-07-04 audit): the five per-poll status tables the
		// AUDIT-029 and H4 retention passes both missed — appended every poll
		// cycle by the poller AND per push by every collector, with no delete
		// path anywhere (vpn_status alone is tunnels × 1440 rows/day at a 60s
		// interval). The four charted tables follow statusDays (like their
		// chart siblings system_status/interface_stats) unless their own
		// RETENTION_*_DAYS knob is set; license_info has its own longer knob
		// (default 365 — expiry snapshots are low-volume and useful
		// year-over-year).
		// AUDIT-318: uptime_records gained an active writer (the 15m
		// uptime-snapshot worker in cmd/api) but had no retention. One row per
		// device per snapshot accumulates forever otherwise. It carries per-device
		// availability summaries derived from system_status, so it rides the same
		// statusDays window as its source table rather than growing unbounded.
		{&models.UptimeRecord{}, "uptime_records", statusDays},
		{&models.VPNStatus{}, "vpn_status", statusFallback(ret.VPNStatusDays, statusDays)},
		{&models.HAStatus{}, "ha_status", statusFallback(ret.HAStatusDays, statusDays)},
		{&models.SecurityStats{}, "security_stats", statusFallback(ret.SecurityStatsDays, statusDays)},
		{&models.SDWANHealth{}, "sdwan_health", statusFallback(ret.SDWANHealthDays, statusDays)},
		{&models.LicenseInfo{}, "license_info", ret.Days(ret.LicenseInfoDays)},
		// Tranche 4 Phase 2: denied_events deny projection — short window (the
		// deny detectors only look back 60 min). Partitioned, but at a 2-day
		// retention the monthly partition-drop rarely fires; the batched DELETE
		// keeps it bounded.
		{&models.DeniedEvent{}, "denied_events", denyDays},
	}

	// One table's failure must not skip the tables after it: a permanently
	// failing early table (system_status timing out at the batch floor, say)
	// used to abandon syslog_messages, alerts and incidents for the day — and
	// for every day it kept failing. Errors are collected per table and joined
	// at the end; the caller's lock and timeout handling is unchanged.
	var errs []error
	for _, e := range entries {
		// 0 means KEEP FOREVER, exactly as it does for the syslog windows below.
		// Only the flow summary tables can carry it (every other entry resolves
		// through ret.Days / statusFallback, which are always positive); without
		// this guard a cutoff of "now" deleted the whole summary every night and
		// the summariser spent the next ~15 h rebuilding it.
		if e.days <= 0 {
			continue
		}
		cutoff := time.Now().AddDate(0, 0, -e.days)
		// AUDIT-028: if the table is RANGE-partitioned, drop whole old
		// partitions first (instant, reclaims space); a no-op for plain tables.
		// Drop errors are non-fatal — fall through to the batched DELETE, which
		// also trims the straddling/current partition's rows for exact retention.
		// A lock-timed-out drop returns a floor instead; see andFloor.
		//
		// flow_samples and flow_if_counters are archived: while their stream
		// is enabled the drop and the DELETE take only rows the archive has
		// verified (archiveGate; every other table, and a disabled stream,
		// gets the zero gate and the unchanged statements).
		gate := d.archiveGateFn(e.name)
		floor, _, err := d.dropPartitionsOlderThanGated(e.name, cutoff, gate)
		if err != nil {
			log.Printf("cleanup: drop-old-partitions warning for %s: %v", e.name, err)
		}
		where, args := andFloor("", nil, floor)
		if err := d.batchedDeleteOlderThanGated(e.model, e.name, cutoff, gate, where, args...); err != nil {
			errs = append(errs, fmt.Errorf("failed to cleanup %s: %w", e.name, err))
		}
	}

	// v72 normalized event tables age on `ts` / `day` with their own shapes
	// (partition-drop only, per-class windows); see cleanupNormalizedEventTables.
	errs = append(errs, d.cleanupNormalizedEventTables(ret)...)

	// H4 of the 2026-07-01 audit: flow_detections and flow_agent_drops age on
	// their own time columns (detected_at / window_start), so they can't ride
	// the `timestamp`-keyed entries loop above. flow_detections rows are
	// appended every 5-min detection cycle and only ever got an `acknowledged`
	// flip; flow_agent_drops appends one row per (agent, sampling_rate, window)
	// — the "bounded by the number of monitored agents" assumption in models.go
	// was wrong because windows accumulate. Neither table is partitioned.
	detCutoff := time.Now().AddDate(0, 0, -ret.Days(ret.FlowDetectionDays))
	if err := d.batchedDeleteOlderThanOn(&models.FlowDetection{}, "detected_at", cleanupOrderBy("flow_detections", "detected_at"), detCutoff, ""); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup flow_detections: %w", err))
	}
	dropsCutoff := time.Now().AddDate(0, 0, -ret.Days(ret.AgentDropsDays))
	if err := d.batchedDeleteOlderThanOn(&models.AgentDrops{}, "window_start", cleanupOrderBy("flow_agent_drops", "window_start"), dropsCutoff, ""); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup flow_agent_drops: %w", err))
	}

	// Relay schema v4 (server→collector command channel): TERMINAL
	// probe_commands rows (succeeded/failed/expired) are an audit trail, not
	// live state — keep 30 days, then drop. Live rows (pending/dispatched) are
	// never touched here; ClaimProbeCommands owns the expires_at transition.
	// Ages on updated_at (the terminal-transition time — the table has no
	// `timestamp` column), hence batchedDeleteOlderThanOn.
	cmdCutoff := time.Now().AddDate(0, 0, -30)
	if err := d.batchedDeleteOlderThanOn(&models.ProbeCommand{}, "updated_at", cleanupOrderBy("probe_commands", "updated_at"), cmdCutoff,
		"status IN ('succeeded','failed','expired')"); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup probe_commands: %w", err))
	}
	// v0.11.243: TERMINAL device purge jobs (done/failed/cancelled) are the
	// same kind of audit trail — 30 days on updated_at (the terminal-transition
	// time). Live rows (pending/running/cancelling) are never touched here.
	if err := d.batchedDeleteOlderThanOn(&models.DevicePurgeJob{}, "updated_at", cleanupOrderBy("device_purge_jobs", "updated_at"), cmdCutoff,
		"status IN (?)", []string{DevicePurgeStatusDone, DevicePurgeStatusFailed, DevicePurgeStatusCancelled}); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup device_purge_jobs: %w", err))
	}
	// v86: VPN rollback tombstones only matter while rows they end are still
	// inside the evidence horizon; keep them as long as vpn_status itself, so a
	// tombstone never outlives — or dies before — the rows it describes.
	tombCutoff := time.Now().AddDate(0, 0, -statusFallback(ret.VPNStatusDays, statusDays))
	if err := d.batchedDeleteOlderThanOn(&models.VPNTunnelTombstone{}, "removed_at", cleanupOrderBy("vpn_tunnel_tombstones", "removed_at"), tombCutoff, ""); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup vpn_tunnel_tombstones: %w", err))
	}
	// v86: a VPN inventory nobody has refreshed for the same window belongs
	// to a writer that stopped (a device moved off SSH polling, a collector
	// gone). Its rows are long out of the horizon, so it can end nothing;
	// prune it rather than keep it forever.
	if err := d.batchedDeleteOlderThanOn(&models.VPNInventory{}, "received_at", cleanupOrderBy("vpn_inventories", "received_at"), tombCutoff, ""); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup vpn_inventories: %w", err))
	}
	// v0.11.297: terminal normalize_backfill_jobs rows, the same 30-day trail.
	if err := d.batchedDeleteOlderThanOn(&models.NormalizeBackfillJob{}, "updated_at", cleanupOrderBy("normalize_backfill_jobs", "updated_at"), cmdCutoff,
		"status IN (?)", []string{NormalizeBackfillStatusDone, NormalizeBackfillStatusFailed, NormalizeBackfillStatusCancelled}); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup normalize_backfill_jobs: %w", err))
	}

	// Syslog: one retention window PER SEVERITY.
	//
	// This replaced two hard-coded bands because the volume is overwhelmingly
	// concentrated in one severity — on a real fleet severity 5 (notice) is ~97%
	// of all syslog, and everything else together is under 2 GB per 30 days. Two
	// bands forced a choice between keeping the noise and losing the signal.
	//
	// A window of 0 means KEEP FOREVER and is simply never deleted. With
	// RETENTION_SYSLOG_MONTHS the fallback window is calendar months, not days
	// (SyslogRetentionWindows); every cutoff below is taken from one instant.
	syslogNow := time.Now()
	sevWindows := d.SyslogRetentionWindows(ret)
	// Months mode with a Retention-page window still in force: say so on every
	// daily pass, or the operator who set RETENTION_SYSLOG_MONTHS=1 never learns
	// that an old page setting (say 7 days for severity 5) still decides.
	if over := syslogMonthsOverridden(ret, sevWindows); len(over) > 0 {
		log.Printf("WARNING: cleanup: %s, not RETENTION_SYSLOG_MONTHS=%d (a window set on the Retention page takes precedence; clear it there to follow the months)",
			strings.Join(over, ", "), ret.SyslogMonths)
	}

	// LC-23: partition-drop fast path for syslog_messages, the table that
	// dominates prod DB size. A partition may only be dropped once EVERY
	// severity inside it has expired, so syslogDropCutoff returns !ok — never
	// drop — if any severity is kept forever, else the oldest cutoff.
	// Straddling and newer partitions still rely on the per-severity DELETEs
	// below for exact retention.
	//
	// With syslog archiving enabled, both the drop and the DELETEs take only
	// rows the archive has verified (id <= V; archive_gate.go). The gate is
	// re-read before every leaf and every batch, so an override that ends or
	// is cleared mid-pass stops the ungated deletes at the next batch.
	syslogGate := d.archiveGateFn("syslog_messages")
	var syslogFloor time.Time
	if dropCutoff, ok := syslogDropCutoff(sevWindows[:], syslogNow); ok {
		var err error
		if syslogFloor, _, err = d.dropPartitionsOlderThanGated("syslog_messages", dropCutoff, syslogGate); err != nil {
			log.Printf("cleanup: drop-old-partitions warning for syslog_messages: %v", err)
		}
	}

	// One batched DELETE per DISTINCT window rather than one per severity: when
	// nothing has been uncoupled this collapses to a single statement, no worse
	// than the two-band model it replaces.
	for window, severities := range syslogWindowGroups(sevWindows) {
		cutoff := window.Cutoff(syslogNow)
		where, args := andFloor("severity IN ?", []interface{}{severities}, syslogFloor)
		if err := d.batchedDeleteOlderThanGated(&models.SyslogMessage{}, "syslog_messages", cutoff, syslogGate,
			where, args...); err != nil {
			errs = append(errs, fmt.Errorf("failed to cleanup syslog_message (severities %v, %s): %w",
				severities, window, err))
		}
	}

	// Summaries are pruned on their OWN window, never on the raw per-severity
	// windows. Reusing sevDays here was the bug: aggregation creates a summary
	// from rows already older than sevDays[sev], so the summary was born past its
	// own prune cutoff and the next cleanup destroyed it — which is why
	// syslog_summaries sat empty in production while aggregation appeared to run.
	// See SyslogSummaryRetentionDays.
	//
	// The band is STATIC (syslogSummaryBandFloor..7), not the current aggregation
	// floor, so lowering the floor and later raising it cannot strand summaries at
	// a severity nothing visits any more.
	if summaryDays := d.SyslogSummaryRetentionDays(); summaryDays > 0 {
		summaryCutoff := time.Now().AddDate(0, 0, -summaryDays)
		// One window for the whole band means a partition is expired outright
		// once it is older than it — no per-severity keep-forever to guard.
		summaryFloor, _, err := d.dropPartitionsOlderThan("syslog_summaries", summaryCutoff)
		if err != nil {
			log.Printf("cleanup: drop-old-partitions warning for syslog_summaries: %v", err)
		}
		for sev := syslogSummaryBandFloor; sev < SyslogSeverityCount; sev++ {
			where, args := andFloor("severity = ?", []interface{}{sev}, summaryFloor)
			if err := d.batchedDeleteOlderThanWhere(&models.SyslogSummary{}, "syslog_summaries", summaryCutoff,
				where, args...); err != nil {
				errs = append(errs, fmt.Errorf("failed to cleanup syslog_summary (severity %d): %w", sev, err))
			}
		}
	}

	// Alerts: AUDIT-031
	//
	// Two separate cleanup windows, both of which used to be a
	// single query that ignored unacked alerts entirely:
	//
	//   1. AcKed alerts: deleted after `alertDays` (default 30,
	//      from `RETENTION_ALERT_DAYS`). The pre-fix behavior.
	//
	//   2. UnACKed alerts: deleted after `unackDays` (default
	//      90, from `RETENTION_UNACK_ALERT_DAYS`). Pre-fix
	//      these were left in the table forever — a critical
	//      device that paged off-hours and went unacked would
	//      accumulate alert rows indefinitely. The auto-delete
	//      fires a warning log so the operator can reconstruct
	//      the "stale unack" event from the logs (and so the
	//      table growth stops being unbounded).
	//
	// The 90-day default is intentionally longer than the
	// 30-day acked default: an operator who is on vacation
	// shouldn't come back to find that an unacked alert from
	// their first week off has been auto-archived. After 90
	// days, though, the alert is unlikely to be actionable
	// (the device has either recovered, been replaced, or the
	// condition has escalated to a separate alert that has
	// itself been handled).
	alertCutoff := time.Now().AddDate(0, 0, -alertDays)
	// AUDIT D3: batch the acked-alert delete (was a single unbounded DELETE).
	// `alerts` is in the aggressive-autovacuum high-write list, so on a flapping
	// fleet a single DELETE takes one long row-lock; route it through the same
	// 10k-row batched loop (lock_timeout=5s + inter-batch sleep) every other
	// time-series table uses.
	if err := d.batchedDeleteOlderThanWhere(&models.Alert{}, "alerts", alertCutoff, "acknowledged = ?", true); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup acked alerts: %w", err))
	}
	unackCutoff := time.Now().AddDate(0, 0, -ret.Days(ret.UnackAlertDays))
	if unackCutoff.After(alertCutoff) {
		// Defensive: the unack window should always be at
		// least as long as the acked window, otherwise we'd
		// auto-archive unacked alerts before acked ones
		// (which would be a backwards default). When the
		// unack window is shorter, we pin it to the acked
		// window (deleting more, not less). The semantics:
		// "unack window >= ack window, always".
		unackCutoff = alertCutoff
	}
	// AUDIT D3: previously this loaded EVERY stale unacked row into memory just to
	// log it, then issued one unbounded DELETE. Keep the AUDIT-031 archive trace
	// but bound it — log a count plus a small sample — then delete in batches.
	var staleCount int64
	if err := d.db.Model(&models.Alert{}).Where("acknowledged = false AND timestamp < ?", unackCutoff).Count(&staleCount).Error; err != nil {
		errs = append(errs, fmt.Errorf("failed to count stale unack alerts: %w", err))
		staleCount = 0 // the delete below is skipped, as before
	}
	if staleCount > 0 {
		var sample []models.Alert
		if err := d.db.Where("acknowledged = false AND timestamp < ?", unackCutoff).
			Order("timestamp ASC").Limit(20).Find(&sample).Error; err != nil {
			errs = append(errs, fmt.Errorf("failed to sample stale unack alerts: %w", err))
			sample = nil // the trace is lost; the delete still runs
		}
		for _, a := range sample {
			log.Printf("WARNING: AUDIT-031 auto-archiving stale unacked alert ID=%d device_id=%d severity=%s message=%q timestamp=%s (older than %d days; an operator should have acked this)",
				a.ID, a.DeviceID, a.Severity, a.Message, a.Timestamp.Format(time.RFC3339), ret.Days(ret.UnackAlertDays))
		}
		if staleCount > int64(len(sample)) {
			log.Printf("WARNING: AUDIT-031 auto-archiving %d more stale unacked alerts (older than %d days; sample of %d logged above)",
				staleCount-int64(len(sample)), ret.Days(ret.UnackAlertDays), len(sample))
		}
		if err := d.batchedDeleteOlderThanWhere(&models.Alert{}, "alerts", unackCutoff, "acknowledged = ?", false); err != nil {
			errs = append(errs, fmt.Errorf("failed to cleanup stale unack alerts: %w", err))
		}
	}

	// Incidents: LC-22 (2026-07-04 audit). The T2 incidents table (migration
	// v27) shipped with no retention — one row per device outage accumulated
	// forever on flapping networks, long after the alerts attached to it were
	// aged out above. RESOLVED incidents older than the window are deleted
	// (aging on resolved_at, the moment the record became history); OPEN
	// incidents are never touched — they are live state, closed only by device
	// recovery or a device delete (LC-21). Plain DELETE like the alerts above:
	// the table is small (one row per outage, not per poll).
	incidentCutoff := time.Now().AddDate(0, 0, -ret.Days(ret.IncidentDays))
	if err := d.db.Where("resolved_at IS NOT NULL AND resolved_at < ?", incidentCutoff).
		Delete(&models.Incident{}).Error; err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup resolved incidents: %w", err))
	}

	// v0.11.93: expired TEMPORARY event rules. A "suppress this source for 24h"
	// rule (the unified replacement for Silence-Source) self-lifts once its window
	// elapses; expiry is enforced at match time, so this is just housekeeping to
	// keep the table tidy. Non-fatal: a prune failure shouldn't fail cleanup.
	if err := d.PruneExpiredEventRules(); err != nil {
		log.Printf("cleanup: prune expired event rules warning: %v", err)
	}

	return errors.Join(errs...)
}

// cleanupNormalizedEventTables is the retention pass over the v72 tables
// (Phase 1, S-3; docs/DATA-RETENTION.md):
//
//   - net_events: PARTITION DROP ONLY. The table is the traffic class of syslog
//     re-typed — the volume that made syslog_messages' batched DELETE a
//     multi-hour job — and its leaves are one day wide, so retention is exact
//     to the day without a single row DELETE: every leaf whose range ends at
//     or before the cutoff is dropped. The one exception is the DEFAULT
//     partition, which only ever holds strays (a clock-skewed collector, a
//     replay older than the lookback) and is trimmed with a plain bounded
//     DELETE so even those cannot accumulate.
//   - sec_events: per CLASS. config_change rows are kept forever by default
//     (RETENTION_SEC_CONFIG_CHANGE_DAYS=0, operator decision: in-table, not a
//     separate table), the other classes follow RETENTION_SEC_EVENT_DAYS. A
//     monthly leaf is dropped only once BOTH windows have passed it (never
//     while config_change is kept forever); the straddling tail and the
//     keep-forever case are batched DELETEs with a class predicate — the
//     table is under 1% of the event volume, so that is cheap.
//   - net_event_rollups: a plain table, batched DELETE on `day`.
func (d *Database) cleanupNormalizedEventTables(ret config.RetentionConfig) []error {
	var errs []error
	now := time.Now()

	netCutoff := now.AddDate(0, 0, -ret.NetEventWindow())
	_, partitioned, err := d.dropPartitionsOlderThan("net_events", netCutoff)
	if err != nil {
		log.Printf("cleanup: drop-old-partitions warning for net_events: %v", err)
	}
	if d.dialect.IsPostgres() && !partitioned {
		// Partition drop is the ONLY retention this table has: a plain
		// net_events grows without bound (and would need the batched DELETE
		// this design deliberately avoids). v72 converts an empty plain table
		// on the next migration pass; a populated one needs
		// docs/partition-migration.md.
		log.Printf("WARNING: cleanup: net_events is not a partitioned parent on this deployment; no retention applies to it until it is converted (docs/partition-migration.md)")
	}
	if err := d.trimDefaultPartitionRows("net_events", "ts", netCutoff); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup net_events_default: %w", err))
	}

	secDays := ret.Days(ret.SecEventDays)
	secCutoff := now.AddDate(0, 0, -secDays)
	var secFloor time.Time
	if cfgDays := ret.SecConfigChangeDays; cfgDays > 0 {
		// Both classes expire: a leaf older than the LONGER window holds
		// nothing anyone keeps.
		dropDays := secDays
		if cfgDays > dropDays {
			dropDays = cfgDays
		}
		var err error
		if secFloor, _, err = d.dropPartitionsOlderThan("sec_events", now.AddDate(0, 0, -dropDays)); err != nil {
			log.Printf("cleanup: drop-old-partitions warning for sec_events: %v", err)
		}
		where, args := andFloorOn("ts", "class = ?", []interface{}{int16(normalize.ClassConfigChange)}, secFloor)
		if err := d.batchedDeleteOlderThanOn(&models.SecEvent{}, "ts", cleanupOrderBy("sec_events", "ts"),
			now.AddDate(0, 0, -cfgDays), where, args...); err != nil {
			errs = append(errs, fmt.Errorf("failed to cleanup sec_events (config_change, %dd): %w", cfgDays, err))
		}
	}
	where, args := andFloorOn("ts", "class <> ?", []interface{}{int16(normalize.ClassConfigChange)}, secFloor)
	if err := d.batchedDeleteOlderThanOn(&models.SecEvent{}, "ts", cleanupOrderBy("sec_events", "ts"),
		secCutoff, where, args...); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup sec_events (%dd): %w", secDays, err))
	}

	rollupCutoff := now.AddDate(0, 0, -ret.Days(ret.NetEventRollupDays))
	if err := d.batchedDeleteOlderThanOn(&models.NetEventRollup{}, "day", cleanupOrderBy("net_event_rollups", "day"),
		rollupCutoff, ""); err != nil {
		errs = append(errs, fmt.Errorf("failed to cleanup net_event_rollups: %w", err))
	}
	return errs
}

// trimDefaultPartitionRows deletes rows older than cutoff from a partitioned
// table's DEFAULT child, for the tables whose retention is otherwise
// partition-drop only. The default child normally holds only strays, but a
// poller down for longer than the leaf lead, or ingest before the first
// EnsurePartitions, can leave whole days there — so this goes through the
// purge's batched loop (batchedDeleteWhere: 5 s lock_timeout, 120 s
// statement_timeout, 57014 halves the batch, 55P03 retries) rather than one
// unbounded DELETE. A no-op on SQLite and when the child does not exist (a
// plain, unconverted table).
func (d *Database) trimDefaultPartitionRows(table, column string, cutoff time.Time) error {
	if !d.dialect.IsPostgres() {
		return nil
	}
	child := table + "_default"
	var exists bool
	if err := d.db.Raw(`SELECT to_regclass(?) IS NOT NULL`, child).Scan(&exists).Error; err != nil {
		return fmt.Errorf("probe %s: %w", child, err)
	}
	if !exists {
		return nil
	}
	var trimmed int64
	err := d.batchedDeleteWhere(context.Background(), child, column+" < ?", column, cleanupDeleteBatchSize,
		[]interface{}{cutoff}, func(rows int64) { trimmed += rows })
	if trimmed > 0 {
		log.Printf("cleanup: trimmed %d stray row(s) older than %s from %s", trimmed, cutoff.Format("2006-01-02"), child)
	}
	return err
}

// auditDeviceVendors logs the fleet's vendor distribution at startup. For
// each distinct vendor value, it cross-references configdiff.HasRichNormalizer
// — any vendor with config revisions but no rich normalizer is flagged in the
// log as a likely source of false CONFIG_CHANGE alerts. Audit only: nothing is
// mutated. The one-time empty-vendor → "fortigate" backfill that used to run
// here is migration v71 (migrateVendorBackfillFinal); since then an empty or
// unknown vendor means "generic" everywhere (handlers.deviceVendor).
func (d *Database) auditDeviceVendors() {
	// Step 1: count active devices per vendor.
	type vendorCount struct {
		Vendor string
		N      int64
	}
	var counts []vendorCount
	if err := d.db.Model(&models.Device{}).Scopes(ActiveDevices).
		Select("vendor as vendor, COUNT(*) as n").
		Group("vendor").
		Find(&counts).Error; err != nil {
		log.Printf("vendor audit: %v", err)
		return
	}
	if len(counts) == 0 {
		return
	}

	// Step 2: log distribution + warn on missing rich normalizer.
	// A device with no rich normalizer will hash by byte equality, which makes
	// random-IV ENC ciphertext look like a real change every backup. That's
	// the false-alert root cause we already fixed for fortigate.
	sort.Slice(counts, func(i, j int) bool { return counts[i].N > counts[j].N })
	var unsupported []string
	for _, c := range counts {
		marker := "rich"
		if !configdiff.HasRichNormalizer(c.Vendor) {
			marker = "IDENTITY (false-alert risk on config-backup diffs)"
			unsupported = append(unsupported, fmt.Sprintf("%s=%d", c.Vendor, c.N))
		}
		log.Printf("vendor audit: vendor=%q devices=%d normalizer=%s", c.Vendor, c.N, marker)
	}
	if len(unsupported) > 0 {
		log.Printf("vendor audit: WARNING — %d vendor(s) lack rich normalization in internal/configdiff (%s). Config-backup diffs for these devices will hash by byte equality and may false-alert on encrypted-field drift. Consider switching the device's vendor to a supported value, or extending configdiff with a normalizer for the missing vendor.",
			len(unsupported), strings.Join(unsupported, ", "))
	}
}

// backfillNormalizedChecksums recomputes DeviceConfigRevision.NormalizedChecksum
// for any row whose stored value disagrees with what the CURRENT vendor
// normalizer produces, and rewrites it in place.
//
// WHY: adding or tightening a vendor normalizer changes the normalized form, so
// the next backup would hash differently from the stored prior and fire exactly
// one phantom CONFIG_CHANGE per device on upgrade. Recomputing the stored history
// removes that, and makes the WHOLE revision history diff-consistent rather than
// just the newest row.
//
// Idempotent: a second run finds nothing to do, so this is safe to leave in
// permanently as a normalizer-version-drift repair.
//
// MUST stay inside the startup advisory-lock-gated block (see database.go) so
// exactly one of api/poller/trap runs it. A collector delivery racing the
// backfill can still fire one residual phantom alert; that is a one-off on
// upgrade, not a steady state.
//
// Consequence to accept: two historically-distinct revisions may now normalize
// identically. They stay as separate rows — no retroactive merge — and the diff
// UI's existing "no real configuration changes" banner reports it correctly when
// the two are compared.
func (d *Database) backfillNormalizedChecksums() {
	type row struct {
		ID         uint
		ConfigText string
		Vendor     string
		Stored     string
	}
	var rows []row
	if err := d.Gorm().Raw(`
		SELECT r.id AS id, r.config_text AS config_text,
		       COALESCE(dev.vendor, '') AS vendor,
		       COALESCE(r.normalized_checksum, '') AS stored
		FROM device_config_revisions r
		JOIN devices dev ON dev.id = r.device_id
		WHERE r.config_text IS NOT NULL AND r.config_text <> ''`).Scan(&rows).Error; err != nil {
		log.Printf("normalized-checksum backfill: query failed: %v", err)
		return
	}

	fixed := 0
	for _, r := range rows {
		want := configdiff.HashNormalized(r.Vendor, []byte(r.ConfigText))
		if want == r.Stored {
			continue
		}
		if err := d.Gorm().Exec(
			`UPDATE device_config_revisions SET normalized_checksum = ? WHERE id = ?`,
			want, r.ID).Error; err != nil {
			log.Printf("normalized-checksum backfill: update failed for revision %d: %v", r.ID, err)
			continue
		}
		fixed++
	}
	if fixed > 0 {
		log.Printf("normalized-checksum backfill: recomputed %d of %d config revisions after a normalizer change (prevents one phantom CONFIG_CHANGE per affected device)", fixed, len(rows))
	}
}
