// Package database is the persistence layer: a thin wrapper over GORM that
// owns the DB connection, schema migration, and all model CRUD/query methods.
// AUDIT-072 split the original 4,800-line database.go into cohesive per-domain
// files (devices.go, alerts.go, flows.go, …); this file keeps the core
// lifecycle — connection setup, advisory locks, and Close.
package database

import (
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"firewall-mon/internal/config"
	"firewall-mon/internal/models"

	"github.com/jackc/pgx/v5/pgxpool"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type Database struct {
	db      *gorm.DB
	encKeys keyChain
	// keylessPassthrough lets EncryptField store plaintext when no key is
	// configured. ONLY the SQLite test harness (NewDatabaseForTesting) sets
	// it; any other keyless Database refuses to store secrets (D-12).
	keylessPassthrough bool
	dialect            Dialect
	trapBatch          *BatchInserter[models.TrapEvent]
	pingBatch          *BatchInserter[models.PingResult]
	// pgxPool is the dedicated *pgxpool.Pool used for high-throughput bulk
	// inserts via the COPY protocol (SaveFlowSamples on the hot path). It is
	// nil on the SQLite test backend (NewDatabaseForTesting) and on any
	// Postgres connection that failed to initialize the pool — both
	// fall back to GORM's per-row Create. PostgreSQL production connects
	// always set this.
	pgxPool *pgxpool.Pool

	// ingest is the syslog ingest meter (syslog_ingest.go). A POINTER on
	// purpose: WithContext shallow-copies the struct for every browser request,
	// so a by-value mutex would fail go vet's copylocks and every copy would
	// carry its own counts. nil-receiver-safe (a Database{} literal is a no-op).
	ingest *syslogIngestMeter

	// connSkips records auto-connection upserts refused for a retired or
	// missing endpoint (connection_guard.go). A pointer for the same reason.
	connSkips *autoConnSkipLog

	// nocDetCache reuses the NOC feed's detection lists between hub ticks
	// (noc_feed.go). A pointer for the same reason.
	nocDetCache *nocDetCache

	// M8 encryption key-check verdict, set once by VerifyEncryptionKey at
	// startup and read by EncryptionVerified (health/readiness, daemon
	// fail-fast). encKeyBroken=true means the configured key chain provably
	// cannot decrypt this database's {enc} secrets. Zero value (test harness,
	// check not run) reports verified.
	encKeyBroken bool
	encKeyDetail string

	// netEventRetentionDays is RETENTION_NET_EVENT_DAYS as resolved by Connect
	// (RetentionConfig.NetEventWindow), read by partitionLookbackDays so the
	// daily net_events leaves reach exactly as far back as retention does. 0
	// (the SQLite harness) falls back to defaultNetEventLookbackDays.
	netEventRetentionDays int
	// secEventRetentionDays / secConfigChangeRetentDays are
	// RETENTION_SEC_EVENT_DAYS (resolved) and RETENTION_SEC_CONFIG_CHANGE_DAYS
	// (0 = forever): the sec_events floors of a backfill over restored
	// history. 0 / 0 in tests = no floor.
	secEventRetentionDays     int
	secConfigChangeRetentDays int

	// statementTimeout is DB_STATEMENT_TIMEOUT as Connect applied it to both
	// pools (0: not set by the DSN, the server default applies). The archive's
	// settle window is derived from it.
	statementTimeout time.Duration

	// archiveGateCfg is which archive streams the environment enables, as
	// Connect read them (ARCHIVE_SYSLOG_ENABLED / ARCHIVE_FLOWS_ENABLED): the
	// default the admin settings override (archiveGateConfig). An enabled
	// stream's raw deletes wait for the archive (archive_gate.go). The zero
	// value gates nothing.
	archiveGateCfg ArchiveGateConfig
	// archiveHold: disabled streams whose "disabled" interval could not be
	// recorded at the poller start; their deletes stay gated (archive_gate.go).
	archiveHold *archiveHoldState
	// archiveGateCache: the stream switches resolved with the admin settings
	// (archiveGateConfig), shared by every WithContext copy.
	archiveGateCache *archiveGateCacheState

	// provisionedPairsLoader overrides GetProvisionedTunnelPairs for the VPN
	// readers' dial-up step (attachDialupInstanceState), so a test can count
	// or fail the lookup. Nil in production: the call then goes to the
	// receiver's own GetProvisionedTunnelPairs, resolved at CALL time so a
	// WithContext copy queries on its request context, never a pre-bound one.
	provisionedPairsLoader func() (map[string]ProvisionedTunnelPair, error)
}

func (d *Database) Gorm() *gorm.DB {
	return d.db
}

// WithContext returns a shallow copy of the Database whose underlying *gorm.DB
// is bound to ctx, so every query/transaction run through the returned handle
// is cancelled when ctx is (AUDIT-032/079). Browser-facing handlers call
// `db := h.db.WithContext(c.Request.Context())` once at the top, then use `db`
// — a client disconnect then cancels the in-flight query and frees the pooled
// connection instead of leaving it checked out (the dashboard-polling
// pool-exhaustion outage). gorm's WithContext yields a reusable session, so the
// single copy safely serves many queries and transactions in one request.
//
// The copy shares the encryption keychain, dialect, and the async batchers (by
// pointer) — the batchers' flush closures captured the original *Database, so
// batched writes always run on the durable background context regardless of any
// per-request copy. Daemons (poller/trap) and probe-ingestion handlers keep
// using the root Database so their writes are never cancelled by a client.
func (d *Database) WithContext(ctx context.Context) *Database {
	cp := *d
	cp.db = d.db.WithContext(ctx)
	return &cp
}

func (d *Database) IsPostgres() bool {
	return d.dialect.IsPostgres()
}

// pgQuote quotes a value for use in a PostgreSQL key=value DSN.
// Wraps in single quotes and escapes embedded single quotes and backslashes.
func pgQuote(s string) string {
	// An empty value must be quoted: a bare `password=` mid-DSN makes the
	// keyword-value parser consume the NEXT `key=value` token as the password
	// and silently drop that key.
	if s == "" {
		return "''"
	}
	if !strings.ContainsAny(s, " '\\") {
		return s
	}
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return "'" + s + "'"
}

// Connect opens the database, configures the connection pool and encryption
// keychain, and wires the async batchers — but does NOT run migrations or the
// startup setup. The `migrate` / `migrate-status` subcommands use this to get a
// live handle without starting a server or auto-applying anything beyond what
// they explicitly invoke. NewDatabase is the normal daemon entry point.
func Connect(cfg *config.Config) (*Database, error) {
	var db *gorm.DB
	var dial Dialect
	var err error

	gormCfg := &gorm.Config{
		// AUDIT-149: pre-fix this was `logger.Silent`, which
		// swallowed every GORM-internal log (slow-query
		// warnings, transaction lifecycle, errors that GORM
		// recovered from). The audit's concern was twofold:
		//   1. Production deployments had no visibility into
		//      slow queries (no `>200ms` warnings, no query
		//      plan logs).
		//   2. Errors that GORM catches and recovers from
		//      (e.g. transient connection drops) were
		//      completely invisible.
		//
		// The fix: `logger.Warn` is the right minimum-noise
		// setting. It logs slow queries, errors, and
		// migration warnings, but NOT every successful
		// statement (which would flood the log). Operators
		// who want more visibility can switch to `logger.Info`
		// (every statement) via the `DB_LOG_LEVEL` env var.
		// The level-to-mode mapping is a small helper in
		// `internal/database/logging.go` (kept in this package
		// so it's testable).
		Logger: logger.Default.LogMode(dbLogLevelFromEnv()),
	}

	// AUDIT D4: pin the session time zone to UTC on every pooled connection.
	// Chart bucketing runs date_trunc/to_char server-side and parseBucketToMillis
	// (charts.go) parses the zone-less result AS UTC; without this the x-axis
	// silently shifts by the server's local offset if the PG session TZ isn't UTC.
	dsn := fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s TimeZone=UTC",
		cfg.Database.Host, cfg.Database.Port,
		pgQuote(cfg.Database.User), pgQuote(cfg.Database.Password),
		pgQuote(cfg.Database.Name), cfg.Database.SSLMode)
	// AUDIT-037: enforce a per-connection statement timeout
	// server-side. The timeout is set via the connection
	// string's `options=-c statement_timeout=...` so it
	// applies to every connection the pool opens (not just
	// the first one). The server-side enforcement survives
	// application code that forgets to set a
	// `context.WithTimeout` — AUDIT-032's
	// `WithContext(c.Request.Context())` rollout covers the
	// in-application side; this is the belt-and-suspenders
	// backstop. 0 disables the timeout (not recommended for
	// production; useful for migrations that need to run
	// large DDL).
	if cfg.Database.StatementTimeout > 0 {
		dsn = fmt.Sprintf("%s options='-c statement_timeout=%dms'",
			dsn, cfg.Database.StatementTimeout.Milliseconds())
	}
	db, err = gorm.Open(postgres.Open(dsn), gormCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to PostgreSQL: %w", err)
	}
	sqlDB, dbErr := db.DB()
	if dbErr != nil {
		return nil, fmt.Errorf("failed to get underlying sql.DB: %w", dbErr)
	}
	// AUDIT-036: per-process pool size. cfg.Database.MaxOpenConns is set by the
	// daemon's main (15 api / 10 poller / 5 trap), overridable via
	// DB_MAX_OPEN_CONNS; 0 falls back to the legacy 25. Idle is capped at the
	// open limit (never larger) and at 10.
	maxOpen := cfg.Database.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 25
	}
	maxIdle := maxOpen
	if maxIdle > 10 {
		maxIdle = 10
	}
	sqlDB.SetMaxOpenConns(maxOpen)
	sqlDB.SetMaxIdleConns(maxIdle)
	sqlDB.SetConnMaxLifetime(5 * time.Minute)
	sqlDB.SetConnMaxIdleTime(1 * time.Minute)
	log.Printf("Database: pool max_open=%d max_idle=%d", maxOpen, maxIdle)
	dial = postgresDialect{}
	log.Printf("Database: connected to PostgreSQL at %s:%d/%s", cfg.Database.Host, cfg.Database.Port, cfg.Database.Name)

	// The configured secret; both key derivations (legacy sha256 for {enc},
	// HKDF for {enc2} — crypto.go) are made from it by newKeyChain.
	var encSecret string
	if cfg.Server.EncryptionKey != "" {
		encSecret = cfg.Server.EncryptionKey
	} else if cfg.Server.JWTSecretKey != "" {
		log.Println("WARNING: ENCRYPTION_KEY not set — falling back to JWT secret for database encryption. To use a separate key, set ENCRYPTION_KEY to the SAME value as JWT_SECRET_KEY first, then rotate it.")
		encSecret = cfg.Server.JWTSecretKey
	}

	// AUDIT-009: load any legacy keys for decrypt-only fallback. Comma-
	// separated list in ENCRYPTION_KEY_HISTORY env, ordered newest-historical
	// first. Encrypt always uses the current key; decrypt tries current
	// first then each legacy key, for both the {enc} and {enc2} formats.
	// Operators rotate by:
	//   1. Set new value of ENCRYPTION_KEY.
	//   2. Move the previous ENCRYPTION_KEY value into ENCRYPTION_KEY_HISTORY.
	//   3. Restart — new writes use the new key, old reads fall through.
	//   4. (Optional) run a re-encryption migration to re-save every
	//      encrypted row under the new key, then drop the entry from
	//      ENCRYPTION_KEY_HISTORY.
	var history []string
	if h := os.Getenv("ENCRYPTION_KEY_HISTORY"); h != "" {
		for _, k := range strings.Split(h, ",") {
			if k = strings.TrimSpace(k); k != "" {
				history = append(history, k)
			}
		}
		if len(history) > 0 {
			log.Printf("Loaded %d legacy decryption key(s) from ENCRYPTION_KEY_HISTORY", len(history))
		}
	}

	d := &Database{db: db, encKeys: newKeyChain(encSecret, history), dialect: dial, archiveHold: &archiveHoldState{}, archiveGateCache: &archiveGateCacheState{},
		// The daily net_events leaves are created as far back as retention
		// reaches (partitionLookbackDays), so EnsurePartitions needs the window
		// CleanupOldData will use — recorded here once, from the same config.
		netEventRetentionDays: cfg.Retention.NetEventWindow(),
		// sec_events retention by class, as CleanupOldData applies it: the
		// floor a restored row's sec_events row must not fall below.
		secEventRetentionDays:     cfg.Retention.Days(cfg.Retention.SecEventDays),
		secConfigChangeRetentDays: cfg.Retention.SecConfigChangeDays,
		statementTimeout:          cfg.Database.StatementTimeout,
		archiveGateCfg:            ArchiveGateConfig{Syslog: cfg.Archive.SyslogEnabled, Flows: cfg.Archive.FlowsEnabled}}

	// Initialize the pgx pool alongside GORM. pgxpool gives us direct access
	// to the Postgres COPY protocol for bulk inserts (SaveFlowSamples on the
	// sFlow hot path). GORM's own postgres driver uses lib/pq under the hood
	// and doesn't expose CopyFrom, so we maintain a separate pool with the
	// same connection settings. Pool sizing tracks the GORM pool: MaxOpenConns
	// (default 25) with a small floor of 2 so even a 1-conn GORM pool gets
	// parallel COPY capacity.
	if pgxPool, pgxErr := openPGXPool(cfg, maxOpen); pgxErr != nil {
		log.Printf("WARNING: failed to open pgxpool for COPY inserts (%v); SaveFlowSamples will fall back to GORM batch insert (~2x slower on hot path, measured — see docs/OPERATIONS.md)", pgxErr)
	} else {
		d.pgxPool = pgxPool
		log.Printf("Database: pgxpool opened for bulk COPY inserts")
	}

	// Initialize batch inserters
	d.trapBatch = NewBatchInserter[models.TrapEvent](100, 5*time.Second, func(items []models.TrapEvent) error {
		return d.db.Create(&items).Error
	})
	d.pingBatch = NewBatchInserter[models.PingResult](100, 5*time.Second, func(items []models.PingResult) error {
		return d.db.Create(&items).Error
	})
	d.ingest = newSyslogIngestMeter(time.Now)
	d.connSkips = newAutoConnSkipLog()
	d.nocDetCache = newNOCDetCache()

	return d, nil
}

// openPGXPool opens a dedicated *pgxpool.Pool alongside the GORM connection
// for use by SaveFlowSamples' COPY-protocol bulk insert (the audit's
// sFlow-bulk-insert-pgx-copyfrom requirement). The DSN mirrors the GORM one
// (host/port/user/password/dbname/sslmode/statement_timeout). Pool sizing
// tracks the GORM pool's MaxOpenConns with a floor of 2 so even a 1-conn
// GORM pool gets parallel COPY capacity.
//
// Returns an error (and a nil pool) if the connection fails — the caller
// logs a warning and falls back to GORM Create. A failed pgx pool must
// never prevent the GORM connection from succeeding; the GORM path is the
// historical baseline and the pgx path is a performance optimization.
func openPGXPool(cfg *config.Config, maxOpen int) (*pgxpool.Pool, error) {
	pgxCfg, err := pgxpool.ParseConfig(buildPGXDSN(cfg))
	if err != nil {
		return nil, fmt.Errorf("pgxpool parse dsn: %w", err)
	}
	// AUDIT-037: per-connection statement timeout, matching GORM. pgx's
	// config field is in milliseconds.
	if cfg.Database.StatementTimeout > 0 {
		pgxCfg.ConnConfig.RuntimeParams["statement_timeout"] = fmt.Sprintf("%d", cfg.Database.StatementTimeout.Milliseconds())
	}
	// Pool sizing: match the GORM pool. Floor of 2 so even a 1-conn GORM
	// pool (test lane) gets parallel COPY capacity. Cap at 25 to match the
	// legacy default.
	if maxOpen < 2 {
		maxOpen = 2
	}
	if maxOpen > 25 {
		maxOpen = 25
	}
	pgxCfg.MaxConns = int32(maxOpen)
	pgxCfg.MinConns = 1
	pgxCfg.MaxConnLifetime = 5 * time.Minute
	pgxCfg.MaxConnIdleTime = 1 * time.Minute

	pool, err := pgxpool.NewWithConfig(context.Background(), pgxCfg)
	if err != nil {
		return nil, fmt.Errorf("pgxpool.NewWithConfig: %w", err)
	}
	// Verify the pool with a Ping. A connection that opens but can't
	// authenticate is worse than no pool at all (silent fallback to slow path).
	pingCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pgxpool.Ping: %w", err)
	}
	return pool, nil
}

// buildPGXDSN assembles a libpq key=value DSN from the cfg fields — the SAME
// form (and the same pgQuote escaping) the GORM connection in Connect() uses,
// so an address that works for GORM always works for pgx. The previous
// postgres:// URL form broke on unix-socket hosts: the single-container prod
// deployment sets DB_HOST=/var/run/postgresql, which the URL parser mangled
// into database "run/postgresql:5432/firewall_mon" — the pool failed its ping
// and SaveFlowSamples silently ran on the ~2x slower GORM fallback since the
// pool was introduced.
func buildPGXDSN(cfg *config.Config) string {
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		cfg.Database.Host, cfg.Database.Port,
		pgQuote(cfg.Database.User), pgQuote(cfg.Database.Password),
		pgQuote(cfg.Database.Name), cfg.Database.SSLMode)
}

// NewDatabase connects, applies any pending migrations (AUDIT-044 versioned
// runner — leader-gated, idempotent baseline), then runs the idempotent
// post-migration startup setup. This is the entry point for the long-running
// daemons (api/poller/trap); they keep auto-applying migrations on startup so a
// forgotten explicit `migrate` step still self-heals.
func NewDatabase(cfg *config.Config) (*Database, error) {
	d, err := Connect(cfg)
	if err != nil {
		return nil, err
	}

	if err := d.RunMigrations(); err != nil {
		return nil, fmt.Errorf("failed to migrate database: %w", err)
	}

	// M8: verify the configured ENCRYPTION_KEY can still decrypt this
	// database's secrets, and cache the verdict (EncryptionVerified). Run in
	// EVERY process — before the startup-setup lock below, which only one wins
	// — because each binary reads secrets and must know the key is good. This
	// only logs/records; poller & trap-receiver fail-fast on the verdict, the
	// API surfaces it on /health. The canary write (first run) is idempotent.
	if err := d.VerifyEncryptionKey(); err != nil {
		log.Printf("Encryption key verification: %v", err)
	}

	// The chatty post-migration setup steps (partitions, autovacuum, legacy
	// duplicate collapse, default policy, vendor audit, secret encryption)
	// are all idempotent. The container runs 3 processes that each call
	// NewDatabase — without serialization, all three race to do the same
	// work and produce 2-3× duplicate log lines for every step. A Postgres
	// session-scoped advisory lock lets exactly ONE process do the work
	// (and log it); the other two skip silently with a single explanatory
	// line. AutoMigrate above is left running unconditionally because
	// (a) GORM's silent logger keeps it noiseless on no-op runs and
	// (b) schema must exist before any process queries, regardless of
	// which one wins the lock race.
	if !d.tryAcquireStartupLock() {
		log.Println("Startup setup: another process holds the migration lock; skipping partition/autovacuum/vendor-audit (work is idempotent and being done by a sibling process).")
		return d, nil
	}

	// Ensure PostgreSQL partitions exist for high-volume tables
	if err := d.EnsurePartitions(); err != nil {
		log.Printf("Partition setup warning: %v", err)
	}

	// Configure aggressive autovacuum for high-volume tables
	if err := d.ConfigureAutovacuum(); err != nil {
		log.Printf("Autovacuum config warning: %v", err)
	}

	// One-time migration: collapse legacy IV-drift duplicate revisions left
	// over from v0.10.187 → v0.10.197 (always-store era). Idempotent — safe
	// to run on every startup but does real work only when duplicates exist.
	if deleted, err := d.CollapseLegacyConfigRevisionDuplicates(); err != nil {
		log.Printf("Legacy config-revision collapse warning: %v", err)
	} else if deleted > 0 {
		log.Printf("Legacy config-revision collapse: removed %d duplicate revisions", deleted)
	}

	// Ensure a default alert policy exists
	d.EnsureDefaultPolicy()

	// Ensure the Default event rule profile exists (v48) BEFORE the rule
	// seeder so seeds get stamped with its ID (migration v48 also creates it
	// on upgrades; this covers fresh installs and is idempotent).
	d.EnsureDefaultEventProfile()

	// Seed the default event rules once (v35): the legacy syslog sev0-2 behavior
	// now ships as rules, so this must run before syslog ingestion serves.
	d.EnsureDefaultRules()

	// Audit the fleet's vendor distribution (read-only since 0.11.290; the
	// empty-vendor backfill is migration v71 and an empty vendor is generic).
	// Any device whose vendor lacks a rich normalizer in internal/configdiff
	// will silently false-alert on every config backup, because byte-equality
	// hashing makes random-IV ENC ciphertext look like a real change. The
	// audit log makes that visible without mutating the data.
	d.auditDeviceVendors()

	// Repair stored normalized checksums after a normalizer change, so adding or
	// tightening one does not fire a phantom CONFIG_CHANGE per device on the
	// first backup after upgrade. Idempotent, and gated by the same startup lock
	// acquired above so exactly one process does the work.
	d.backfillNormalizedChecksums()

	// Encrypt any existing plaintext SNMP credentials
	d.migrateEncryptSecrets()

	return d, nil
}

// startupMigrationLockKey identifies the post-migration startup-setup
// advisory lock. Any stable int64 works — the only constraint is that all
// three processes (API, poller, trap-receiver) target the same key. Value
// is the ASCII bytes of "FWMNSTUP" packed into a uint64 so it's visible if
// it ever shows up in pg_locks.
const startupMigrationLockKey int64 = 0x46574d4e53545550

// tryAcquireStartupLock attempts a non-blocking Postgres advisory lock that
// serializes the chatty post-migration startup steps across processes that
// share a database. The lock is intentionally NOT released here — it's
// session-scoped, so Postgres drops it when the connection closes (at the
// 5-minute SetConnMaxLifetime boundary or at process exit, whichever comes
// first). By the time the lock is released, every sibling process has
// already passed the startup-setup branch and won't re-attempt.
//
// SQLite (tests) returns true unconditionally — single-process there.
func (d *Database) tryAcquireStartupLock() bool {
	if !d.dialect.IsPostgres() {
		return true
	}
	var acquired bool
	if err := d.db.Raw("SELECT pg_try_advisory_lock(?)", startupMigrationLockKey).Scan(&acquired).Error; err != nil {
		// Probe failure: bias toward running setup (idempotent) over
		// skipping. Duplicate log output is better than a missed startup
		// step on a transient error.
		log.Printf("Startup lock probe failed (%v); proceeding with setup anyway.", err)
		return true
	}
	return acquired
}

// pollerWorkLockKey is a stable int64 keyed to the ASCII bytes of
// "POLLERWORK"-ish content packed into a uint64 — chosen so it's visible
// in pg_locks if an operator ever inspects it. AUDIT-007: shared by the
// poller-process cron ticks (monitoring cycle, flow-detect, ipsec-telemetry,
// threat-feed sync) so two poller instances don't run the same work twice.
// Rollup and the daily retention cleanup are NOT on it since v0.11.256 — see
// maintenanceLockKey.
const pollerWorkLockKey int64 = 0x504f4c4c45525357 // "POLLERSW"

// TryAcquirePollerWorkLock attempts a non-blocking Postgres advisory lock
// shared by all poller processes. Returns true if this caller owns the
// lock and should proceed with work; false if another poller already holds
// it. Most callers should skip the tick and try again on the next one, which is
// safe for anything on a per-minute or per-5-minute cadence. A caller whose next
// attempt is far away must RETRY instead of skipping: the daily retention cleanup
// forfeited a whole day per lost race until v0.11.255, and the loss was systematic
// because its periods were multiples of the contending tickers'. (Cleanup has
// since moved to maintenanceLockKey, and still retries.)
//
// AUDIT-007: under a 2-poller deployment, both processes' cron tickers
// fire roughly concurrently. Without this lock both pollers poll every
// device on every tick (2× SNMP load), both fire alerts (cooldown map is
// in-memory and per-process, so dedup fails across processes), both email
// the daily report, and both contend on the 24h cleanup's row-lock
// schedule.
//
// Pair every call with `defer release()`. If the caller crashes between
// acquire and release, the lock is dropped at session close (5 min
// `SetConnMaxLifetime` boundary or sooner) — a minor availability hit
// (one cron tick skipped) but not stuck forever.
//
// H9 of the 2026-07-01 audit: advisory locks are SESSION-scoped, so the
// acquire and release MUST run on the same backend. The pre-fix code
// issued both through gorm's connection pool, so during a busy poll
// cycle the unlock routinely landed on a DIFFERENT connection —
// pg_advisory_unlock on a non-owning session returns false with only a
// WARNING (no SQL error), so the failed release was invisible, the lock
// leaked on an idle pooled conn for up to ConnMaxLifetime (5 min), and
// the next tick's probe concluded the work lock was held elsewhere
// and skipped the ENTIRE cycle — in a single-poller deployment. Now the
// lock is taken on a dedicated PINNED *sql.Conn (the pattern
// AcquireAPISingletonLock / acquireMigrationLock already use) and the
// returned release func unlocks on that same conn, then closes it.
//
// SQLite (tests) returns acquired=true + a no-op release — single-process there.
func (d *Database) TryAcquirePollerWorkLock() (release func(), acquired bool) {
	return d.tryAcquireAdvisoryLock("Poller work", pollerWorkLockKey)
}

// flowSummaryLockKey is a SEPARATE advisory lock for the flow summary pass.
//
// It must not share pollerWorkLockKey. That lock is non-blocking and shared by
// every poller cron tick, so a tick landing while the holder works is SKIPPED,
// not queued — and the summary pass is the longest-running of them (up to a
// minute in steady state, longer during backfill). Putting it on the shared key
// would drop roughly one monitoring tick in five during a backfill, which means
// skipping alert evaluation rather than merely delaying it.
//
// A dedicated key is safe because the summary needs exclusion only against
// ITSELF, so two pollers do not recompute the same buckets. It reads
// flow_rollups and writes only the summary tables, and because it RECOMPUTES a
// bucket rather than merging, a rollup cycle mutating flow_rollups underneath it
// is harmless: promotion INSERTS before deleting, so the new ids redirty the
// affected buckets. The one thing a pass must not do is decide tier ownership
// from a probe taken before the ladder committed and act on it after — see
// dailyFloor in flow_summary.go, which is derived inside the hourly pass for
// exactly that reason.
//
// One gap that argument does NOT cover: retention cleanup DELETES flow_rollups
// rows, and a delete leaves no new id, so a bucket summarised mid-delete at the
// retention edge is an undercount nothing redirties. It is unreachable today —
// retention is 365 days and the oldest rolled-up row on production is about six
// months old — but if the two windows ever meet, the summary's oldest bucket is
// where to look.
const flowSummaryLockKey int64 = 0x464c4f5753554d4d // "FLOWSUMM"

// maintenanceLockKey serializes the two passes that must not overlap each
// other — the daily retention cleanup, and the flow rollup + syslog aggregation
// tick — and nothing else.
//
// Until v0.11.256 both ran on pollerWorkLockKey, which is non-blocking and
// shared by every cron tick, so while retention worked every monitoring tick was
// SKIPPED rather than delayed: on 2026-09-25 production logged "Skipping
// monitoring cycle" every minute for the 13 minutes the pass took, i.e. no
// SNMP-driven alert evaluation, and a backlog clear would have lasted hours.
// flowSummaryLockKey left the shared key for the same reason.
//
// Why rollup comes WITH cleanup rather than staying behind: promotion and
// retention both delete from flow_samples/flow_rollups, and the syslog
// aggregation reads syslog_messages while retention deletes from it; that pair
// was deliberately serialized and still is. Monitoring, flow-detect,
// ipsec-telemetry and the feed sync insert new rows and update live ones, while
// retention deletes rows past an age cutoff, so they may run alongside. The two
// places they meet are handled where they surface: an alert still open past its
// retention cutoff can be auto-resolved by the alert engine's multi-row UPDATE
// while a cleanup batch deletes it, which can deadlock (40P01, retried by the
// batch loops), and a partition DROP can queue behind a now-concurrent reader
// (execCronDDL's lock_timeout).
const maintenanceLockKey int64 = 0x46574d41494e544e // "FWMAINTN"

// TryAcquireMaintenanceLock is TryAcquirePollerWorkLock for retention cleanup
// and rollup, on their own key. Same non-blocking semantics.
func (d *Database) TryAcquireMaintenanceLock() (release func(), acquired bool) {
	return d.tryAcquireAdvisoryLock("Maintenance", maintenanceLockKey)
}

// flowReclassLockKey keeps one flow-history reclassification step running at
// a time (see flow_reclass.go). The job needs exclusion only against itself;
// its termination check takes maintenanceLockKey as a transaction lock.
const flowReclassLockKey int64 = 0x464c4f5752434c53 // "FLOWRCLS"

// TryAcquireFlowReclassLock is TryAcquirePollerWorkLock for the
// reclassification job, on its own key.
func (d *Database) TryAcquireFlowReclassLock() (release func(), acquired bool) {
	return d.tryAcquireAdvisoryLock("Flow reclassification", flowReclassLockKey)
}

// TryAcquireFlowSummaryLock is TryAcquirePollerWorkLock for the summary pass,
// on its own key. Same non-blocking semantics and the same bias toward doing
// the work when the probe itself fails.
func (d *Database) TryAcquireFlowSummaryLock() (release func(), acquired bool) {
	return d.tryAcquireAdvisoryLock("Flow summary", flowSummaryLockKey)
}

func (d *Database) tryAcquireAdvisoryLock(label string, key int64) (release func(), acquired bool) {
	if !d.dialect.IsPostgres() {
		return func() {}, true
	}
	sqlDB, err := d.db.DB()
	if err != nil {
		// Probe failure: bias toward DOING the work over skipping it.
		// A duplicate poll cycle is recoverable; a missed one is not.
		log.Printf("%s lock probe failed (%v); proceeding with work anyway.", label, err)
		return func() {}, true
	}
	ctx := context.Background()
	conn, err := sqlDB.Conn(ctx) // pins one backend out of the pool
	if err != nil {
		log.Printf("%s lock probe failed (%v); proceeding with work anyway.", label, err)
		return func() {}, true
	}
	var got bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&got); err != nil {
		conn.Close()
		log.Printf("%s lock probe failed (%v); proceeding with work anyway.", label, err)
		return func() {}, true
	}
	if !got {
		conn.Close() // held by another session — don't leak the pinned conn
		return func() {}, false
	}
	return func() {
		var released bool
		if err := conn.QueryRowContext(ctx, "SELECT pg_advisory_unlock($1)", key).Scan(&released); err != nil {
			log.Printf("%s lock release failed (%v); will auto-release on connection close.", label, err)
		} else if !released {
			// Cannot happen on the pinned conn, but pg_advisory_unlock
			// reports non-ownership via its return value (not an error) —
			// surface it instead of silently ignoring it like the pre-fix code.
			log.Printf("%s lock release returned false (lock not held by this session)", label)
		}
		conn.Close() // returns the (now-unlocked) connection to the pool
	}, true
}

// apiSingletonLockKey is the advisory-lock key the API process holds for its
// ENTIRE lifetime to enforce singleton operation (AUDIT-040). cmd/api keeps four
// state stores in process memory — the IRC bots (one nick per server), the
// login-lockout counters, the rate-limit buckets, and the uptime baseline — so a
// second cmd/api against the same DB double-runs them (nick collision, ~2× the
// lockout/rate-limit thresholds, divergent uptime). Distinct from every other
// advisory key (TestAdvisoryLockKeysDistinct). Value is the ASCII of "FWMNAPIS"
// so it's visible in pg_locks.
const apiSingletonLockKey int64 = 0x46574d4e41504953

// AcquireAPISingletonLock takes a NON-blocking, session-scoped Postgres advisory
// lock on a dedicated PINNED connection (so the matching unlock runs on the SAME
// backend — gorm's pool would otherwise route the unlock to a different
// connection, making it a no-op; same pattern as acquireMigrationLock). Unlike
// the migration lock this is a LIFETIME hold: the API keeps it until graceful
// shutdown calls the returned release func.
//
//   - acquired=true + a real release func (unlock + close the pinned conn) when
//     this process owns the singleton lock (it is the primary).
//   - acquired=false + a no-op release when another session already holds it
//     (the pinned conn is closed before returning so it isn't leaked).
//   - err only on a connection/probe infrastructure failure.
//
// AUDIT-183: release is ALWAYS a callable func, on every path including
// errors. main.go registers `defer releaseSingleton()` with whatever this
// returns, and its lockErr branch deliberately proceeds as primary — a nil
// release there panicked at graceful shutdown after any transient DB error
// during the startup probe.
//
// SQLite (tests / single-process) returns acquired=true + a no-op release — the
// guard is inert because there is exactly one process. A second call on the same
// *Database pins a DIFFERENT pooled connection (a different PG session), so it
// genuinely contends — that's how the integration test simulates two processes.
func (d *Database) AcquireAPISingletonLock() (release func(), acquired bool, err error) {
	if !d.dialect.IsPostgres() {
		return func() {}, true, nil
	}
	sqlDB, err := d.db.DB()
	if err != nil {
		return func() {}, false, err
	}
	ctx := context.Background()
	conn, err := sqlDB.Conn(ctx) // pins one backend out of the pool
	if err != nil {
		return func() {}, false, err
	}
	var got bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", apiSingletonLockKey).Scan(&got); err != nil {
		conn.Close()
		return func() {}, false, err
	}
	if !got {
		conn.Close() // held by another session — don't leak the pinned conn
		return func() {}, false, nil
	}
	return func() {
		if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", apiSingletonLockKey); err != nil {
			log.Printf("api: singleton advisory unlock failed (%v); it releases on connection close", err)
		}
		conn.Close() // returns the (now-unlocked) connection to the pool
	}, true, nil
}

// devicePurgeLockKey is the advisory-lock key the API's device-purge worker
// holds for the duration of one purge run (v0.11.243). isPrimary is forced true
// when the singleton probe errors, so two API processes can both believe they
// are primary; this lock (plus the CAS claim on the job row) keeps them from
// running the same job. ASCII "FWMNPRGE" packed into an int64.
const devicePurgeLockKey int64 = 0x46574d4e50524745

// AcquireDevicePurgeLock takes the NON-blocking, session-scoped advisory lock
// that serializes device-purge runs across API processes — the
// AcquireAPISingletonLock shape: the lock lives on ONE pinned pool connection
// and release unlocks on that same connection, then returns it to the pool.
// acquired=false with err=nil means another session holds it (skip this tick).
//
// SQLite (tests / single-process) returns acquired=true + a no-op release.
func (d *Database) AcquireDevicePurgeLock() (release func(), acquired bool, err error) {
	return d.acquireJobLock("device-purge", devicePurgeLockKey)
}

// acquireJobLock is the shared body of AcquireDevicePurgeLock and
// AcquireNormalizeBackfillLock (v0.11.297): the job workers' non-blocking,
// session-scoped advisory lock on a pinned connection, released on that same
// connection. label prefixes the one log line a failed unlock produces.
func (d *Database) acquireJobLock(label string, key int64) (release func(), acquired bool, err error) {
	if !d.dialect.IsPostgres() {
		return func() {}, true, nil
	}
	sqlDB, err := d.db.DB()
	if err != nil {
		return func() {}, false, err
	}
	ctx := context.Background()
	conn, err := sqlDB.Conn(ctx) // pins one backend out of the pool
	if err != nil {
		return func() {}, false, err
	}
	var got bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&got); err != nil {
		conn.Close()
		return func() {}, false, err
	}
	if !got {
		conn.Close() // held by another session — don't leak the pinned conn
		return func() {}, false, nil
	}
	return func() {
		if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_unlock($1)", key); err != nil {
			log.Printf("%s: advisory unlock failed (%v); it releases on connection close", label, err)
		}
		conn.Close()
	}, true, nil
}

func (d *Database) Close() error {
	// Flush and stop all batch inserters before closing the DB
	if d.trapBatch != nil {
		d.trapBatch.Stop()
	}
	if d.pingBatch != nil {
		d.pingBatch.Stop()
	}
	// Land the ingest meter's unflushed buckets (≤ 60 s of counts) while the
	// connection is still open. Reached only on graceful shutdown (deferred
	// Close); a log.Fatalf exit loses that window, which is acceptable for a
	// rate estimate.
	if err := d.flushSyslogIngest(true); err != nil {
		log.Printf("syslog ingest meter: final flush failed: %v", err)
	}

	// Close the pgx pool first so any in-flight COPY is drained before
	// the underlying socket closes.
	if d.pgxPool != nil {
		d.pgxPool.Close()
		d.pgxPool = nil
	}

	sqlDB, err := d.db.DB()
	if err != nil {
		return fmt.Errorf("close database: get underlying sql.DB: %w", err)
	}
	return sqlDB.Close()
}
