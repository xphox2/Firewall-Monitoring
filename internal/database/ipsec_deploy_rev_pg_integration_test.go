//go:build integration

// deploy_rev on a real PostgreSQL. Every IPSec transition test in the
// handlers package runs on SQLite (setupTestHandler → NewDatabaseForTesting),
// even in the integration lane, so the revision arithmetic, the guarded
// UPDATE … WHERE deploy_rev = ?, the bigint → uint64 scan, and v84 on a
// table that already has rows are proven here.
package database

import (
	"errors"
	"testing"

	"firewall-mon/internal/models"

	"github.com/google/uuid"
)

func pgDeployRev(t *testing.T, d *Database, id uint) uint64 {
	t.Helper()
	var rev uint64
	if err := d.Gorm().Raw(`SELECT deploy_rev FROM ipsec_tunnels WHERE id = ?`, id).Scan(&rev).Error; err != nil {
		t.Fatal(err)
	}
	return rev
}

func pgCountCommands(t *testing.T, d *Database) int64 {
	t.Helper()
	var n int64
	if err := d.Gorm().Model(&models.ProbeCommand{}).Count(&n).Error; err != nil {
		t.Fatal(err)
	}
	return n
}

func TestPGIPSecDeployRev_GuardedWrites(t *testing.T) {
	d := NewIntegrationDB(t)
	// probe_commands needs a probe, and Postgres enforces the probe → site FK.
	site := models.Site{Name: "pg-rev-site"}
	if err := d.Gorm().Create(&site).Error; err != nil {
		t.Fatalf("create site: %v", err)
	}
	probe := models.Probe{Name: "pg-rev-probe", SiteID: site.ID, RegistrationKey: "pg-rev-probe", ApprovalStatus: "approved"}
	if err := d.Gorm().Create(&probe).Error; err != nil {
		t.Fatalf("create probe: %v", err)
	}
	m := &models.IPSecTunnel{Name: "fwm-pg-rev", Status: "draft", IntentJSON: "{}"}
	if err := d.Gorm().Create(m).Error; err != nil {
		t.Fatalf("create tunnel: %v", err)
	}
	if got := pgDeployRev(t, d, m.ID); got != 0 {
		t.Fatalf("a new tunnel's rev = %d, want 0", got)
	}

	// An unguarded write (the deploy POST) moves it to 1.
	if err := d.TransitionIPSecDeploy(m.ID, []string{"draft"}, "deploying", "", `{"ends":[]}`, false, nil); err != nil {
		t.Fatalf("unguarded transition: %v", err)
	}
	if got := pgDeployRev(t, d, m.ID); got != 1 {
		t.Fatalf("after one write rev = %d, want 1", got)
	}

	// A guarded write on rev 1 succeeds, moves it to 2, and inserts its
	// command in the same transaction.
	cmd := &models.ProbeCommand{CommandID: uuid.NewString(), ProbeID: probe.ID, Type: ProbeCommandTypeIPSecStatus, Status: ProbeCommandStatusPending}
	before := pgCountCommands(t, d)
	if err := d.TransitionIPSecDeployIfUnchanged(m.ID, []string{"deploying"}, 1, "degraded", "", `{"ends":[{"end":0}]}`, false, []*models.ProbeCommand{cmd}); err != nil {
		t.Fatalf("guarded transition on the current rev: %v", err)
	}
	if got := pgDeployRev(t, d, m.ID); got != 2 {
		t.Fatalf("after a guarded write rev = %d, want 2", got)
	}
	if after := pgCountCommands(t, d); after != before+1 {
		t.Fatalf("the guarded write inserted %d commands, want 1", after-before)
	}

	// A stale rev: the status still allows the move, the record changed.
	stale := &models.ProbeCommand{CommandID: uuid.NewString(), ProbeID: probe.ID, Type: ProbeCommandTypeIPSecStatus, Status: ProbeCommandStatusPending}
	before = pgCountCommands(t, d)
	err := d.TransitionIPSecDeployIfUnchanged(m.ID, []string{"degraded"}, 1, "up", "", `{}`, false, []*models.ProbeCommand{stale})
	if !errors.Is(err, ErrIPSecDeployRecordChanged) || !errors.Is(err, ErrIPSecConcurrentDeploy) {
		t.Fatalf("stale rev: err = %v, want ErrIPSecDeployRecordChanged", err)
	}
	if after := pgCountCommands(t, d); after != before {
		t.Fatalf("a refused write inserted %d commands", after-before)
	}
	if got := pgDeployRev(t, d, m.ID); got != 2 {
		t.Fatalf("a refused write moved the rev to %d", got)
	}

	// A wrong status is the plain refusal, not "the record changed".
	err = d.TransitionIPSecDeployIfUnchanged(m.ID, []string{"up"}, 2, "down", "", `{}`, false, nil)
	if errors.Is(err, ErrIPSecDeployRecordChanged) || !errors.Is(err, ErrIPSecConcurrentDeploy) {
		t.Fatalf("wrong status: err = %v, want a plain ErrIPSecConcurrentDeploy", err)
	}

	// The listing scans bigint into uint64.
	revs, err := d.ListIPSecTunnelRevsByStatus([]string{"degraded"})
	if err != nil {
		t.Fatalf("list revs: %v", err)
	}
	if revs[m.ID] != 2 {
		t.Fatalf("listed rev = %d, want 2 (%v)", revs[m.ID], revs)
	}
}

// v84 on a table that already has rows: the column is added NOT NULL with
// default 0, and existing rows read 0.
func TestPGIPSecDeployRev_V84OnExistingRows(t *testing.T) {
	d := NewIntegrationDB(t)
	for _, s := range []string{
		`ALTER TABLE ipsec_tunnels DROP COLUMN IF EXISTS deploy_rev`,
		`DELETE FROM schema_migrations WHERE version = 84`,
		// Raw SQL: GORM's Create would name the dropped column.
		`INSERT INTO ipsec_tunnels (name, status, intent_json, deploy_json, created_at, updated_at) VALUES ('fwm-pg-legacy', 'up', '{}', '{"ends":[]}', now(), now())`,
	} {
		if err := d.Gorm().Exec(s).Error; err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
	if err := d.RunMigrations(); err != nil {
		t.Fatalf("RunMigrations (applies v84): %v", err)
	}
	var col struct {
		IsNullable    string
		ColumnDefault *string
		DataType      string
	}
	if err := d.Gorm().Raw(`SELECT is_nullable, column_default, data_type FROM information_schema.columns
		WHERE table_name = 'ipsec_tunnels' AND column_name = 'deploy_rev'`).Scan(&col).Error; err != nil {
		t.Fatal(err)
	}
	if col.IsNullable != "NO" || col.ColumnDefault == nil || *col.ColumnDefault != "0" {
		t.Fatalf("deploy_rev column = nullable %q default %v type %q, want NOT NULL DEFAULT 0", col.IsNullable, col.ColumnDefault, col.DataType)
	}
	var revs []uint64
	if err := d.Gorm().Raw(`SELECT deploy_rev FROM ipsec_tunnels WHERE name = 'fwm-pg-legacy'`).Scan(&revs).Error; err != nil {
		t.Fatal(err)
	}
	if len(revs) != 1 || revs[0] != 0 {
		t.Fatalf("the existing row's rev = %v, want [0]", revs)
	}
	var recorded int64
	d.Gorm().Raw(`SELECT count(*) FROM schema_migrations WHERE version = 84 AND name = 'ipsec_deploy_rev'`).Scan(&recorded)
	if recorded != 1 {
		t.Fatalf("v84 recorded %d times, want 1", recorded)
	}
}
