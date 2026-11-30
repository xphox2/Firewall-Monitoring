//go:build integration

// v85/v86 on a real PostgreSQL database that already holds rows: the
// constant-default ALTER (execMaintenanceDDL) adds vpn_status.source without
// touching existing rows, and the two new tables appear. A fresh-database CI
// run cannot catch a missing migration (the baseline creates everything), so
// the prior schema is reproduced first.
package database

import (
	"testing"
	"time"

	"firewall-mon/internal/models"
)

func TestPGMigrateV85V86_OnPriorSchema(t *testing.T) {
	d := NewIntegrationDB(t)
	g := d.Gorm()
	if err := g.Exec(`ALTER TABLE vpn_status DROP COLUMN IF EXISTS source`).Error; err != nil {
		t.Fatalf("drop column: %v", err)
	}
	if err := g.Exec(`DROP TABLE IF EXISTS vpn_inventories, vpn_tunnel_tombstones`).Error; err != nil {
		t.Fatalf("drop tables: %v", err)
	}
	if err := g.Exec(`INSERT INTO vpn_status (timestamp, device_id, tunnel_name, tunnel_type, status) VALUES (?, 1, 'OLD', 'ipsec', 'up')`, time.Now()).Error; err != nil {
		t.Fatalf("seed prior row: %v", err)
	}
	if err := g.Exec(`DELETE FROM schema_migrations WHERE version IN (85, 86)`).Error; err != nil {
		t.Fatalf("forget v85/v86: %v", err)
	}
	var list []migration
	for _, m := range registeredMigrations {
		if m.version == 85 || m.version == 86 {
			list = append(list, m)
		}
	}
	if err := d.runMigrationList(list); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if !g.Migrator().HasColumn(&models.VPNStatus{}, "source") ||
		!g.Migrator().HasTable(&models.VPNInventory{}) || !g.Migrator().HasTable(&models.VPNTunnelTombstone{}) {
		t.Fatal("v85/v86 did not add the column and tables on an existing database")
	}
	var src string
	if err := g.Raw(`SELECT source FROM vpn_status WHERE tunnel_name = 'OLD'`).Scan(&src).Error; err != nil || src != "" {
		t.Fatalf("existing row source = %q (%v), want ''", src, err)
	}
	// Inventory upsert and tombstone ON CONFLICT on Postgres.
	now := time.Now()
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, now.Add(-time.Minute), []string{"A"}, now); err != nil {
		t.Fatalf("save inventory: %v", err)
	}
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, now, []string{}, now); err != nil {
		t.Fatalf("rotate inventory: %v", err)
	}
	var in models.VPNInventory
	if err := g.Where("device_id = 1 AND source = ?", VPNSourceSNMP).Take(&in).Error; err != nil || in.PrevTunnels != `["A"]` || in.EmptySince == nil {
		t.Fatalf("inventory on PG = %+v (%v)", in, err)
	}
}
