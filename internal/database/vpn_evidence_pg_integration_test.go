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

	// An identical replay with a nanosecond taken_at must not rotate: PG keeps
	// microseconds, so an untruncated comparison would read it as newer.
	nano := time.Date(2026, 11, 29, 21, 0, 0, 123456789, time.UTC)
	for i := 0; i < 3; i++ {
		if err := d.SaveVPNInventory(2, VPNSourceSNMP, nano, []string{"A"}, now); err != nil {
			t.Fatalf("replay %d: %v", i, err)
		}
	}
	var replayed models.VPNInventory
	if err := g.Where("device_id = 2 AND source = ?", VPNSourceSNMP).Take(&replayed).Error; err != nil || replayed.PrevTakenAt != nil {
		t.Fatalf("a nanosecond replay rotated on PG: %+v (%v)", replayed, err)
	}
}

// The tombstone upsert (ON CONFLICT (device_id, phase1_name) DO UPDATE) on a
// real PostgreSQL: a stale tombstone already present for the tunnel is
// refreshed in place by the rolled_back transition, not duplicated.
func TestPGVPNTombstone_UpsertOnRollback(t *testing.T) {
	d := NewIntegrationDB(t)
	g := d.Gorm()
	m, err := IPSecIntentToModel(tombIntent())
	if err != nil {
		t.Fatal(err)
	}
	m.Status = IPSecRollbackStatusRollingBack
	if err := d.CreateIPSecTunnel(m); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := g.Create(&models.VPNTunnelTombstone{DeviceID: 9, Phase1Name: m.Name, RemovedAt: old}).Error; err != nil {
		t.Fatalf("seed stale tombstone: %v", err)
	}
	if err := d.TransitionIPSecDeploy(m.ID, []string{IPSecRollbackStatusRollingBack}, IPSecRollbackStatusRolledBack, "", "", false, nil); err != nil {
		t.Fatalf("rolled_back transition: %v", err)
	}
	var tombs []models.VPNTunnelTombstone
	if err := g.Where("phase1_name = ?", m.Name).Order("device_id").Find(&tombs).Error; err != nil {
		t.Fatal(err)
	}
	if len(tombs) != 2 || tombs[0].DeviceID != 9 || !tombs[0].RemovedAt.After(old.Add(time.Hour)) || tombs[0].Selectors == "" {
		t.Fatalf("tombstones after upsert = %+v, want one per end with device 9 refreshed", tombs)
	}
	if err := d.TransitionIPSecDeploy(m.ID, []string{IPSecRollbackStatusRolledBack}, IPSecDeployStatusDeploying, "", "", false, nil); err != nil {
		t.Fatalf("deploy transition: %v", err)
	}
	var n int64
	g.Model(&models.VPNTunnelTombstone{}).Where("phase1_name = ?", m.Name).Count(&n)
	if n != 0 {
		t.Fatalf("a redeploy left %d tombstones", n)
	}
}
