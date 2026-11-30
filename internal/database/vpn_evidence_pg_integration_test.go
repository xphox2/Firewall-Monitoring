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

// v87 on a real PostgreSQL holding v86-shaped rows: the timestamptz/text
// columns are added by ALTER … IF NOT EXISTS and backfilled only from a
// snapshot that is really non-empty; a re-run changes nothing.
func TestPGMigrateV87_OnPriorSchemaBackfills(t *testing.T) {
	d := NewIntegrationDB(t)
	g := d.Gorm()
	if err := g.Exec(`ALTER TABLE vpn_inventories DROP COLUMN IF EXISTS listed_at, DROP COLUMN IF EXISTS listed_tunnels`).Error; err != nil {
		t.Fatalf("drop columns: %v", err)
	}
	if err := g.Exec(`DELETE FROM vpn_inventories`).Error; err != nil {
		t.Fatal(err)
	}
	t1 := time.Date(2026, 11, 30, 19, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	for _, s := range []struct {
		dev              uint
		tunnels, prevTun string
		prevAt           *time.Time
	}{
		{1, `["A"]`, `["B"]`, &t1},
		{2, `[]`, `["B"]`, &t1},
		{3, `[]`, `[]`, &t1},
		{4, `[]`, ``, nil},
	} {
		if err := g.Exec(`INSERT INTO vpn_inventories (device_id, source, taken_at, tunnels, prev_taken_at, prev_tunnels, received_at) VALUES (?, 'snmp', ?, ?, ?, ?, ?)`,
			s.dev, t2, s.tunnels, s.prevAt, s.prevTun, t2).Error; err != nil {
			t.Fatalf("seed %d: %v", s.dev, err)
		}
	}
	if err := g.Exec(`DELETE FROM schema_migrations WHERE version = 87`).Error; err != nil {
		t.Fatalf("forget v87: %v", err)
	}
	var list []migration
	for _, m := range registeredMigrations {
		if m.version == 87 {
			list = append(list, m)
		}
	}
	if err := d.runMigrationList(list); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	check := func(label string) {
		t.Helper()
		for dev, w := range map[uint]struct {
			at  *time.Time
			tun string
		}{1: {&t2, `["A"]`}, 2: {&t1, `["B"]`}, 3: {nil, ""}, 4: {nil, ""}} {
			var in models.VPNInventory
			if err := g.Where("device_id = ? AND source = 'snmp'", dev).Take(&in).Error; err != nil {
				t.Fatalf("%s: load %d: %v", label, dev, err)
			}
			if (w.at == nil) != (in.ListedAt == nil) || (w.at != nil && !in.ListedAt.Equal(*w.at)) || in.ListedTunnels != w.tun {
				t.Fatalf("%s: device %d listed = %v %q, want %v %q", label, dev, in.ListedAt, in.ListedTunnels, w.at, w.tun)
			}
		}
	}
	check("after v87")
	if err := d.migrateVPNInventoryLastListed(); err != nil {
		t.Fatalf("re-run: %v", err)
	}
	check("after a re-run")
}
