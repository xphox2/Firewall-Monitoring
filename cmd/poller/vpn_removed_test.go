package main

import (
	"testing"
	"time"

	"firewall-mon/internal/database"
	"firewall-mon/internal/models"
)

// resolveRemovedVPNAlerts closes VPN_TUNNEL_DOWN only for tunnels PROVEN gone
// (GetAllLatestVPNStatusesWithDrops), and only alerts that are open.

func openVPNAlert(t *testing.T, db *database.Database, dev uint, tunnel string) uint {
	t.Helper()
	a := &models.Alert{Timestamp: time.Now().Add(-time.Hour), DeviceID: dev, AlertType: "VPN_TUNNEL_DOWN", MetricName: "vpn_" + tunnel, Message: "down"}
	mustCreate(t, db, a)
	return a.ID
}

func alertOpen(t *testing.T, db *database.Database, id uint) bool {
	t.Helper()
	var a models.Alert
	if err := db.Gorm().First(&a, id).Error; err != nil {
		t.Fatal(err)
	}
	return a.ResolvedAt == nil
}

func TestResolveRemovedVPNAlerts_OnlyProvenRemovals(t *testing.T) {
	p, db := newTelemetryTestPoller(t)
	dev := &models.Device{Name: "fw-ha01", IPAddress: "10.0.25.5"}
	mustCreate(t, db, dev)
	now := time.Now()
	t0 := now.Add(-10 * time.Minute)

	// TEST: deleted (its SNMP listings no longer have it).
	// SSHKEPT: its snmp row is dropped but its SSH config row survives — the
	// tunnel still exists, so the alert stays open.
	// AGED: nothing proves it gone; it just stopped reporting.
	if err := db.SaveVPNStatuses([]models.VPNStatus{
		{DeviceID: dev.ID, TunnelName: "TEST", Phase1Name: "TEST", TunnelType: "ipsec", Source: "snmp", Status: "down", Timestamp: t0},
		{DeviceID: dev.ID, TunnelName: "SSHKEPT", Phase1Name: "SSHKEPT", TunnelType: "ipsec", Source: "snmp", Status: "down", Timestamp: t0},
		{DeviceID: dev.ID, TunnelName: "SSHKEPT", Phase1Name: "SSHKEPT", TunnelType: "ipsec", Source: "ssh_config", Status: "unknown", Timestamp: t0.Add(2 * time.Minute)},
		{DeviceID: dev.ID, TunnelName: "AGED", Phase1Name: "AGED", TunnelType: "ipsec", Status: "down", Timestamp: t0},
	}); err != nil {
		t.Fatal(err)
	}
	for _, at := range []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Minute)} {
		if err := db.SaveVPNInventory(dev.ID, database.VPNSourceSNMP, at, []string{"OTHER"}, now); err != nil {
			t.Fatal(err)
		}
	}
	test := openVPNAlert(t, db, dev.ID, "TEST")
	kept := openVPNAlert(t, db, dev.ID, "SSHKEPT")
	aged := openVPNAlert(t, db, dev.ID, "AGED")

	_, removed, err := db.GetAllLatestVPNStatusesWithDrops()
	if err != nil {
		t.Fatal(err)
	}
	p.resolveRemovedVPNAlerts(removed, map[uint]*models.Device{dev.ID: dev})

	if alertOpen(t, db, test) {
		t.Error("the deleted tunnel's alert is still open")
	}
	if !alertOpen(t, db, kept) {
		t.Error("a tunnel kept alive by its config row had its alert resolved")
	}
	if !alertOpen(t, db, aged) {
		t.Error("absence alone resolved an alert")
	}
}

// The drop set is keyed case-insensitively, so the alert match must be too,
// and the resolve must use the ALERT's own spelling (an exact metric match).
func TestResolveRemovedVPNAlerts_CaseInsensitive(t *testing.T) {
	p, db := newTelemetryTestPoller(t)
	dev := &models.Device{Name: "fw-ha01", IPAddress: "10.0.25.5"}
	mustCreate(t, db, dev)
	id := openVPNAlert(t, db, dev.ID, "Test")
	p.resolveRemovedVPNAlerts([]database.VPNDrop{{DeviceID: dev.ID, TunnelName: "TEST", Reason: database.VPNDropRemovedFromConfig}},
		map[uint]*models.Device{dev.ID: dev})
	if alertOpen(t, db, id) {
		t.Fatal("an alert whose tunnel name differs only in case was not resolved")
	}
}
