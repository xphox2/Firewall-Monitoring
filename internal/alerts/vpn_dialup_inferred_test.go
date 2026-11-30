package alerts

import (
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// GUARD (passes with or without the reader change, by design). A provisioned
// dial-up phase1's config row now reads "up" (StatusInferred) while a peer is
// connected, and falls back to the config writer's placeholder when the peer
// leaves. That transition must never fire VPN_TUNNEL_DOWN: only an observed
// "down" after an "up" is an outage, and a dial-up instance cannot report one.
func TestCheckVPNStatus_InferredUpThenPlaceholderNeverAlerts(t *testing.T) {
	am, db := newTestManager(t)
	row := models.VPNStatus{DeviceID: 10, TunnelName: "fwm-t15", TunnelType: "ipsec",
		Status: "up", StatusInferred: true, Timestamp: time.Now()}
	if err := am.CheckVPNStatus([]models.VPNStatus{row}, nil); err != nil {
		t.Fatal(err)
	}
	row.Status, row.StatusInferred = "unknown", false // the peer disconnected
	for i := 0; i < 3; i++ {
		if err := am.CheckVPNStatus([]models.VPNStatus{row}, nil); err != nil {
			t.Fatal(err)
		}
	}
	var n int64
	db.Gorm().Model(&models.Alert{}).Where("device_id = 10 AND alert_type = ?", "VPN_TUNNEL_DOWN").Count(&n)
	if n != 0 {
		t.Fatalf("VPN_TUNNEL_DOWN rows = %d, want 0 — a peer leaving a dial-up tunnel is not an outage", n)
	}
}
