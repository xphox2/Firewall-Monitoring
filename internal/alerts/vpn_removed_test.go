package alerts

import (
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// ResolveVPNRemoved closes a deleted tunnel's VPN_TUNNEL_DOWN. Recovery
// otherwise fires only on an "up" row, which a deleted tunnel never sends.

func openVPNDown(dev uint, tunnel string, acked, suppressed bool) *models.Alert {
	return &models.Alert{
		Timestamp: time.Now().Add(-time.Hour), DeviceID: dev, AlertType: "VPN_TUNNEL_DOWN",
		MetricName: "vpn_" + tunnel, Message: "VPN tunnel " + tunnel + " is down",
		Acknowledged: acked, Suppressed: suppressed,
	}
}

func TestResolveVPNRemoved_ClosesEveryOpenRowOfThatTunnel(t *testing.T) {
	am, db := newTestManager(t)
	unacked := openVPNDown(9, "fwm-t14", false, false)
	acked := openVPNDown(9, "fwm-t14", true, false)
	dampened := openVPNDown(9, "fwm-t14", false, true)
	other := openVPNDown(9, "OTHER", false, false)
	for _, a := range []*models.Alert{unacked, acked, dampened, other} {
		seedAlert(t, db, a)
	}

	am.ResolveVPNRemoved(9, "fwm-t14", true, nil)

	for _, a := range []*models.Alert{unacked, acked, dampened} {
		got := getAlert(t, db, a.ID)
		if got.ResolvedAt == nil {
			t.Fatalf("alert %d (acked=%v suppressed=%v) still open", a.ID, a.Acknowledged, a.Suppressed)
		}
		if !strings.Contains(got.Notes, "rolled back by Firewall-Mon") {
			t.Errorf("alert %d notes = %q, want the rollback reason", a.ID, got.Notes)
		}
	}
	if getAlert(t, db, other.ID).ResolvedAt != nil {
		t.Fatal("another tunnel's alert was resolved")
	}

	am.ResolveVPNRemoved(10, "TEST", false, nil) // nothing open: a no-op
	seedAlert(t, db, openVPNDown(10, "TEST", false, false))
	am.ResolveVPNRemoved(10, "TEST", false, nil)
	var n int64
	db.Gorm().Model(&models.Alert{}).Where("device_id = 10 AND resolved_at IS NULL AND alert_type = ?", "VPN_TUNNEL_DOWN").Count(&n)
	if n != 0 {
		t.Fatal("removed_from_config resolve left the alert open")
	}
}

// everUp is left alone on purpose: if a removal were ever wrong and the
// tunnel came back down, it must alert again.
func TestResolveVPNRemoved_KeepsEverUpSoAWrongDropStillAlerts(t *testing.T) {
	am, _ := newTestManager(t)
	key := vpnDownKey(9, "VPN-A")
	am.mu.Lock()
	am.markEverUpLocked(key)
	am.mu.Unlock()

	am.ResolveVPNRemoved(9, "VPN-A", false, nil)

	am.mu.Lock()
	everUp := am.everUp[key]
	am.mu.Unlock()
	if !everUp {
		t.Fatal("ResolveVPNRemoved cleared everUp: a tunnel that comes back down would never alert again")
	}
}

// Fired → removed-resolve → down again. A removal resolve is an ordinary
// recovery (sendRecovery): it closes the episode but leaves the cooldown, so a
// tunnel that comes back down INSIDE the cooldown is silent — exactly as after
// an "up" recovery. This pins that the two paths behave the same.
func TestResolveVPNRemoved_FiredThenDownAgainMatchesOrdinaryRecovery(t *testing.T) {
	run := func(removal bool) int64 {
		am, db := newTestManager(t)
		vpn := models.VPNStatus{DeviceID: 9, TunnelName: "VPN-A", TunnelType: "ipsec", Status: "up", RemoteIP: "203.0.113.155", Timestamp: time.Now()}
		if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
			t.Fatal(err)
		}
		vpn.Status = "down"
		if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil { // fires
			t.Fatal(err)
		}
		if removal {
			am.ResolveVPNRemoved(9, "VPN-A", false, nil)
		} else {
			vpn.Status = "up"
			if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil { // ordinary recovery
				t.Fatal(err)
			}
			vpn.Status = "down"
		}
		if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
			t.Fatal(err)
		}
		var n int64
		db.Gorm().Model(&models.Alert{}).Where("device_id = 9 AND alert_type = ? AND metric_name = ?", "VPN_TUNNEL_DOWN", "vpn_VPN-A").Count(&n)
		return n
	}
	afterRemoval, afterRecovery := run(true), run(false)
	if afterRemoval != afterRecovery {
		t.Fatalf("down-again after a removal resolve made %d alert rows, after an ordinary recovery %d — the two must behave alike", afterRemoval, afterRecovery)
	}
	if afterRemoval != 1 {
		t.Fatalf("alert rows = %d, want 1: the first fire, then silence inside the cooldown", afterRemoval)
	}
}

// …and once the cooldown has passed, the tunnel that came back down fires
// again (2 rows): a removal resolve never silences a real outage for good.
func TestResolveVPNRemoved_DownAgainAfterCooldownRefires(t *testing.T) {
	am, db := newTestManager(t)
	key := vpnDownKey(9, "VPN-A")
	vpn := models.VPNStatus{DeviceID: 9, TunnelName: "VPN-A", TunnelType: "ipsec", Status: "up", RemoteIP: "203.0.113.155", Timestamp: time.Now()}
	if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
		t.Fatal(err)
	}
	vpn.Status = "down"
	if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil { // fires
		t.Fatal(err)
	}
	am.ResolveVPNRemoved(9, "VPN-A", false, nil)
	// The cooldown passes.
	am.mu.Lock()
	am.lastAlert[key] = time.Now().Add(-24 * time.Hour)
	am.mu.Unlock()
	if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
		t.Fatal(err)
	}
	var total, open int64
	db.Gorm().Model(&models.Alert{}).Where("device_id = 9 AND alert_type = ? AND metric_name = ?", "VPN_TUNNEL_DOWN", "vpn_VPN-A").Count(&total)
	db.Gorm().Model(&models.Alert{}).Where("device_id = 9 AND alert_type = ? AND metric_name = ? AND resolved_at IS NULL", "VPN_TUNNEL_DOWN", "vpn_VPN-A").Count(&open)
	if total != 2 || open != 1 {
		t.Fatalf("rows = %d (open %d), want 2 (1 open): the resolved first fire, then a re-fire after the cooldown", total, open)
	}
}

// End to end: after a removal resolve, the same tunnel reporting down again
// still fires VPN_TUNNEL_DOWN (no prior fire, so no cooldown in the way).
func TestResolveVPNRemoved_ReturningDownTunnelAlertsAgain(t *testing.T) {
	am, db := newTestManager(t)
	vpn := models.VPNStatus{DeviceID: 9, TunnelName: "VPN-A", TunnelType: "ipsec", Status: "up", RemoteIP: "203.0.113.155", Timestamp: time.Now()}
	if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
		t.Fatal(err)
	}
	am.ResolveVPNRemoved(9, "VPN-A", false, nil)

	vpn.Status = "down"
	if err := am.CheckVPNStatus([]models.VPNStatus{vpn}, nil); err != nil {
		t.Fatal(err)
	}
	var n int64
	db.Gorm().Model(&models.Alert{}).Where("device_id = 9 AND alert_type = ? AND metric_name = ? AND resolved_at IS NULL", "VPN_TUNNEL_DOWN", "vpn_VPN-A").Count(&n)
	if n != 1 {
		t.Fatalf("open VPN_TUNNEL_DOWN rows = %d, want 1 — a tunnel back after a removal must alert", n)
	}
}
