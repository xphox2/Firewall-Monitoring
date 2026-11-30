package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"firewall-mon/internal/database"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// Owner report, 2026-11-30: a provisioned dial-up tunnel (HA-01 is the dial-up
// server) was drawn as two same-named tunnels plus a phantom external node.
// The poller paired the devices from the dial-up INSTANCE row by selectors, but
// this handler's peer lookup matched by name only — so the instance came out
// unattributed and the V2 map edged it to a node named after the peer's NAT
// address. These pin the shared attribution rule and the two fields the map
// needs to draw one honest line.

type vpnMapDialupPayload struct {
	Data map[string]struct {
		Tunnels []struct {
			TunnelName      string `json:"tunnel_name"`
			TunnelType      string `json:"tunnel_type"`
			Status          string `json:"status"`
			MatchedDeviceID uint   `json:"matched_device_id"`
			StatusInferred  bool   `json:"status_inferred"`
			Fresh           bool   `json:"fresh"`
		} `json:"tunnels"`
	} `json:"data"`
}

func seedDialupMap(t *testing.T, db *database.Database, now time.Time) {
	t.Helper()
	for _, d := range []*models.Device{
		{ID: 9, Name: "lab-fgt-02", IPAddress: "192.0.2.9"},
		{ID: 10, Name: "lab-fgt-01", IPAddress: "192.0.2.10"},
		{ID: 4, Name: "branch-fw", IPAddress: "192.0.2.4"},
	} {
		if err := db.Gorm().Create(d).Error; err != nil {
			t.Fatalf("seed device %d: %v", d.ID, err)
		}
	}
	if err := db.Gorm().Create(&models.IPSecTunnel{
		Name: "fwm-t15", Status: "up", ADeviceID: 10, BDeviceID: 9,
		AVendor: "fortigate", BVendor: "fortigate",
		IntentJSON: `{"name":"fwm-t15","ends":[{"device_id":10,"vendor":"fortigate","protected_subnets":["192.168.25.0/24"]},{"device_id":9,"vendor":"fortigate","protected_subnets":["192.168.5.0/24"]}]}`,
	}).Error; err != nil {
		t.Fatalf("seed tunnel: %v", err)
	}
	if err := db.SaveVPNStatuses([]models.VPNStatus{
		// HA-02 side: its own state row (fresh).
		{DeviceID: 9, TunnelName: "fwm-t15", Phase1Name: "fwm-t15", TunnelType: "ipsec", Source: "snmp",
			Status: "up", RemoteIP: "203.0.113.5", BytesIn: 10, Timestamp: now.Add(-30 * time.Second)},
		// HA-01 side: SSH config row + the dial-up instance (the NAT address).
		{DeviceID: 10, TunnelName: "fwm-t15", Phase1Name: "fwm-t15", TunnelType: "ipsec", Source: "ssh_config",
			Status: "unknown", LocalSubnet: "192.168.25.0/24", RemoteSubnet: "192.168.5.0/24", Timestamp: now.Add(-10 * time.Minute)},
		{DeviceID: 10, TunnelName: "dialup-198.51.100.7", TunnelType: "ipsec-dialup", Source: "snmp", Status: "up",
			RemoteIP: "198.51.100.7", LocalSubnet: "192.168.25.0/24", RemoteSubnet: "192.168.5.0/32",
			BytesIn: 50, Timestamp: now.Add(-20 * time.Second)},
		// A genuine, unprovisioned dial-up user on an unrelated device (the prod
		// NUDAY-FW shape), from the SAME public address. It must stay off-net.
		{DeviceID: 4, TunnelName: "dialup-198.51.100.7", TunnelType: "ipsec-dialup", Source: "snmp", Status: "up",
			RemoteIP: "198.51.100.7", LocalSubnet: "192.168.35.0/24", RemoteSubnet: "192.168.5.0/32",
			Timestamp: now.Add(-50 * time.Minute)},
	}); err != nil {
		t.Fatalf("seed vpn: %v", err)
	}
}

func fetchDialupMap(t *testing.T, h *Handler) vpnMapDialupPayload {
	t.Helper()
	router := gin.New()
	router.GET("/connections/vpn-map", h.GetVPNMapData)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, httptest.NewRequest("GET", "/connections/vpn-map", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var out vpnMapDialupPayload
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return out
}

func TestGetVPNMapData_ProvisionedDialupInstanceIsAttributedRoadWarriorIsNot(t *testing.T) {
	h, db := setupTestHandler(t)
	seedDialupMap(t, db, time.Now())
	payload := fetchDialupMap(t, h)

	type tun = struct {
		TunnelName      string `json:"tunnel_name"`
		TunnelType      string `json:"tunnel_type"`
		Status          string `json:"status"`
		MatchedDeviceID uint   `json:"matched_device_id"`
		StatusInferred  bool   `json:"status_inferred"`
		Fresh           bool   `json:"fresh"`
	}
	find := func(dev, name string) tun {
		t.Helper()
		for _, x := range payload.Data[dev].Tunnels {
			if x.TunnelName == name {
				return x
			}
		}
		t.Fatalf("device %s has no tunnel %q: %+v", dev, name, payload.Data[dev].Tunnels)
		return tun{}
	}

	inst := find("10", "dialup-198.51.100.7")
	if inst.MatchedDeviceID != 9 {
		t.Errorf("provisioned dial-up instance matched_device_id = %d, want 9 — unattributed, the "+
			"V2 map edges it to a phantom node named after the peer's NAT address", inst.MatchedDeviceID)
	}
	if inst.TunnelType != "ipsec-dialup" || inst.StatusInferred {
		t.Errorf("the instance must stay a plain dial-up row: %+v", inst)
	}
	if !inst.Fresh {
		t.Error("a 20s-old row must be fresh")
	}

	cfg := find("10", "fwm-t15")
	if cfg.Status != "up" || !cfg.StatusInferred {
		t.Errorf("config row status=%q status_inferred=%v, want up/true — the gray tunnel", cfg.Status, cfg.StatusInferred)
	}
	if cfg.MatchedDeviceID != 9 {
		t.Errorf("config row matched_device_id = %d, want 9", cfg.MatchedDeviceID)
	}

	rw := find("4", "dialup-198.51.100.7")
	if rw.MatchedDeviceID != 0 || rw.TunnelType != "ipsec-dialup" || rw.StatusInferred {
		t.Errorf("a genuine dial-up user must stay an off-net dial-up row: %+v", rw)
	}
	if rw.Fresh {
		t.Error("a 50-min-old row must not be fresh")
	}
}
