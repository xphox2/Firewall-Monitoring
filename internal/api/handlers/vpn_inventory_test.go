package handlers

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// Relay schema v7: POST /api/probes/:id/vpn-inventory and the vpn_status
// source tag. Synthetic addresses only.

func TestReceiveVPNInventory_Contract(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, dev := setupProbeAndDevice(t, db)
	other := makeFortiDevice(t, db, probe.ID+999, "10.0.25.5") // owned by another probe
	now := time.Now().UTC().Format(time.RFC3339)
	post := func(body interface{}) int {
		return doTestRequest(t, h.ReceiveVPNInventory, "POST", "/vpn-inventory", probe.ID, probe.RegistrationKey, body).Code
	}
	long := strings.Repeat("x", 257)
	many := make([]string, 2001)
	for i := range many {
		many[i] = "t"
	}
	cases := []struct {
		name string
		body interface{}
		want int
	}{
		{"valid", map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": now, "tunnels": []string{"VPN-A"}}, http.StatusOK},
		{"explicit empty list is a listing", map[string]interface{}{"device_id": dev.ID, "source": "ssh_config", "taken_at": now, "tunnels": []string{}}, http.StatusOK},
		{"null list refused", map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": now, "tunnels": nil}, http.StatusBadRequest},
		{"missing list refused", map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": now}, http.StatusBadRequest},
		{"no device refused", map[string]interface{}{"source": "snmp", "taken_at": now, "tunnels": []string{}}, http.StatusBadRequest},
		{"unknown source accepted and ignored", map[string]interface{}{"device_id": dev.ID, "source": "future", "taken_at": now, "tunnels": []string{}}, http.StatusAccepted},
		// 202, never 403: the collector's snapshot sender reads 401/403 as
		// "this probe was rejected" and re-registers.
		{"foreign device ignored (202)", map[string]interface{}{"device_id": other.ID, "source": "snmp", "taken_at": now, "tunnels": []string{}}, http.StatusAccepted},
		{"name too long refused", map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": now, "tunnels": []string{long}}, http.StatusBadRequest},
		{"too many names refused", map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": now, "tunnels": many}, http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		if got := post(tc.body); got != tc.want {
			t.Errorf("%s: status = %d, want %d", tc.name, got, tc.want)
		}
	}
	var stored []models.VPNInventory
	if err := db.Gorm().Order("source").Find(&stored).Error; err != nil {
		t.Fatal(err)
	}
	if len(stored) != 2 || stored[0].Source != "snmp" || stored[0].Tunnels != `["VPN-A"]` || stored[1].Tunnels != `[]` {
		t.Fatalf("stored = %+v, want the snmp and ssh_config listings only", stored)
	}
}

// An exact resend (same X-Probe-Batch-ID) is deduped, and a lookup failure
// answers 503 (retry) rather than a permanent refusal.
func TestReceiveVPNInventory_BatchDedupAndLookupFailure(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, dev := setupProbeAndDevice(t, db)
	send := func(batchID string, tunnels []string, at time.Time) int {
		body := fmt.Sprintf(`{"device_id":%d,"source":"snmp","taken_at":%q,"tunnels":%s}`, dev.ID, at.UTC().Format(time.RFC3339Nano), jsonList(tunnels))
		return doRawProbeRequest(t, h.ReceiveVPNInventory, "POST", "/vpn-inventory", probe.ID, probe.RegistrationKey, body,
			map[string]string{"X-Probe-Batch-ID": batchID}).Code
	}
	t1 := time.Now().Add(-2 * time.Minute)
	if code := send("inv-1", []string{"A"}, t1); code != http.StatusOK {
		t.Fatalf("first send: %d", code)
	}
	// The same batch again, even with a different body, is a resend: ignored.
	if code := send("inv-1", []string{}, t1.Add(time.Minute)); code != http.StatusOK {
		t.Fatalf("resend: %d", code)
	}
	var in models.VPNInventory
	if err := db.Gorm().Take(&in).Error; err != nil {
		t.Fatal(err)
	}
	if in.PrevTakenAt != nil || in.Tunnels != `["A"]` {
		t.Fatalf("a deduped resend changed the stored listing: %+v", in)
	}

	// Ownership lookup failing (devices table gone) → 503, nothing stored.
	if err := db.Gorm().Exec(`DROP TABLE devices`).Error; err != nil {
		t.Fatal(err)
	}
	if code := send("inv-2", []string{}, t1.Add(2*time.Minute)); code != http.StatusServiceUnavailable {
		t.Fatalf("lookup failure: status %d, want 503", code)
	}
}

func jsonList(ns []string) string {
	q := make([]string, len(ns))
	for i, n := range ns {
		q[i] = fmt.Sprintf("%q", n)
	}
	return "[" + strings.Join(q, ",") + "]"
}

// A future taken_at is clamped to receipt time, like every row timestamp.
func TestReceiveVPNInventory_ClampsFutureTimestamp(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, dev := setupProbeAndDevice(t, db)
	future := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	w := doTestRequest(t, h.ReceiveVPNInventory, "POST", "/vpn-inventory", probe.ID, probe.RegistrationKey,
		map[string]interface{}{"device_id": dev.ID, "source": "snmp", "taken_at": future, "tunnels": []string{}})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var in models.VPNInventory
	if err := db.Gorm().Take(&in).Error; err != nil {
		t.Fatal(err)
	}
	if in.TakenAt.After(time.Now().Add(time.Second)) {
		t.Fatalf("taken_at %v was not clamped", in.TakenAt)
	}
}

func TestReceiveVPNStatuses_SourceTag(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, dev := setupProbeAndDevice(t, db)
	now := time.Now().UTC().Format(time.RFC3339)
	body := []map[string]interface{}{
		{"device_id": dev.ID, "tunnel_name": "A", "tunnel_type": "ipsec", "status": "up", "timestamp": now, "source": "snmp"},
		{"device_id": dev.ID, "tunnel_name": "B", "tunnel_type": "ipsec", "status": "unknown", "timestamp": now, "source": "ssh_config"},
		{"device_id": dev.ID, "tunnel_name": "C", "tunnel_type": "ipsec", "status": "up", "timestamp": now, "source": "bogus"},
		{"device_id": dev.ID, "tunnel_name": "D", "tunnel_type": "ipsec", "status": "up", "timestamp": now},
	}
	w := doTestRequest(t, h.ReceiveVPNStatuses, "POST", "/vpn-status", probe.ID, probe.RegistrationKey, body)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", w.Code, w.Body.String())
	}
	var rows []models.VPNStatus
	if err := db.Gorm().Order("tunnel_name").Find(&rows).Error; err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"A": "snmp", "B": "ssh_config", "C": "", "D": ""}
	if len(rows) != 4 {
		t.Fatalf("stored %d rows, want 4 — an unknown source must never refuse the batch", len(rows))
	}
	for _, r := range rows {
		if r.Source != want[r.TunnelName] {
			t.Errorf("%s: source = %q, want %q", r.TunnelName, r.Source, want[r.TunnelName])
		}
	}
}

func mapTunnels(t *testing.T, h *Handler) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, dev := range fetchVPNMap(t, h).Data {
		for _, tun := range dev.Tunnels {
			out[tun.TunnelName] = true
		}
	}
	return out
}

// The two prod shapes from 2026-11-29: "TEST" deleted by hand on one
// FortiGate (its SNMP rows stop) and "fwm-t14" rolled back by Firewall-Mon on
// the other. Both used to stay on the map for the full 3 h horizon.
func TestGetVPNMapData_DeletedTunnelsLeave(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, ha01 := setupProbeAndDevice(t, db)
	ha02 := makeFortiDevice(t, db, probe.ID, "10.0.5.254")
	now := time.Now()
	t0 := now.Add(-10 * time.Minute)
	seed := []models.VPNStatus{
		{DeviceID: ha01.ID, TunnelName: "TEST", Phase1Name: "TEST", TunnelType: "ipsec", Source: "snmp", Status: "down", RemoteIP: "203.0.113.22", Timestamp: t0},
		{DeviceID: ha01.ID, TunnelName: "KEEP", Phase1Name: "KEEP", TunnelType: "ipsec", Source: "snmp", Status: "up", RemoteIP: "203.0.113.23", Timestamp: now.Add(-time.Minute)},
		{DeviceID: ha02.ID, TunnelName: "fwm-t14", Phase1Name: "fwm-t14", TunnelType: "ipsec", Source: "snmp", Status: "down", RemoteIP: "203.0.113.155", Timestamp: t0},
	}
	if err := db.SaveVPNStatuses(seed); err != nil {
		t.Fatal(err)
	}
	before := mapTunnels(t, h)
	if !before["TEST"] || !before["fwm-t14"] || !before["KEEP"] {
		t.Fatalf("seed not on the map: %v", before)
	}

	// TEST: one listing without it is not enough...
	if err := db.SaveVPNInventory(ha01.ID, "snmp", t0, []string{"TEST", "KEEP"}, now); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveVPNInventory(ha01.ID, "snmp", now.Add(-2*time.Minute), []string{"KEEP"}, now); err != nil {
		t.Fatal(err)
	}
	if !mapTunnels(t, h)["TEST"] {
		t.Fatal("one listing without the tunnel must not remove it (debounce)")
	}
	// ...two are.
	if err := db.SaveVPNInventory(ha01.ID, "snmp", now.Add(-time.Minute), []string{"KEEP"}, now); err != nil {
		t.Fatal(err)
	}
	// fwm-t14: a tombstone ends it at once (written here directly; the real
	// writer is the rolled_back transition, covered in the database package).
	if err := db.Gorm().Create(&models.VPNTunnelTombstone{DeviceID: ha02.ID, Phase1Name: "fwm-t14", RemovedAt: now.Add(-5 * time.Minute)}).Error; err != nil {
		t.Fatal(err)
	}
	after := mapTunnels(t, h)
	if after["TEST"] || after["fwm-t14"] {
		t.Fatalf("deleted tunnels still on the map: %v", after)
	}
	if !after["KEEP"] {
		t.Fatal("a configured tunnel was removed")
	}
}
