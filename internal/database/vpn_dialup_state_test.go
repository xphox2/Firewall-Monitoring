package database

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// A provisioned FortiGate dial-up tunnel reaches the readers as two unrelated
// rows on the dial-up server: the SSH config row (provisioned name, no
// liveness) and one SNMP "dialup-<peer-ip>" instance row per connected peer.
// The writer merge pairs by name, so the config row stayed "unknown" — drawn as
// a gray tunnel beside the green instance (owner report, 2026-11-30, fwm-t15
// hub ↔ far end). attachDialupInstanceState closes that gap; these pin it.

// seedProvisionedTunnel records a deployed tunnel whose intent carries the two
// ends' protected subnets — what GetProvisionedTunnelPairs reads.
func seedProvisionedTunnel(t *testing.T, d *Database, name string, a, b uint, aNet, bNet string) {
	t.Helper()
	intent := fmt.Sprintf(`{"name":%q,"ends":[{"device_id":%d,"vendor":"fortigate","protected_subnets":[%q]},{"device_id":%d,"vendor":"fortigate","protected_subnets":[%q]}]}`,
		name, a, aNet, b, bNet)
	if err := d.Gorm().Create(&models.IPSecTunnel{
		Name: name, Status: "up", ADeviceID: a, BDeviceID: b,
		AVendor: "fortigate", BVendor: "fortigate", IntentJSON: intent,
	}).Error; err != nil {
		t.Fatalf("seed tunnel %s: %v", name, err)
	}
}

func saveVPN(t *testing.T, d *Database, rows ...models.VPNStatus) {
	t.Helper()
	if err := d.SaveVPNStatuses(rows); err != nil {
		t.Fatalf("seed vpn rows: %v", err)
	}
}

// haDialupConfig / haDialupInstance are the live hub-side rows, scrubbed.
func haDialupConfig(ts time.Time) models.VPNStatus {
	return models.VPNStatus{
		DeviceID: 10, TunnelName: "fwm-t15", Phase1Name: "fwm-t15", TunnelType: "ipsec",
		Source: "ssh_config", Status: "unknown", InterfaceName: `"port3"`,
		LocalSubnet: "192.168.25.0/24", RemoteSubnet: "192.168.5.0/24", Timestamp: ts,
	}
}

func haDialupInstance(ts time.Time) models.VPNStatus {
	return models.VPNStatus{
		DeviceID: 10, TunnelName: "dialup-198.51.100.7", TunnelType: "ipsec-dialup",
		Source: "snmp", Status: "up", RemoteIP: "198.51.100.7",
		LocalSubnet: "192.168.25.0/24", RemoteSubnet: "192.168.5.0/32",
		BytesIn: 5000, BytesOut: 7000, Timestamp: ts,
	}
}

func rowNamed(t *testing.T, rows []models.VPNStatus, dev uint, name string) models.VPNStatus {
	t.Helper()
	for _, r := range rows {
		if r.DeviceID == dev && r.TunnelName == name {
			return r
		}
	}
	t.Fatalf("no row %q on device %d in %d rows", name, dev, len(rows))
	return models.VPNStatus{}
}

// THE OWNER'S CASE, through every reader: the config row takes the instance's
// "up", marked inferred and stamped with the instance's time; the instance and
// the far end are untouched; and the badge agrees with the page.
func TestDialupState_ProvisionedConfigRowTakesInstanceUp_AllReaders(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	seedProvisionedTunnel(t, d, "fwm-t15", 10, 9, "192.168.25.0/24", "192.168.5.0/24")
	instTS := now.Add(-40 * time.Second)
	saveVPN(t, d,
		haDialupConfig(now.Add(-12*time.Minute)),
		haDialupInstance(instTS),
		models.VPNStatus{DeviceID: 9, TunnelName: "fwm-t15", Phase1Name: "fwm-t15", TunnelType: "ipsec",
			Source: "snmp", Status: "up", RemoteIP: "203.0.113.5", BytesIn: 1, Timestamp: now.Add(-30 * time.Second)},
	)

	check := func(reader string, rows []models.VPNStatus) {
		t.Helper()
		cfg := rowNamed(t, rows, 10, "fwm-t15")
		if cfg.Status != "up" || !cfg.StatusInferred {
			t.Errorf("%s: config row status=%q inferred=%v, want up/true — the gray row the owner reported",
				reader, cfg.Status, cfg.StatusInferred)
		}
		if !cfg.Timestamp.Equal(instTS) {
			t.Errorf("%s: config row timestamp = %v, want the instance's %v (the liveness evidence)",
				reader, cfg.Timestamp, instTS)
		}
		if cfg.BytesIn != 0 || cfg.BytesOut != 0 {
			t.Errorf("%s: counters were copied onto the config row; they belong to the instance", reader)
		}
		inst := rowNamed(t, rows, 10, "dialup-198.51.100.7")
		if inst.TunnelType != "ipsec-dialup" || inst.Status != "up" || inst.StatusInferred {
			t.Errorf("%s: the dial-up instance must stay a plain dial-up row, got %+v", reader, inst)
		}
		far := rowNamed(t, rows, 9, "fwm-t15")
		if far.StatusInferred {
			t.Errorf("%s: the far end's own state row must never be marked inferred", reader)
		}
	}

	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil {
		t.Fatal(err)
	}
	rows9, err := d.GetLatestVPNStatuses(9)
	if err != nil {
		t.Fatal(err)
	}
	check("GetLatestVPNStatuses", append(rows, rows9...))

	all, err := d.GetAllLatestVPNStatuses()
	if err != nil {
		t.Fatal(err)
	}
	check("GetAllLatestVPNStatuses", all)

	up, total, err := d.GetVPNTunnelCounts(10)
	if err != nil {
		t.Fatal(err)
	}
	if up != 2 || total != 2 {
		t.Errorf("GetVPNTunnelCounts(hub) = %d/%d, want 2/2 — the badge must agree with the page", up, total)
	}
}

// A dial-up row is one entry per PEER, narrowed to one arbitrary selector, and
// same-named instances (one gateway) collapse in the merge. So inheritance is
// TUNNEL level: every config row of the tunnel inherits, whichever instance row
// survived, in either insert order. A per-path selector test left all but one
// path gray and let the green one move between reads.
func TestDialupState_MultiPathTunnelEveryConfigRowInherits(t *testing.T) {
	for _, order := range []string{"config-first", "instances-first"} {
		t.Run(order, func(t *testing.T) {
			d := NewDatabaseForTesting(t)
			now := time.Now()
			// 2x2 intent collapsed to the supernets the matcher reads.
			seedProvisionedTunnel(t, d, "fwm-t20", 10, 9, "10.20.0.0/16", "10.30.0.0/16")
			cfg := []models.VPNStatus{
				{DeviceID: 10, TunnelName: "fwm-t20-p1", Phase1Name: "fwm-t20", TunnelType: "ipsec", Source: "ssh_config",
					Status: "unknown", LocalSubnet: "10.20.1.0/24", RemoteSubnet: "10.30.1.0/24", Timestamp: now.Add(-5 * time.Minute)},
				{DeviceID: 10, TunnelName: "fwm-t20-p2", Phase1Name: "fwm-t20", TunnelType: "ipsec", Source: "ssh_config",
					Status: "unknown", LocalSubnet: "10.20.2.0/24", RemoteSubnet: "10.30.2.0/24", Timestamp: now.Add(-5 * time.Minute)},
			}
			ts := now.Add(-20 * time.Second)
			inst := []models.VPNStatus{
				{DeviceID: 10, TunnelName: "dialup-198.51.100.9", TunnelType: "ipsec-dialup", Source: "snmp", Status: "up",
					RemoteIP: "198.51.100.9", LocalSubnet: "10.20.1.0/24", RemoteSubnet: "10.30.1.5/32", Timestamp: ts},
				{DeviceID: 10, TunnelName: "dialup-198.51.100.9", TunnelType: "ipsec-dialup", Source: "snmp", Status: "up",
					RemoteIP: "198.51.100.9", LocalSubnet: "10.20.2.0/24", RemoteSubnet: "10.30.2.5/32", Timestamp: ts},
			}
			if order == "config-first" {
				saveVPN(t, d, append(cfg, inst...)...)
			} else {
				saveVPN(t, d, append(inst, cfg...)...)
			}
			rows, err := d.GetLatestVPNStatuses(10)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"fwm-t20-p1", "fwm-t20-p2"} {
				if r := rowNamed(t, rows, 10, name); r.Status != "up" || !r.StatusInferred {
					t.Errorf("%s: status=%q inferred=%v, want up/true — every path of a connected dial-up tunnel is up",
						name, r.Status, r.StatusInferred)
				}
			}
		})
	}
}

// Fresh vs stale, paired: the collector hardcodes dial-up rows "up" and a
// disconnected peer's last row is served until the grace horizon. Only a FRESH
// instance may lend its liveness — otherwise a dropped tunnel stays green for
// hours. The pair fails if either the step or its freshness gate is reverted.
func TestDialupState_OnlyAFreshInstanceLendsUp(t *testing.T) {
	d := NewDatabaseForTesting(t)
	seedProvisionedTunnel(t, d, "fwm-t15", 10, 9, "192.168.25.0/24", "192.168.5.0/24")
	now := time.Now()
	saveVPN(t, d, haDialupConfig(now.Add(-50*time.Minute)), haDialupInstance(now.Add(-45*time.Minute)))

	// At "now" the instance is 45 min old: past VPNEvidenceFresh, inside grace.
	stale, _, err := d.getAllLatestVPNStatusesWithDropsAt(now)
	if err != nil {
		t.Fatal(err)
	}
	if r := rowNamed(t, stale, 10, "fwm-t15"); r.Status != "unknown" || r.StatusInferred {
		t.Errorf("stale instance: config row status=%q inferred=%v, want unknown/false — a peer "+
			"that left 45 min ago must not keep the tunnel green", r.Status, r.StatusInferred)
	}

	// Same rows, read 30 minutes earlier: the instance is 15 min old, fresh.
	fresh, _, err := d.getAllLatestVPNStatusesWithDropsAt(now.Add(-30 * time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if r := rowNamed(t, fresh, 10, "fwm-t15"); r.Status != "up" || !r.StatusInferred {
		t.Errorf("fresh instance: config row status=%q inferred=%v, want up/true", r.Status, r.StatusInferred)
	}
}

// The precheck keeps the per-device badge query-free for every device that
// cannot need the step: no dial-up row, no provisioned lookup at all.
func TestDialupState_PrecheckSkipsTheLookupWithoutADialupRow(t *testing.T) {
	d := NewDatabaseForTesting(t)
	calls := 0
	d.provisionedPairsLoader = func() (map[string]ProvisionedTunnelPair, error) {
		calls++
		return d.GetProvisionedTunnelPairs()
	}
	now := time.Now()
	saveVPN(t, d,
		models.VPNStatus{DeviceID: 3, TunnelName: "HQ", Phase1Name: "HQ", TunnelType: "ipsec", Status: "unknown", Timestamp: now},
		models.VPNStatus{DeviceID: 3, TunnelName: "BR", Phase1Name: "BR", TunnelType: "ipsec", Status: "up", Timestamp: now},
	)
	if _, _, err := d.GetVPNTunnelCounts(3); err != nil {
		t.Fatal(err)
	}
	if calls != 0 {
		t.Fatalf("provisioned lookup ran %d times for a device with no dial-up row; want 0", calls)
	}

	// And it DOES run once a device carries both a config row and a dial-up row.
	saveVPN(t, d, models.VPNStatus{DeviceID: 3, TunnelName: "dialup-198.51.100.3", TunnelType: "ipsec-dialup",
		Status: "up", LocalSubnet: "10.0.0.0/24", RemoteSubnet: "10.1.0.1/32", Timestamp: now})
	if _, _, err := d.GetVPNTunnelCounts(3); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("provisioned lookup ran %d times for a candidate device; want 1", calls)
	}
}

// Name arm first: a dial-up row whose own NAME is a provisioned tunnel on this
// device belongs to that tunnel even when its selectors sit inside another.
func TestProvisionedTunnelFor_NameArmWinsOverSelectors(t *testing.T) {
	pp := map[string]ProvisionedTunnelPair{
		"fwm-a": {Name: "fwm-a", A: 10, B: 9, ASubnets: []string{"172.16.0.0/24"}, BSubnets: []string{"172.17.0.0/24"}},
		"fwm-b": {Name: "fwm-b", A: 10, B: 8, ASubnets: []string{"192.168.25.0/24"}, BSubnets: []string{"192.168.5.0/24"}},
	}
	row := models.VPNStatus{DeviceID: 10, TunnelName: "fwm-a", TunnelType: "ipsec-dialup",
		LocalSubnet: "192.168.25.0/24", RemoteSubnet: "192.168.5.9/32"}
	got, ok := ProvisionedTunnelFor(pp, row)
	if !ok || got.Name != "fwm-a" {
		t.Fatalf("got %q/%v, want fwm-a by name", got.Name, ok)
	}
	// Without the name, the selector arm places it.
	row.TunnelName = "dialup-198.51.100.7"
	if got, ok := ProvisionedTunnelFor(pp, row); !ok || got.Name != "fwm-b" {
		t.Fatalf("got %q/%v, want fwm-b by selectors", got.Name, ok)
	}
	// A non-dial-up row is never placed by selectors here.
	row.TunnelType = "ipsec"
	if _, ok := ProvisionedTunnelFor(pp, row); ok {
		t.Fatal("a non-dial-up row must not be attributed by selectors")
	}
}

// ---- Guards: these pass with or without the fix, by design. They pin the
// boundaries the fix must not cross. ----

// A genuine road-warrior stays a road-warrior: an UNPROVISIONED dial-up row
// (a production shape — not an endpoint of any provisioned tunnel) and an
// unrelated config row on its device are left exactly as reported.
func TestDialupState_Guard_UnprovisionedDialupUntouched(t *testing.T) {
	d := NewDatabaseForTesting(t)
	seedProvisionedTunnel(t, d, "fwm-t15", 10, 9, "192.168.25.0/24", "192.168.5.0/24")
	now := time.Now()
	saveVPN(t, d,
		models.VPNStatus{DeviceID: 4, TunnelName: "FCT-VPN", Phase1Name: "FCT-VPN", TunnelType: "ipsec",
			Status: "unknown", LocalSubnet: "0.0.0.0/0", RemoteSubnet: "10.212.134.0/24", Timestamp: now},
		models.VPNStatus{DeviceID: 4, TunnelName: "dialup-198.51.100.7", TunnelType: "ipsec-dialup", Status: "up",
			RemoteIP: "198.51.100.7", LocalSubnet: "192.168.35.0/24", RemoteSubnet: "192.168.5.0/32", Timestamp: now},
	)
	rows, err := d.GetLatestVPNStatuses(4)
	if err != nil {
		t.Fatal(err)
	}
	if r := rowNamed(t, rows, 4, "FCT-VPN"); r.Status != "unknown" || r.StatusInferred {
		t.Errorf("unprovisioned config row changed: %+v", r)
	}
	inst := rowNamed(t, rows, 4, "dialup-198.51.100.7")
	if inst.TunnelType != "ipsec-dialup" || inst.StatusInferred {
		t.Errorf("road-warrior row changed: %+v", inst)
	}
	if _, ok := ProvisionedTunnelFor(map[string]ProvisionedTunnelPair{
		"fwm-t15": {Name: "fwm-t15", A: 10, B: 9, ASubnets: []string{"192.168.25.0/24"}, BSubnets: []string{"192.168.5.0/24"}},
	}, inst); ok {
		t.Error("a non-endpoint's dial-up row was attributed to a provisioned tunnel")
	}
}

// A tie is refused: an instance whose selectors fit two provisioned tunnels on
// the device lends its liveness to neither.
func TestDialupState_Guard_AmbiguousInstanceLendsNothing(t *testing.T) {
	d := NewDatabaseForTesting(t)
	seedProvisionedTunnel(t, d, "fwm-t15", 10, 9, "192.168.25.0/24", "192.168.5.0/24")
	seedProvisionedTunnel(t, d, "fwm-t16", 10, 8, "192.168.0.0/16", "192.168.0.0/16")
	now := time.Now()
	saveVPN(t, d, haDialupConfig(now.Add(-time.Minute)), haDialupInstance(now))
	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil {
		t.Fatal(err)
	}
	if r := rowNamed(t, rows, 10, "fwm-t15"); r.Status != "unknown" || r.StatusInferred {
		t.Errorf("an ambiguous instance lent its liveness: %+v", r)
	}
}

// A failed provisioning lookup leaves every row exactly as the merge produced.
func TestDialupState_Guard_LookupErrorLeavesRowsUnchanged(t *testing.T) {
	d := NewDatabaseForTesting(t)
	d.provisionedPairsLoader = func() (map[string]ProvisionedTunnelPair, error) {
		return nil, errors.New("boom")
	}
	now := time.Now()
	saveVPN(t, d, haDialupConfig(now.Add(-time.Minute)), haDialupInstance(now))
	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil {
		t.Fatal(err)
	}
	if r := rowNamed(t, rows, 10, "fwm-t15"); r.Status != "unknown" || r.StatusInferred {
		t.Errorf("lookup error still changed the config row: %+v", r)
	}
}

// THE LIVE DROP, 2026-11-30 23:18 UTC: the hub's peer disconnected, so its
// dial-up instance stopped arriving while the hub kept polling (an empty SNMP
// listing every minute) and the far end reported the tunnel down. The instance's last
// row must stop being served as "up" once two SNMP polls have passed without
// it — otherwise the hub's config row inherits a stale "up" and the map keeps a
// dropped tunnel green. The fresh window alone (30 min) would not catch this.
func TestDialupState_DisconnectedPeerEndsWithinTwoPolls(t *testing.T) {
	d := NewDatabaseForTesting(t)
	seedProvisionedTunnel(t, d, "fwm-t15", 10, 9, "192.168.25.0/24", "192.168.5.0/24")
	now := time.Now()
	lastSeen := now.Add(-22 * time.Minute) // inside the 30-min fresh window
	saveVPN(t, d, haDialupConfig(now.Add(-14*time.Minute)), haDialupInstance(lastSeen))
	for _, at := range []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Minute)} {
		if err := d.SaveVPNInventory(10, VPNSourceSNMP, at, []string{}, at.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
	}

	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.TunnelName == "dialup-198.51.100.7" {
			t.Fatalf("the disconnected peer's session row is still served (status %q)", r.Status)
		}
	}
	if r := rowNamed(t, rows, 10, "fwm-t15"); r.Status != "unknown" || r.StatusInferred {
		t.Errorf("config row status=%q inferred=%v, want unknown/false — the peer left", r.Status, r.StatusInferred)
	}
	all, removed, err := d.GetAllLatestVPNStatusesWithDrops()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all {
		if r.TunnelName == "dialup-198.51.100.7" {
			t.Fatal("the fleet reader still serves the ended session")
		}
	}
	if len(removed) != 0 {
		t.Errorf("an ended session is not a deleted tunnel; removed = %+v", removed)
	}
	if up, total, _ := d.GetVPNTunnelCounts(10); up != 0 || total != 1 {
		t.Errorf("badge = %d/%d, want 0/1", up, total)
	}
}
