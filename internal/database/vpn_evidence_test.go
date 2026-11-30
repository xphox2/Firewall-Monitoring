package database

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/config"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"
)

// The early ends of VPN evidence (vpn_evidence.go): a tunnel deleted from a
// device must stop being state as soon as that is PROVEN — by a Firewall-Mon
// rollback (tombstone) or by its own writer's complete listing — and never
// merely because it went unreported. Synthetic addresses only.

func names(ns ...string) map[string]bool {
	out := map[string]bool{}
	for _, n := range ns {
		out[strings.ToLower(n)] = true
	}
	return out
}

func tptr(t time.Time) *time.Time { return &t }

func evWith(now time.Time) *vpnEvidence {
	return &vpnEvidence{
		inv:   map[vpnInvKey]*vpnInvSnap{},
		tombs: map[uint][]vpnTomb{},
		now:   now,
		live:  func() (map[string]ProvisionedTunnelPair, error) { return nil, nil },
	}
}

func row(dev uint, name, p1, typ, source, status string, ts time.Time) models.VPNStatus {
	return models.VPNStatus{DeviceID: dev, TunnelName: name, Phase1Name: p1, TunnelType: typ, Source: source, Status: status, Timestamp: ts}
}

func droppedNames(drops []VPNDrop) []string {
	var out []string
	for _, d := range drops {
		out = append(out, d.TunnelName+"/"+d.Reason)
	}
	return out
}

func TestVPNEvidenceEnds_Rule1Tombstone(t *testing.T) {
	now := time.Now()
	removed := now.Add(-time.Minute)
	pair := ProvisionedTunnelPair{Name: "fwm-t14", A: 1, B: 2, ASubnets: []string{"10.0.5.0/24"}, BSubnets: []string{"10.0.25.0/24"}}
	cases := []struct {
		name string
		r    models.VPNStatus
		live map[string]ProvisionedTunnelPair
		want bool
	}{
		{"tunnel_name match, no source (old collector)", row(1, "fwm-t14", "", "ipsec", "", "down", removed.Add(-time.Second)), nil, true},
		{"phase1 match, case-insensitive", row(1, "p2-x", "FWM-T14", "ipsec", "snmp", "down", removed.Add(-time.Second)), nil, true},
		{"OPNsense child prefix", row(1, "fwm-t14:10.0.5.0-10.0.25.0", "", "ipsec", "", "down", removed.Add(-time.Second)), nil, true},
		{"equal to removed_at is dropped", row(1, "fwm-t14", "", "ipsec", "snmp", "down", removed), nil, true},
		{"row newer than the tombstone is kept (redeployed)", row(1, "fwm-t14", "", "ipsec", "snmp", "up", removed.Add(time.Second)), nil, false},
		{"other device kept", row(3, "fwm-t14", "", "ipsec", "snmp", "down", removed.Add(-time.Second)), nil, false},
		{"name prefix without colon kept", row(1, "fwm-t140", "", "ipsec", "snmp", "down", removed.Add(-time.Second)), nil, false},
		{"dial-up row matched by selectors", func() models.VPNStatus {
			r := row(1, "dialup-203.0.113.7", "", "ipsec-dialup", "snmp", "up", removed.Add(-time.Second))
			r.LocalSubnet, r.RemoteSubnet = "10.0.5.0/24", "10.0.25.0/24"
			return r
		}(), nil, true},
		{"dial-up row with other selectors kept", func() models.VPNStatus {
			r := row(1, "dialup-203.0.113.7", "", "ipsec-dialup", "snmp", "up", removed.Add(-time.Second))
			r.LocalSubnet, r.RemoteSubnet = "10.0.9.0/24", "10.0.25.0/24"
			return r
		}(), nil, false},
		{"dial-up row a LIVE tunnel also carries is kept", func() models.VPNStatus {
			r := row(1, "dialup-203.0.113.7", "", "ipsec-dialup", "snmp", "up", removed.Add(-time.Second))
			r.LocalSubnet, r.RemoteSubnet = "10.0.5.0/24", "10.0.25.0/24"
			return r
		}(), map[string]ProvisionedTunnelPair{"hub": {Name: "hub", A: 1, B: 4, ASubnets: []string{"10.0.5.0/24"}, BSubnets: []string{"10.0.25.0/24"}}}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			live := tc.live
			ev.live = func() (map[string]ProvisionedTunnelPair, error) { return live, nil }
			ev.tombs[1] = []vpnTomb{{phase1: "fwm-t14", removedAt: removed, pair: pair, hasPair: true}}
			kept, drops := vpnEvidenceEnds([]models.VPNStatus{tc.r}, ev)
			if got := len(kept) == 0; got != tc.want {
				t.Fatalf("dropped = %v, want %v (drops %v)", got, tc.want, droppedNames(drops))
			}
			if tc.want && (len(drops) != 1 || drops[0].Reason != VPNDropTombstone) {
				t.Fatalf("drops = %v, want one tombstone drop", droppedNames(drops))
			}
		})
	}
}

func TestVPNEvidenceEnds_Rule2Inventory(t *testing.T) {
	now := time.Now()
	t0 := now.Add(-10 * time.Minute)
	snmp := func(cur []string, curAt time.Time, prev []string, prevAt *time.Time, emptySince *time.Time) *vpnInvSnap {
		return &vpnInvSnap{takenAt: curAt, names: names(cur...), prevAt: prevAt, prevNames: names(prev...), emptySince: emptySince}
	}
	cases := []struct {
		name string
		r    models.VPNStatus
		inv  *vpnInvSnap
		want bool
	}{
		{"absent from both listings: dropped", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), true},
		{"absent from the current only: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"TEST"}, tptr(t0.Add(time.Minute)), nil), false},
		{"absent from the previous only: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp([]string{"TEST"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), false},
		{"listing taken at the row's own instant: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp([]string{"other"}, t0, []string{"other"}, tptr(t0.Add(-time.Minute)), nil), false},
		{"row newer than the previous listing: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0.Add(90*time.Second)),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), false},
		{"first-ever listing (no previous): kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), nil, nil, nil), false},
		{"case-insensitive name: kept", row(1, "test", "test", "ipsec", "snmp", "down", t0),
			snmp([]string{"TEST"}, t0.Add(2*time.Minute), []string{"Test"}, tptr(t0.Add(time.Minute)), nil), false},
		{"other writer's row (ssh_config) never dropped by an snmp listing", row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), false},
		{"untagged row (old collector) kept", row(1, "TEST", "TEST", "ipsec", "", "down", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), false},
		// A dial-up SESSION row absent from the last two SNMP polls has ended
		// (TestVPNEvidenceEnds_DialupSessionEnded): it leaves the readers, but
		// never as an inventory drop — see that test.
		{"dial-up session absent from two polls: ended, not kept", row(1, "dialup-203.0.113.9", "", "ipsec-dialup", "snmp", "up", t0),
			snmp([]string{"other"}, t0.Add(2*time.Minute), []string{"other"}, tptr(t0.Add(time.Minute)), nil), true},
		{"two empty listings under 10 min: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp(nil, t0.Add(2*time.Minute), nil, tptr(t0.Add(time.Minute)), tptr(now.Add(-5*time.Minute))), false},
		{"two empty listings over 10 min: dropped", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp(nil, t0.Add(2*time.Minute), nil, tptr(t0.Add(time.Minute)), tptr(now.Add(-11*time.Minute))), true},
		{"two empty listings with no empty_since: kept", row(1, "TEST", "TEST", "ipsec", "snmp", "down", t0),
			snmp(nil, t0.Add(2*time.Minute), nil, tptr(t0.Add(time.Minute)), nil), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			ev.inv[vpnInvKey{1, VPNSourceSNMP}] = tc.inv
			kept, drops := vpnEvidenceEnds([]models.VPNStatus{tc.r}, ev)
			if got := len(kept) == 0; got != tc.want {
				t.Fatalf("dropped = %v, want %v (drops %v)", got, tc.want, droppedNames(drops))
			}
		})
	}
}

// An SSH listing never drops an snmp row: the SSH config read omits
// policy-based tunnels that the SNMP base table lists.
func TestVPNEvidenceEnds_SSHListingNeverDropsSNMPRow(t *testing.T) {
	now := time.Now()
	t0 := now.Add(-time.Hour)
	ev := evWith(now)
	ev.inv[vpnInvKey{1, VPNSourceSSHConfig}] = &vpnInvSnap{takenAt: t0.Add(30 * time.Minute), names: names(), prevAt: tptr(t0.Add(15 * time.Minute)), prevNames: names(), emptySince: tptr(t0)}
	kept, _ := vpnEvidenceEnds([]models.VPNStatus{row(1, "POLICY-VPN", "POLICY-VPN", "ipsec", "snmp", "up", t0)}, ev)
	if len(kept) != 1 {
		t.Fatal("an SSH listing dropped an snmp row")
	}
}

func TestVPNEvidenceEnds_Rule2bSibling(t *testing.T) {
	now := time.Now()
	s0 := now.Add(-20 * time.Minute) // last SNMP sighting
	snmpGone := &vpnInvSnap{takenAt: now.Add(-time.Minute), names: names("other"), prevAt: tptr(now.Add(-2 * time.Minute)), prevNames: names("other")}
	cases := []struct {
		name string
		c    models.VPNStatus
		ssh  *vpnInvSnap
		want bool // config row dropped
	}{
		{"sibling config row older than the last SNMP sighting: dropped",
			row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)), nil, true},
		{"phase1 differs (dial-up instance HUB_0 vs parent HUB): kept",
			row(1, "TEST", "TEST_0", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)), nil, false},
		{"config row newer than the last SNMP sighting: kept",
			row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(5*time.Minute)), nil, false},
		{"SSH listing taken after the sighting still lists it: kept",
			row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)),
			&vpnInvSnap{takenAt: s0.Add(7 * time.Minute), names: names("test")}, false},
		{"SSH PREVIOUS listing taken after the sighting lists it: kept",
			row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)),
			&vpnInvSnap{takenAt: s0.Add(22 * time.Minute), names: names(), prevAt: tptr(s0.Add(7 * time.Minute)), prevNames: names("TEST")}, false},
		{"SSH listing before the sighting does not save it: dropped",
			row(1, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)),
			&vpnInvSnap{takenAt: s0.Add(-time.Minute), names: names("TEST")}, true},
		{"case-insensitive sibling: dropped",
			row(1, "test", "test", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute)), nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			ev.inv[vpnInvKey{1, VPNSourceSNMP}] = snmpGone
			if tc.ssh != nil {
				ev.inv[vpnInvKey{1, VPNSourceSSHConfig}] = tc.ssh
			}
			s := row(1, "TEST", "TEST", "ipsec", "snmp", "down", s0)
			kept, drops := vpnEvidenceEnds([]models.VPNStatus{s, tc.c}, ev)
			cfgKept := false
			for _, k := range kept {
				if k.Source == VPNSourceSSHConfig {
					cfgKept = true
				}
			}
			if cfgKept == tc.want {
				t.Fatalf("config row dropped = %v, want %v (drops %v)", !cfgKept, tc.want, droppedNames(drops))
			}
		})
	}
}

// The bounds are anchored to the LAST SNMP sighting, which does not move: an
// SSH read after SNMP lost the tunnel keeps it visible for as long as SSH keeps
// listing it — not only for the two minutes until the SNMP listings roll past.
func TestVPNEvidenceEnds_Rule2bSSHConfirmationPersists(t *testing.T) {
	now := time.Now()
	s0 := now.Add(-40 * time.Minute)
	snmp := row(1, "VPN-A", "VPN-A", "ipsec", "snmp", "down", s0)
	// The SSH read 7 minutes after SNMP lost it listed the tunnel.
	cfg := row(1, "VPN-A", "VPN-A", "ipsec", "ssh_config", "unknown", s0.Add(7*time.Minute))
	for cycle := 2; cycle <= 30; cycle++ {
		ev := evWith(now)
		curAt := s0.Add(time.Duration(cycle) * time.Minute)
		ev.inv[vpnInvKey{1, VPNSourceSNMP}] = &vpnInvSnap{takenAt: curAt, names: names(), prevAt: tptr(curAt.Add(-time.Minute)), prevNames: names(), emptySince: tptr(s0.Add(-time.Hour))}
		ev.inv[vpnInvKey{1, VPNSourceSSHConfig}] = &vpnInvSnap{takenAt: s0.Add(7 * time.Minute), names: names("VPN-A"), prevAt: tptr(s0.Add(-8 * time.Minute)), prevNames: names("VPN-A")}
		kept, _ := vpnEvidenceEnds([]models.VPNStatus{snmp, cfg}, ev)
		merged := mergeVPNWriters(kept)
		if len(merged) != 1 {
			t.Fatalf("SNMP cycle %d: the SSH-confirmed tunnel vanished (merged %d rows)", cycle, len(merged))
		}
	}
}

// A dial-up hub's config row (no snmp sibling) is never dropped by the SNMP
// listing, which does not list dial-up tunnels.
func TestVPNEvidenceEnds_ConfigRowWithoutSNMPSiblingKept(t *testing.T) {
	now := time.Now()
	ev := evWith(now)
	ev.inv[vpnInvKey{1, VPNSourceSNMP}] = &vpnInvSnap{takenAt: now.Add(-time.Minute), names: names("other"), prevAt: tptr(now.Add(-2 * time.Minute)), prevNames: names("other")}
	kept, _ := vpnEvidenceEnds([]models.VPNStatus{row(1, "HUB-p2", "HUB", "ipsec", "ssh_config", "unknown", now.Add(-20*time.Minute))}, ev)
	if len(kept) != 1 {
		t.Fatal("a config row with no SNMP sibling was dropped by the SNMP listing")
	}
}

func TestVPNRemovedTunnels_OnlyGoneTunnels(t *testing.T) {
	drops := []VPNDrop{
		{DeviceID: 1, TunnelName: "A", Reason: VPNDropRemovedFromConfig},
		{DeviceID: 1, TunnelName: "A", Reason: VPNDropTombstone},
		{DeviceID: 1, TunnelName: "B", Reason: VPNDropRemovedFromConfig},
	}
	kept := []models.VPNStatus{{DeviceID: 1, TunnelName: "b"}} // B survives through its config row
	got := vpnRemovedTunnels(drops, kept)
	if len(got) != 1 || got[0].TunnelName != "A" || got[0].Reason != VPNDropTombstone {
		t.Fatalf("removed = %+v, want only A with the tombstone reason (B still has a kept row)", got)
	}
}

// --- storage ----------------------------------------------------------------

func loadInv(t *testing.T, d *Database, dev uint, src string) models.VPNInventory {
	t.Helper()
	var in models.VPNInventory
	if err := d.Gorm().Where("device_id = ? AND source = ?", dev, src).Take(&in).Error; err != nil {
		t.Fatalf("load inventory: %v", err)
	}
	return in
}

func TestSaveVPNInventory_RotatesAndIgnoresReplays(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	t1 := now.Add(-3 * time.Minute)
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t1, []string{"A", "B"}, now); err != nil {
		t.Fatal(err)
	}
	in := loadInv(t, d, 1, VPNSourceSNMP)
	if in.PrevTakenAt != nil || in.EmptySince != nil {
		t.Fatalf("first listing: prev/empty_since must be unset, got %+v", in)
	}
	t2 := t1.Add(time.Minute)
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t2, []string{"A"}, now); err != nil {
		t.Fatal(err)
	}
	in = loadInv(t, d, 1, VPNSourceSNMP)
	if in.PrevTakenAt == nil || !in.PrevTakenAt.Equal(t1) || in.PrevTunnels != `["A","B"]` || in.Tunnels != `["A"]` {
		t.Fatalf("rotation wrong: %+v", in)
	}
	// A replay of an older or equal listing changes nothing.
	for _, at := range []time.Time{t1, t2} {
		if err := d.SaveVPNInventory(1, VPNSourceSNMP, at, []string{}, now); err != nil {
			t.Fatal(err)
		}
	}
	if got := loadInv(t, d, 1, VPNSourceSNMP); got.Tunnels != `["A"]` || !got.TakenAt.Equal(t2) {
		t.Fatalf("a replayed listing changed stored state: %+v", got)
	}
	// Sources are independent.
	if err := d.SaveVPNInventory(1, VPNSourceSSHConfig, t1, []string{"A"}, now); err != nil {
		t.Fatal(err)
	}
	if got := loadInv(t, d, 1, VPNSourceSNMP); got.Tunnels != `["A"]` {
		t.Fatal("an SSH listing overwrote the SNMP one")
	}
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t2.Add(time.Minute), nil, now); err == nil {
		t.Fatal("a nil list must be refused: it is not an empty listing")
	}
}

func TestSaveVPNInventory_EmptySince(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	t1 := now.Add(-5 * time.Minute)
	steps := []struct {
		at      time.Time
		tunnels []string
		srvNow  time.Time
		want    *time.Time
	}{
		{t1, []string{"A"}, now.Add(-4 * time.Minute), nil},
		{t1.Add(time.Minute), []string{}, now.Add(-3 * time.Minute), tptr(now.Add(-3 * time.Minute))},
		{t1.Add(2 * time.Minute), []string{}, now.Add(-2 * time.Minute), tptr(now.Add(-3 * time.Minute))}, // keeps the first
		{t1.Add(3 * time.Minute), []string{"A"}, now.Add(-time.Minute), nil},
	}
	for i, st := range steps {
		if err := d.SaveVPNInventory(1, VPNSourceSNMP, st.at, st.tunnels, st.srvNow); err != nil {
			t.Fatal(err)
		}
		got := loadInv(t, d, 1, VPNSourceSNMP).EmptySince
		switch {
		case st.want == nil && got != nil:
			t.Fatalf("step %d: empty_since = %v, want cleared", i, got)
		case st.want != nil && (got == nil || got.Unix() != st.want.Unix()):
			t.Fatalf("step %d: empty_since = %v, want %v", i, got, st.want)
		}
	}
}

// --- readers ----------------------------------------------------------------

func seedVPN(t *testing.T, d *Database, rows ...models.VPNStatus) {
	t.Helper()
	if err := d.SaveVPNStatuses(rows); err != nil {
		t.Fatalf("seed: %v", err)
	}
}

// The TEST shape from prod: a hand-deleted FortiGate tunnel whose SNMP rows
// stop. Two listings without it drop it from every reader, and only proven
// removals are reported for alert resolution.
func TestVPNReaders_InventoryDropsDeletedTunnel(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	t0 := now.Add(-5 * time.Minute)
	seedVPN(t, d,
		row(10, "TEST", "TEST", "ipsec", "snmp", "down", t0),
		row(10, "VPN-B", "VPN-B", "ipsec", "snmp", "up", now.Add(-time.Minute)),
	)
	if err := d.SaveVPNInventory(10, VPNSourceSNMP, t0, []string{"TEST", "VPN-B"}, now); err != nil {
		t.Fatal(err)
	}
	// One listing without TEST: not yet (debounce).
	if err := d.SaveVPNInventory(10, VPNSourceSNMP, now.Add(-2*time.Minute), []string{"VPN-B"}, now); err != nil {
		t.Fatal(err)
	}
	if rows, _ := d.GetLatestVPNStatuses(10); len(rows) != 2 {
		t.Fatalf("one listing without the tunnel must not drop it: %d rows", len(rows))
	}
	if err := d.SaveVPNInventory(10, VPNSourceSNMP, now.Add(-time.Minute), []string{"VPN-B"}, now); err != nil {
		t.Fatal(err)
	}
	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil || len(rows) != 1 || rows[0].TunnelName != "VPN-B" {
		t.Fatalf("GetLatestVPNStatuses = %+v, %v — want only VPN-B", rows, err)
	}
	up, total, err := d.GetVPNTunnelCounts(10)
	if err != nil || total != 1 || up != 1 {
		t.Fatalf("GetVPNTunnelCounts = %d/%d, %v — the badge must drop what the map drops", up, total, err)
	}
	all, removed, err := d.GetAllLatestVPNStatusesWithDrops()
	if err != nil || len(all) != 1 {
		t.Fatalf("GetAllLatestVPNStatusesWithDrops = %d rows, %v", len(all), err)
	}
	if len(removed) != 1 || removed[0].TunnelName != "TEST" || removed[0].Reason != VPNDropRemovedFromConfig {
		t.Fatalf("removed = %+v, want TEST removed_from_config", removed)
	}
}

// Without any inventory or tombstone every reader behaves exactly as before:
// absence alone never removes anything.
func TestVPNReaders_NoEvidenceUnchanged(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	seedVPN(t, d, row(10, "TEST", "TEST", "ipsec", "snmp", "down", now.Add(-2*time.Hour)))
	rows, err := d.GetLatestVPNStatuses(10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("no evidence: want the row kept within the horizon, got %d (%v)", len(rows), err)
	}
	_, removed, _ := d.GetAllLatestVPNStatusesWithDrops()
	if len(removed) != 0 {
		t.Fatalf("no evidence must remove nothing, got %+v", removed)
	}
}

// The peer cross-fill enriches a tunnel's missing selectors from the peer
// device's rows. A peer tunnel whose evidence ended must not enrich anything —
// otherwise a rolled-back tunnel's subnets keep surfacing on the other end.
func TestGetLatestVPNStatuses_PeerCrossFillIgnoresEndedPeerTunnel(t *testing.T) {
	for _, tomb := range []bool{false, true} {
		d := NewDatabaseForTesting(t)
		g := d.Gorm()
		a := models.Device{Name: "fw-a", IPAddress: "10.0.5.254"}
		b := models.Device{Name: "fw-b", IPAddress: "10.0.25.5"}
		if err := g.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
		if err := g.Create(&b).Error; err != nil {
			t.Fatal(err)
		}
		if err := g.Create(&models.DeviceConnection{Name: "a-b", SourceDeviceID: a.ID, DestDeviceID: b.ID}).Error; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		seedVPN(t, d,
			row(a.ID, "to-b", "to-b", "ipsec", "snmp", "up", now.Add(-time.Minute)),
			func() models.VPNStatus {
				r := row(b.ID, "fwm-t14", "fwm-t14", "ipsec", "snmp", "down", now.Add(-5*time.Minute))
				r.RemoteIP, r.LocalSubnet, r.RemoteSubnet = "10.0.5.254", "10.0.25.0/24", "10.0.5.0/24"
				return r
			}(),
		)
		if tomb {
			if err := g.Create(&models.VPNTunnelTombstone{DeviceID: b.ID, Phase1Name: "fwm-t14", RemovedAt: now}).Error; err != nil {
				t.Fatal(err)
			}
		}
		rows, err := d.GetLatestVPNStatuses(a.ID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("tomb=%v: rows %+v, %v", tomb, rows, err)
		}
		if got := rows[0].SubnetsInferred; got == tomb {
			t.Fatalf("tomb=%v: SubnetsInferred = %v — an ended peer tunnel must not enrich, a live one must", tomb, got)
		}
	}
}

// --- tombstones ---------------------------------------------------------------

func tombIntent() *ipsec.TunnelIntent {
	m, _ := ipsec.PresetByName(ipsec.ProfileModern)
	return &ipsec.TunnelIntent{
		Name: "fwm-t14", Enabled: true, IKEVersion: m.IKEVersion, Mode: ipsec.ModeRouteBased,
		IKE: m.IKE, ESP: m.ESP, IKELifetimeSecs: m.IKELifetimeSecs, PSK: "s3cretPSKvalue012345",
		VTISubnet: "169.254.1.56/30",
		Ends: [2]ipsec.EndpointSpec{
			{DeviceID: 9, Vendor: "fortigate", PeerIP: "203.0.113.1", ProtectedSubnets: []string{"10.0.5.0/24"}},
			{DeviceID: 10, Vendor: "fortigate", PeerIP: "203.0.113.155", ProtectedSubnets: []string{"10.0.25.0/24"}},
		},
	}
}

func mkRollingBack(t *testing.T, d *Database) *models.IPSecTunnel {
	t.Helper()
	m, err := IPSecIntentToModel(tombIntent())
	if err != nil {
		t.Fatal(err)
	}
	m.Status = IPSecRollbackStatusRollingBack
	if err := d.CreateIPSecTunnel(m); err != nil {
		t.Fatal(err)
	}
	return m
}

func tombstones(t *testing.T, d *Database) []models.VPNTunnelTombstone {
	t.Helper()
	var out []models.VPNTunnelTombstone
	if err := d.Gorm().Order("device_id").Find(&out).Error; err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTombstones_WrittenWithRolledBackClearedOnDeploy(t *testing.T) {
	d := NewDatabaseForTesting(t)
	m := mkRollingBack(t, d)

	// A transition that loses its guard writes nothing.
	if err := d.TransitionIPSecDeploy(m.ID, []string{"degraded"}, IPSecRollbackStatusRolledBack, "", "", false, nil); err == nil {
		t.Fatal("a guarded transition from the wrong status must fail")
	}
	if got := tombstones(t, d); len(got) != 0 {
		t.Fatalf("a lost transition wrote tombstones: %+v", got)
	}

	if err := d.TransitionIPSecDeploy(m.ID, []string{IPSecRollbackStatusRollingBack}, IPSecRollbackStatusRolledBack, "", "", false, nil); err != nil {
		t.Fatal(err)
	}
	got := tombstones(t, d)
	if len(got) != 2 || got[0].DeviceID != 9 || got[1].DeviceID != 10 || got[0].Phase1Name != "fwm-t14" {
		t.Fatalf("tombstones = %+v, want one per end", got)
	}
	var pair ProvisionedTunnelPair
	if err := json.Unmarshal([]byte(got[0].Selectors), &pair); err != nil || len(pair.ASubnets) != 1 || pair.ASubnets[0] != "10.0.5.0/24" {
		t.Fatalf("selectors = %q (%v), want the tunnel's pair", got[0].Selectors, err)
	}

	// Every reader drops the tunnel's rows at once, whatever wrote them.
	seedVPN(t, d,
		row(9, "fwm-t14", "fwm-t14", "ipsec", "snmp", "down", got[0].RemovedAt.Add(-time.Minute)),
		row(10, "fwm-t14", "fwm-t14", "ipsec", "", "down", got[1].RemovedAt.Add(-time.Minute)),
	)
	if rows, _ := d.GetLatestVPNStatuses(9); len(rows) != 0 {
		t.Fatalf("a rolled-back tunnel is still a current tunnel: %+v", rows)
	}
	_, removed, _ := d.GetAllLatestVPNStatusesWithDrops()
	if len(removed) != 2 || removed[0].Reason != VPNDropTombstone {
		t.Fatalf("removed = %+v, want both ends, tombstone", removed)
	}

	// Redeploying clears them, and new rows show again.
	if err := d.TransitionIPSecDeploy(m.ID, []string{IPSecRollbackStatusRolledBack}, "deploying", "", "", false, nil); err != nil {
		t.Fatal(err)
	}
	if got := tombstones(t, d); len(got) != 0 {
		t.Fatalf("a redeploy must clear the tombstones, got %+v", got)
	}
	if rows, _ := d.GetLatestVPNStatuses(9); len(rows) != 1 {
		t.Fatalf("after a redeploy the tunnel's rows are state again: %d", len(rows))
	}
}

// --- migration on an existing database ---------------------------------------

// v85/v86 must work on a database created at the PRIOR schema: the baseline
// AutoMigrate (v1) already ran there and never adds a column or a table.
func TestMigrateV85V86_OnPriorSchema(t *testing.T) {
	d := NewDatabaseForTesting(t)
	g := d.Gorm()
	if err := g.Migrator().DropColumn(&models.VPNStatus{}, "source"); err != nil {
		t.Fatalf("drop column: %v", err)
	}
	if err := g.Migrator().DropTable(&models.VPNInventory{}, &models.VPNTunnelTombstone{}); err != nil {
		t.Fatalf("drop tables: %v", err)
	}
	if g.Migrator().HasColumn(&models.VPNStatus{}, "source") || g.Migrator().HasTable(&models.VPNInventory{}) {
		t.Fatal("the prior schema was not reproduced")
	}
	// A row written at the prior schema.
	if err := g.Exec(`INSERT INTO vpn_status (timestamp, device_id, tunnel_name, tunnel_type, status) VALUES (?, 1, 'OLD', 'ipsec', 'up')`, time.Now()).Error; err != nil {
		t.Fatalf("seed prior row: %v", err)
	}
	var list []migration
	for _, m := range registeredMigrations {
		if m.version == 85 || m.version == 86 {
			list = append(list, m)
		}
	}
	if len(list) != 2 {
		t.Fatalf("v85/v86 not registered: %d", len(list))
	}
	// runMigrationList creates schema_migrations and applies v85/v86 (the
	// test template never recorded them).
	if err := d.runMigrationList(list); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if !g.Migrator().HasColumn(&models.VPNStatus{}, "source") ||
		!g.Migrator().HasTable(&models.VPNInventory{}) || !g.Migrator().HasTable(&models.VPNTunnelTombstone{}) {
		t.Fatal("v85/v86 did not add the column and tables on an existing database")
	}
	rows, err := d.GetLatestVPNStatuses(1)
	if err != nil || len(rows) != 1 || rows[0].Source != "" {
		t.Fatalf("a prior-schema row must read back untagged: %+v, %v", rows, err)
	}
	// And it is idempotent.
	if err := d.migrateVPNStatusSource(); err != nil {
		t.Fatal(err)
	}
	if err := d.migrateVPNInventoriesTombstones(); err != nil {
		t.Fatal(err)
	}
}

// --- review round 2 -----------------------------------------------------------

// CleanupOldData prunes inventories nobody refreshed within the vpn_status
// retention window, and keeps fresh ones.
func TestCleanupOldData_PrunesStaleVPNInventories(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, now.Add(-41*24*time.Hour), []string{"A"}, now.Add(-40*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := d.SaveVPNInventory(2, VPNSourceSNMP, now.Add(-time.Hour), []string{"A"}, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := d.CleanupOldData(config.RetentionConfig{DefaultDays: 30, SyslogCriticalDays: 30, SyslogInfoDays: 7, FlowDays: 30}); err != nil {
		t.Fatal(err)
	}
	var devs []uint
	if err := d.Gorm().Model(&models.VPNInventory{}).Order("device_id").Pluck("device_id", &devs).Error; err != nil {
		t.Fatal(err)
	}
	if len(devs) != 1 || devs[0] != 2 {
		t.Fatalf("inventories left for devices %v, want only the fresh one (2)", devs)
	}
}

// End to end through the database: a stored listing's received_at (server
// time) reaches relistedAfter via loadVPNEvidence, so a lagging collector's
// row for a re-created tunnel survives the tombstone — and does not when the
// later listing does not name it.
func TestVPNReaders_TombstoneYieldsToStoredRelisting(t *testing.T) {
	for _, lists := range []bool{true, false} {
		d := NewDatabaseForTesting(t)
		now := time.Now()
		removed := now.Add(-10 * time.Minute)
		if err := d.Gorm().Create(&models.VPNTunnelTombstone{DeviceID: 9, Phase1Name: "fwm-t14", RemovedAt: removed}).Error; err != nil {
			t.Fatal(err)
		}
		// The collector's clock runs behind: its post-rollback row is stamped
		// before removed_at.
		seedVPN(t, d, row(9, "fwm-t14", "fwm-t14", "ipsec", "snmp", "up", removed.Add(-time.Minute)))
		listing := []string{"other"}
		if lists {
			listing = []string{"FWM-T14"}
		}
		// Received (server clock) after the rollback; taken_at on the lagging clock.
		if err := d.SaveVPNInventory(9, VPNSourceSNMP, removed.Add(-time.Minute), listing, now.Add(-time.Minute)); err != nil {
			t.Fatal(err)
		}
		rows, err := d.GetLatestVPNStatuses(9)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(rows) == 1; got != lists {
			t.Fatalf("listing names it=%v: row kept=%v", lists, got)
		}
	}
}

// --- review round 1 -----------------------------------------------------------

// A replayed identical listing whose taken_at carries nanoseconds must not
// rotate: PostgreSQL keeps microseconds, so compared at full precision the
// replay would read as newer than its own stored copy.
func TestSaveVPNInventory_NanosecondReplayDoesNotRotate(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now()
	at := time.Date(2026, 11, 29, 21, 0, 0, 123456789, time.UTC)
	for i := 0; i < 3; i++ {
		if err := d.SaveVPNInventory(1, VPNSourceSNMP, at, []string{"A"}, now); err != nil {
			t.Fatal(err)
		}
	}
	in := loadInv(t, d, 1, VPNSourceSNMP)
	if in.PrevTakenAt != nil {
		t.Fatalf("an identical replay rotated into prev_*: %+v", in)
	}
	if in.TakenAt.Nanosecond()%1000 != 0 {
		t.Fatalf("taken_at stored with sub-microsecond precision: %v", in.TakenAt)
	}
}

// When the provisioned pairs cannot be read, a dial-up row that a tombstoned
// tunnel's selectors match is KEPT: a live tunnel may carry it.
func TestVPNEvidenceEnds_LiveLookupErrorKeepsDialupRow(t *testing.T) {
	now := time.Now()
	ev := evWith(now)
	ev.live = func() (map[string]ProvisionedTunnelPair, error) { return nil, errors.New("db down") }
	ev.tombs[1] = []vpnTomb{{phase1: "fwm-t14", removedAt: now, hasPair: true,
		pair: ProvisionedTunnelPair{Name: "fwm-t14", A: 1, B: 2, ASubnets: []string{"10.0.5.0/24"}, BSubnets: []string{"10.0.25.0/24"}}}}
	r := row(1, "dialup-203.0.113.7", "", "ipsec-dialup", "snmp", "up", now.Add(-time.Minute))
	r.LocalSubnet, r.RemoteSubnet = "10.0.5.0/24", "10.0.25.0/24"
	if kept, _ := vpnEvidenceEnds([]models.VPNStatus{r}, ev); len(kept) != 1 {
		t.Fatal("a failed live-pair lookup dropped a dial-up row")
	}
	// A NAMED row is still ended by the tombstone: the lookup only guards the
	// selector match.
	if kept, _ := vpnEvidenceEnds([]models.VPNStatus{row(1, "fwm-t14", "fwm-t14", "ipsec", "snmp", "down", now.Add(-time.Minute))}, ev); len(kept) != 0 {
		t.Fatal("the named tunnel must still be ended")
	}
}

// A collector clock running behind can stamp a row reported AFTER the rollback
// with a time before removed_at. A listing the server received after the
// tombstone that names the tunnel proves it is back, so the tombstone yields;
// a later listing that does not name it does not.
func TestVPNEvidenceEnds_TombstoneYieldsToLaterRelisting(t *testing.T) {
	now := time.Now()
	removed := now.Add(-5 * time.Minute)
	lagging := row(1, "fwm-t14", "fwm-t14", "ipsec", "snmp", "up", removed.Add(-time.Minute)) // collector clock behind
	for _, tc := range []struct {
		name     string
		src      string
		listing  []string
		received time.Time
		wantKept bool
	}{
		{"SNMP listing received after the rollback names it", VPNSourceSNMP, []string{"fwm-t14"}, removed.Add(time.Minute), true},
		{"SSH listing received after the rollback names it (case-insensitive)", VPNSourceSSHConfig, []string{"FWM-T14"}, removed.Add(time.Minute), true},
		{"later listing without it: tombstone holds", VPNSourceSNMP, []string{"other"}, removed.Add(time.Minute), false},
		{"listing naming it but received before the rollback: tombstone holds", VPNSourceSNMP, []string{"fwm-t14"}, removed.Add(-time.Minute), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			ev.tombs[1] = []vpnTomb{{phase1: "fwm-t14", removedAt: removed}}
			ev.inv[vpnInvKey{1, tc.src}] = &vpnInvSnap{takenAt: tc.received, names: names(tc.listing...), receivedAt: tc.received}
			kept, _ := vpnEvidenceEnds([]models.VPNStatus{lagging}, ev)
			if got := len(kept) == 1; got != tc.wantKept {
				t.Fatalf("kept = %v, want %v", got, tc.wantKept)
			}
		})
	}
}

// Rule 2b inside the peer cross-fill: the peer's SSH config row carries the
// selectors, its SNMP sibling none. The sibling must still reach the drop
// rules, or a removed tunnel's config row keeps enriching the other end.
func TestGetLatestVPNStatuses_PeerCrossFillSeesSubnetlessSNMPSibling(t *testing.T) {
	for _, gone := range []bool{false, true} {
		d := NewDatabaseForTesting(t)
		g := d.Gorm()
		a := models.Device{Name: "fw-a", IPAddress: "10.0.5.254"}
		b := models.Device{Name: "fw-b", IPAddress: "10.0.25.5"}
		if err := g.Create(&a).Error; err != nil {
			t.Fatal(err)
		}
		if err := g.Create(&b).Error; err != nil {
			t.Fatal(err)
		}
		if err := g.Create(&models.DeviceConnection{Name: "a-b", SourceDeviceID: a.ID, DestDeviceID: b.ID}).Error; err != nil {
			t.Fatal(err)
		}
		now := time.Now()
		s0 := now.Add(-20 * time.Minute)
		cfg := row(b.ID, "TEST", "TEST", "ipsec", "ssh_config", "unknown", s0.Add(-5*time.Minute))
		cfg.RemoteIP, cfg.LocalSubnet, cfg.RemoteSubnet = "10.0.5.254", "10.0.25.0/24", "10.0.5.0/24"
		seedVPN(t, d,
			row(a.ID, "to-b", "to-b", "ipsec", "snmp", "up", now.Add(-time.Minute)),
			row(b.ID, "TEST", "TEST", "ipsec", "snmp", "down", s0), // no selectors
			cfg,
		)
		if gone {
			for _, at := range []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Minute)} {
				if err := d.SaveVPNInventory(b.ID, VPNSourceSNMP, at, []string{"other"}, now); err != nil {
					t.Fatal(err)
				}
			}
		}
		rows, err := d.GetLatestVPNStatuses(a.ID)
		if err != nil || len(rows) != 1 {
			t.Fatalf("gone=%v: rows %+v, %v", gone, rows, err)
		}
		if got := rows[0].SubnetsInferred; got == gone {
			t.Fatalf("gone=%v: SubnetsInferred = %v — the removed tunnel's config row must not enrich, a live one must", gone, got)
		}
	}
}

// A FortiGate dial-up row is a SESSION: the collector stamps every poll's rows
// and its SNMP inventory with the same time, so a connected peer's row always
// carries the latest listing's taken_at. A row older than the last TWO listings
// was absent from both polls — the peer left — and must stop being served as
// "up" (it used to stay for the whole 3 h horizon: a dropped provisioned
// dial-up tunnel stayed green, owner report 2026-11-30). It is not a deleted
// tunnel, so it never enters the drops (the removed set / alert resolution).
func TestVPNEvidenceEnds_DialupSessionEnded(t *testing.T) {
	now := time.Now()
	t0 := now.Add(-10 * time.Minute)
	inv := func(curAt time.Time, prevAt *time.Time) *vpnInvSnap {
		return &vpnInvSnap{takenAt: curAt, names: names(), prevAt: prevAt, prevNames: names()}
	}
	session := row(1, "dialup-203.0.113.9", "", "ipsec-dialup", "snmp", "up", t0)
	cases := []struct {
		name  string
		r     models.VPNStatus
		inv   *vpnInvSnap
		ended bool
	}{
		{"absent from the last two polls: ended", session, inv(t0.Add(2*time.Minute), tptr(t0.Add(time.Minute))), true},
		{"in the previous poll (one dial-up walk missed): kept", session, inv(t0.Add(time.Minute), tptr(t0)), false},
		{"in the current poll: kept", session, inv(t0, tptr(t0.Add(-time.Minute))), false},
		{"first-ever listing (no previous): kept", session, inv(t0.Add(2*time.Minute), nil), false},
		// A collector clock AHEAD of the server: the rows and the listing of one
		// poll are clamped to their own arrival times, the listing a couple of
		// seconds later. That same-poll listing must not count as a miss, so one
		// silent dial-up walk failure (the next poll) still keeps the session.
		{"clock ahead, same-poll listing 2s later + one missed walk: kept", session,
			inv(t0.Add(62*time.Second), tptr(t0.Add(2*time.Second))), false},
		{"clock ahead, two missed walks: ended", session,
			inv(t0.Add(122*time.Second), tptr(t0.Add(62*time.Second))), true},
		{"untagged session row (old collector): kept", row(1, "dialup-203.0.113.9", "", "ipsec-dialup", "", "up", t0),
			inv(t0.Add(2*time.Minute), tptr(t0.Add(time.Minute))), false},
		{"another device's listing proves nothing", row(2, "dialup-203.0.113.9", "", "ipsec-dialup", "snmp", "up", t0),
			inv(t0.Add(2*time.Minute), tptr(t0.Add(time.Minute))), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			ev.inv[vpnInvKey{1, VPNSourceSNMP}] = tc.inv
			kept, drops := vpnEvidenceEnds([]models.VPNStatus{tc.r}, ev)
			if got := len(kept) == 0; got != tc.ended {
				t.Fatalf("ended = %v, want %v", got, tc.ended)
			}
			if len(drops) != 0 {
				t.Fatalf("an ended dial-up session must never be a drop (it is not a deleted tunnel); drops = %v", droppedNames(drops))
			}
		})
	}

	// Without any SNMP listing for the device, nothing is known: kept.
	ev := evWith(now)
	ev.inv[vpnInvKey{1, VPNSourceSSHConfig}] = inv(t0.Add(2*time.Minute), tptr(t0.Add(time.Minute)))
	if kept, _ := vpnEvidenceEnds([]models.VPNStatus{session}, ev); len(kept) != 1 {
		t.Fatal("an SSH listing must not end a dial-up session; only the SNMP poll that walks the dial-up table can")
	}
}
