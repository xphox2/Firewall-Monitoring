package database

import (
	"sort"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/models"
)

// Rule TRANSITIONS, not just rule states. The live test on 2026-11-30 deleted
// two tunnels one after the other on a FortiGate: the listing went
// [b],[b] → [a],[a],[a] → [],[],… and the already-dropped b came back for the
// whole 10-minute empty debounce, because that debounce protected every row on
// the device. Each step below runs the real reader at the cycle's clock.

func keptOn(rows []models.VPNStatus, dev uint) string {
	var out []string
	for _, r := range rows {
		if r.DeviceID == dev {
			out = append(out, strings.ToLower(r.TunnelName))
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func removedOn(drops []VPNDrop, dev uint) string {
	seen := map[string]bool{}
	var out []string
	for _, d := range drops {
		n := strings.ToLower(d.TunnelName)
		if d.DeviceID == dev && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func TestVPNReaders_EmptyDebounceNeverRevivesADroppedTunnel(t *testing.T) {
	d := NewDatabaseForTesting(t)
	const dev = 9
	base := time.Now().UTC().Add(-40 * time.Minute).Truncate(time.Second)
	at := func(k int) time.Time { return base.Add(time.Duration(k) * time.Minute) }

	// SSH config siblings (no SSH inventory exists), each read in the cycle its
	// tunnel first appears: Rule 2b must follow the SNMP row through the
	// both-empty window too.
	sshRead := map[int]string{0: "e2e-b", 2: "e2e-a"}

	type step struct {
		listing []string
		kept    string // device's tunnels after the merge
		removed string // tunnels proven gone (alert-resolve input)
	}
	steps := []step{
		{[]string{"e2e-b"}, "e2e-b", ""},       // 0
		{[]string{"e2e-b"}, "e2e-b", ""},       // 1
		{[]string{"e2e-a"}, "e2e-a,e2e-b", ""}, // 2: b missing from one listing only
		{[]string{"e2e-a"}, "e2e-a", "e2e-b"},  // 3: b missing from two → dropped
		{[]string{"e2e-a"}, "e2e-a", "e2e-b"},  // 4
		{[]string{}, "e2e-a", "e2e-b"},         // 5: empty_since starts; a still in prev
	}
	// 6..14: both stored listings empty, debounce running. b must STAY gone.
	for k := 6; k <= 14; k++ {
		steps = append(steps, step{[]string{}, "e2e-a", "e2e-b"})
	}
	// 15+: the debounce (10 min from step 5's receipt) has elapsed.
	steps = append(steps, step{[]string{}, "", "e2e-a,e2e-b"}, step{[]string{}, "", "e2e-a,e2e-b"})

	for k, st := range steps {
		cyc := at(k)
		if n, ok := sshRead[k]; ok {
			seedVPN(t, d, row(dev, n, n, "ipsec", VPNSourceSSHConfig, "unknown", cyc.Add(-30*time.Second)))
		}
		for _, n := range st.listing {
			seedVPN(t, d, row(dev, n, n, "ipsec", VPNSourceSNMP, "down", cyc))
		}
		if err := d.SaveVPNInventory(dev, VPNSourceSNMP, cyc, st.listing, cyc.Add(time.Second)); err != nil {
			t.Fatalf("step %d: save: %v", k, err)
		}
		rows, drops, err := d.getAllLatestVPNStatusesWithDropsAt(cyc.Add(2 * time.Second))
		if err != nil {
			t.Fatalf("step %d: read: %v", k, err)
		}
		if got := keptOn(rows, dev); got != st.kept {
			t.Errorf("step %d (listing %v): kept = %q, want %q", k, st.listing, got, st.kept)
		}
		if got := removedOn(drops, dev); got != st.removed {
			t.Errorf("step %d (listing %v): removed = %q, want %q", k, st.listing, got, st.removed)
		}
	}
}

// The early drop inside the both-empty window needs real proof; everything
// else still waits for the debounce.
func TestVPNEvidenceEnds_BothEmptyUsesLastNonEmptyListing(t *testing.T) {
	now := time.Now()
	t0 := now.Add(-5 * time.Minute)
	recent := now.Add(-time.Minute) // empty_since inside the debounce
	cases := []struct {
		name     string
		listedAt *time.Time
		listed   map[string]bool
		rowName  string
		rowTS    time.Time
		dropped  bool
	}{
		{"omitted by a later non-empty listing", tptr(t0.Add(time.Minute)), names("e2e-a"), "e2e-b", t0, true},
		{"still in the last non-empty listing (bogus empty walk)", tptr(t0.Add(time.Minute)), names("e2e-a"), "e2e-a", t0, false},
		{"case-insensitive match keeps it", tptr(t0.Add(time.Minute)), names("E2E-A"), "e2e-a", t0, false},
		{"never listed anything (first listing empty)", nil, nil, "e2e-b", t0, false},
		{"listed_at set but no names (corrupt) proves nothing", tptr(t0.Add(time.Minute)), names(), "e2e-b", t0, false},
		// Also the "inventory skipped in the tunnel's last cycle" case: its rows
		// are newer than any stored listing, so it was never proven gone before
		// the device emptied and the debounce rightly protects it.
		{"row newer than the last non-empty listing", tptr(t0.Add(-time.Minute)), names("e2e-a"), "e2e-b", t0, false},
		{"a blank-only listing ([\"\"]) proves nothing", tptr(t0.Add(time.Minute)), vpnNameSet(`[""]`), "e2e-b", t0, false},
		{"row from the listing's own cycle", tptr(t0), names("e2e-a"), "e2e-b", t0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := evWith(now)
			ev.inv[vpnInvKey{1, VPNSourceSNMP}] = &vpnInvSnap{
				takenAt: now.Add(-30 * time.Second), names: names(),
				prevAt: tptr(now.Add(-90 * time.Second)), prevNames: names(),
				emptySince: tptr(recent), listedAt: tc.listedAt, listedNames: tc.listed,
			}
			_, drops := vpnEvidenceEnds([]models.VPNStatus{row(1, tc.rowName, tc.rowName, "ipsec", VPNSourceSNMP, "down", tc.rowTS)}, ev)
			if got := len(drops) == 1; got != tc.dropped {
				t.Fatalf("dropped = %v, want %v (drops %v)", got, tc.dropped, droppedNames(drops))
			}
		})
	}
	// Once the debounce has elapsed, everything older than the listings goes.
	ev := evWith(now)
	ev.inv[vpnInvKey{1, VPNSourceSNMP}] = &vpnInvSnap{
		takenAt: now.Add(-30 * time.Second), names: names(),
		prevAt: tptr(now.Add(-90 * time.Second)), prevNames: names(),
		emptySince: tptr(now.Add(-11 * time.Minute)), listedAt: tptr(t0.Add(time.Minute)), listedNames: names("e2e-a"),
	}
	if _, drops := vpnEvidenceEnds([]models.VPNStatus{row(1, "e2e-a", "e2e-a", "ipsec", VPNSourceSNMP, "down", t0)}, ev); len(drops) != 1 {
		t.Fatalf("after the debounce the listed tunnel must drop too: %v", droppedNames(drops))
	}
}

// listed_* follows only non-empty listings, from the first insert onward, and
// never moves on a replay.
func TestSaveVPNInventory_LastListedListing(t *testing.T) {
	d := NewDatabaseForTesting(t)
	now := time.Now().Truncate(time.Second)
	t1 := now.Add(-5 * time.Minute)
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t1, []string{"A"}, now); err != nil {
		t.Fatal(err)
	}
	in := loadInv(t, d, 1, VPNSourceSNMP)
	if in.ListedAt == nil || !in.ListedAt.Equal(t1) || in.ListedTunnels != `["A"]` {
		t.Fatalf("first non-empty insert must set listed_*: %+v", in)
	}
	// An empty first insert sets nothing.
	if err := d.SaveVPNInventory(2, VPNSourceSNMP, t1, []string{}, now); err != nil {
		t.Fatal(err)
	}
	if in2 := loadInv(t, d, 2, VPNSourceSNMP); in2.ListedAt != nil || in2.ListedTunnels != "" {
		t.Fatalf("an empty first listing must leave listed_* unset: %+v", in2)
	}
	t2 := t1.Add(time.Minute)
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t2, []string{"B"}, now); err != nil {
		t.Fatal(err)
	}
	if in = loadInv(t, d, 1, VPNSourceSNMP); !in.ListedAt.Equal(t2) || in.ListedTunnels != `["B"]` {
		t.Fatalf("a non-empty rotation must move listed_*: %+v", in)
	}
	for i, at := range []time.Time{t2.Add(time.Minute), t2.Add(2 * time.Minute)} {
		if err := d.SaveVPNInventory(1, VPNSourceSNMP, at, []string{}, now); err != nil {
			t.Fatal(err)
		}
		if in = loadInv(t, d, 1, VPNSourceSNMP); !in.ListedAt.Equal(t2) || in.ListedTunnels != `["B"]` {
			t.Fatalf("empty listing %d moved listed_*: %+v", i, in)
		}
	}
	// A replayed older non-empty listing changes nothing.
	if err := d.SaveVPNInventory(1, VPNSourceSNMP, t1, []string{"OLD"}, now); err != nil {
		t.Fatal(err)
	}
	if in = loadInv(t, d, 1, VPNSourceSNMP); !in.ListedAt.Equal(t2) || in.ListedTunnels != `["B"]` {
		t.Fatalf("a replay moved listed_*: %+v", in)
	}
}

// v87 on a database at the v86 schema: the columns are added and backfilled
// from whichever stored snapshot is really non-empty; a re-run is a no-op.
func TestMigrateV87_OnPriorSchemaBackfills(t *testing.T) {
	d := NewDatabaseForTesting(t)
	g := d.Gorm()
	for _, c := range []string{"listed_at", "listed_tunnels"} {
		if err := g.Migrator().DropColumn(&models.VPNInventory{}, c); err != nil {
			t.Fatalf("drop %s: %v", c, err)
		}
	}
	if g.Migrator().HasColumn(&models.VPNInventory{}, "listed_at") {
		t.Fatal("the prior schema was not reproduced")
	}
	t1 := time.Date(2026, 11, 30, 19, 0, 0, 0, time.UTC)
	t2 := t1.Add(time.Minute)
	seed := []struct {
		dev              uint
		tunnels, prevTun string
		prevAt           *time.Time
	}{
		{1, `["A"]`, `["B"]`, &t1}, // current non-empty → current
		{2, `[]`, `["B"]`, &t1},    // current empty, prev non-empty → prev
		{3, `[]`, `[]`, &t1},       // both empty → nothing
		{4, `[]`, ``, nil},         // first listing empty, no prev → nothing
	}
	for _, s := range seed {
		if err := g.Exec(`INSERT INTO vpn_inventories (device_id, source, taken_at, tunnels, prev_taken_at, prev_tunnels, received_at) VALUES (?, 'snmp', ?, ?, ?, ?, ?)`,
			s.dev, t2, s.tunnels, s.prevAt, s.prevTun, t2).Error; err != nil {
			t.Fatalf("seed %d: %v", s.dev, err)
		}
	}
	var list []migration
	for _, m := range registeredMigrations {
		if m.version == 87 {
			list = append(list, m)
		}
	}
	if len(list) != 1 {
		t.Fatalf("v87 not registered")
	}
	if err := d.runMigrationList(list); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	want := map[uint]struct {
		at  *time.Time
		tun string
	}{1: {&t2, `["A"]`}, 2: {&t1, `["B"]`}, 3: {nil, ""}, 4: {nil, ""}}
	check := func(label string) {
		for dev, w := range want {
			in := loadInv(t, d, dev, VPNSourceSNMP)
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

// Through the real reader: a bogus empty walk (non-empty → empty → empty,
// inside the debounce) keeps every listed tunnel, and when the listing comes
// back the tunnel stays kept and listed_* moves to the new listing.
func TestVPNReaders_BogusEmptyWalkThenRelisting(t *testing.T) {
	d := NewDatabaseForTesting(t)
	const dev = 7
	base := time.Now().UTC().Add(-30 * time.Minute).Truncate(time.Second)
	at := func(k int) time.Time { return base.Add(time.Duration(k) * time.Minute) }
	steps := [][]string{{"e2e-a"}, {"e2e-a"}, {}, {}, {}, {"e2e-a"}, {"e2e-a"}}
	for k, listing := range steps {
		cyc := at(k)
		for _, n := range listing {
			seedVPN(t, d, row(dev, n, n, "ipsec", VPNSourceSNMP, "up", cyc))
		}
		if err := d.SaveVPNInventory(dev, VPNSourceSNMP, cyc, listing, cyc.Add(time.Second)); err != nil {
			t.Fatalf("step %d: save: %v", k, err)
		}
		rows, drops, err := d.getAllLatestVPNStatusesWithDropsAt(cyc.Add(2 * time.Second))
		if err != nil {
			t.Fatalf("step %d: read: %v", k, err)
		}
		if got := keptOn(rows, dev); got != "e2e-a" {
			t.Errorf("step %d (listing %v): kept = %q, want e2e-a", k, listing, got)
		}
		if got := removedOn(drops, dev); got != "" {
			t.Errorf("step %d (listing %v): removed = %q, want none", k, listing, got)
		}
	}
	in := loadInv(t, d, dev, VPNSourceSNMP)
	if in.ListedAt == nil || !in.ListedAt.Equal(at(len(steps)-1)) || in.ListedTunnels != `["e2e-a"]` || in.EmptySince != nil {
		t.Fatalf("after the re-listing: listed_at=%v listed=%q empty_since=%v", in.ListedAt, in.ListedTunnels, in.EmptySince)
	}
}
