package ipsec

import "testing"

// Both ends of a tunnel always carry the SAME child (phase 2) lifetime. The
// wizards used to stagger them, and a tunnel whose short lifetime landed on the
// end that cannot initiate (a dial-up server) dropped every hour (2026-11-30).
func TestNormalizeLifetimes(t *testing.T) {
	cases := []struct {
		name         string
		a, b         int
		wantA, wantB int
	}{
		{"stagger, short on A", 3600, 7200, 3600, 3600},
		{"stagger, short on B", 7200, 3600, 3600, 3600},
		{"already equal", 3600, 3600, 3600, 3600},
		{"A unset takes B", 0, 3600, 3600, 3600},
		{"B unset takes A", 1800, 0, 1800, 1800},
		{"both unset stay unset (renderers default)", 0, 0, 0, 0},
		// A negative value must survive so validation still blocks it.
		{"negative A untouched", -1, 3600, -1, 3600},
		{"negative B untouched", 3600, -5, 3600, -5},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := &TunnelIntent{}
			in.Ends[0].ChildLifetimeSecs, in.Ends[1].ChildLifetimeSecs = tc.a, tc.b
			NormalizeLifetimes(in)
			if got := [2]int{in.Ends[0].ChildLifetimeSecs, in.Ends[1].ChildLifetimeSecs}; got != [2]int{tc.wantA, tc.wantB} {
				t.Fatalf("lifetimes = %v, want [%d %d]", got, tc.wantA, tc.wantB)
			}
		})
	}
	NormalizeLifetimes(nil) // must not panic
}
