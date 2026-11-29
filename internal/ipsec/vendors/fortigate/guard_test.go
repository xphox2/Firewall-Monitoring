package fortigate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"firewall-mon/internal/ipsec"
)

// Tests for the IKE-TCP lockout guard (guard.go). The decision is a
// conjunction — A: the egress owns the management host; B: ike-tcp-port takes
// the port the collector's traffic lands on — and it must fail CLOSED.

func guardIntent(egress string) *ipsec.TunnelIntent {
	in := t9Intent()
	in.Ends[0].EgressIface = egress
	return in
}

func guard(t *testing.T, egress string, in ipsec.GuardInput) ipsec.GuardResult {
	t.Helper()
	g, ok := fgDriver(t).(ipsec.Guarder)
	if !ok {
		t.Fatal("the FortiGate driver must implement ipsec.Guarder")
	}
	return g.Guards(ipsec.ViewFor(guardIntent(egress), 0), in)
}

func ok200(body string) ipsec.GuardRead { return ipsec.GuardRead{StatusCode: 200, Body: body} }

func settingsBody(ike string) string {
	return `{"results":{"ike-tcp-port":` + ike + `}}`
}
func globalBody(port string) string { return `{"results":{"admin-sport":` + port + `}}` }
func egressBody(name, mode, ip, extra string) string {
	if extra != "" {
		extra = "," + extra
	}
	return `{"results":[{"name":"` + name + `","type":"physical","mode":"` + mode + `","ip":"` + ip + `"` + extra + `}]}`
}
func tableBody(rows ...string) string { return `{"results":[` + strings.Join(rows, ",") + `]}` }
func row(name, typ, ip string) string {
	return `{"name":"` + name + `","type":"` + typ + `","mode":"static","ip":"` + ip + `","management-ip":"0.0.0.0 0.0.0.0"}`
}
func liveBody(name, ip string) string {
	return `{"results":{"` + name + `":{"name":"` + name + `","ip":"` + ip + `","mask":24}}}`
}

// base is the .254 shape: port1 carries 10.0.5.254, IKE-TCP and the admin
// port both on the 443 default, API on 443.
func base() ipsec.GuardInput {
	return ipsec.GuardInput{
		Mgmt:      ipsec.MgmtAccess{Host: "10.0.5.254", Port: 443},
		OSVersion: "v7.6.8",
		Reads: map[string]ipsec.GuardRead{
			gdSettings:   ok200(settingsBody("443")),
			gdGlobal:     ok200(globalBody("443")),
			gdEgress:     ok200(egressBody("port1", "static", "10.0.5.254 255.255.255.0", "")),
			gdIfaces:     ok200(tableBody(row("port1", "physical", "10.0.5.254 255.255.255.0"), row("port3", "physical", "203.0.113.1 255.255.255.0"))),
			gdEgressLive: ok200(liveBody("port1", "10.0.5.254")),
		},
	}
}

// hostElsewhere is base with the egress on port3 and the host on port1: A false.
func hostElsewhere() ipsec.GuardInput {
	in := base()
	in.Reads[gdEgress] = ok200(egressBody("port3", "static", "203.0.113.1 255.255.255.0", ""))
	in.Reads[gdEgressLive] = ok200(liveBody("port3", "203.0.113.1"))
	return in
}

type outcome int

const (
	clear outcome = iota
	clearAdvisory
	lockout
	undecidable
)

func classify(r ipsec.GuardResult) outcome {
	switch {
	case len(r.Blockers) > 0 && r.Blockers[0].Code == ipsec.BlockerIKETCPLockout:
		return lockout
	case len(r.Blockers) > 0:
		return undecidable
	case len(r.Advisories) > 0:
		return clearAdvisory
	}
	return clear
}

var outcomeName = map[outcome]string{clear: "clear", clearAdvisory: "clear+advisory", lockout: "lockout", undecidable: "undecidable"}

func TestGuards_DecisionTable(t *testing.T) {
	cases := []struct {
		name   string
		egress string
		in     func() ipsec.GuardInput
		want   outcome
		detail string // substring the blocker detail must carry
	}{
		{"A true, B true (the .254 incident)", "port1", base, lockout, "port1"},
		{"host on a secondary ip", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "static", "10.0.0.1 255.255.255.0", `"secondaryip":[{"id":1,"ip":"10.0.5.254 255.255.255.0"}]`))
			return in
		}, lockout, ""},
		{"host is a VRRP vip", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "static", "10.0.0.1 255.255.255.0", `"vrrp":[{"vrid":1,"vrip":"10.0.5.254"}]`))
			return in
		}, lockout, ""},
		{"host is the HA management-ip", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "static", "10.0.0.1 255.255.255.0", `"management-ip":"10.0.5.254 255.255.255.0"`))
			return in
		}, lockout, ""},
		{"results as a singleton object", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(`{"results":{"name":"port1","mode":"static","ip":"10.0.5.254 255.255.255.0"}}`)
			return in
		}, lockout, ""},
		{"ints as strings", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(settingsBody(`"443"`))
			in.Reads[gdGlobal] = ok200(globalBody(`"443"`))
			return in
		}, lockout, ""},
		// A JSON null port must read as "not read", never as port 0 — 0 would
		// differ from the API port and turn B false (a lockout let through).
		{"ike-tcp-port null fails closed (A true)", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(settingsBody(`null`))
			return in
		}, undecidable, ""},
		{"ike-tcp-port 0 is not a port (A true)", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(settingsBody(`0`))
			return in
		}, undecidable, "not a valid port"},
		{"ike-tcp-port out of range (A true)", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(settingsBody(`70000`))
			return in
		}, undecidable, ""},
		{"admin-sport null with a NAT host and ike != dialled port fails closed", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt = ipsec.MgmtAccess{Host: "198.51.100.7", Port: 8443}
			in.Reads[gdGlobal] = ok200(globalBody(`null`))
			return in
		}, undecidable, ""},
		// Accepted trade-off (see guardSideB): A known, admin-sport unreadable
		// (VDOM-scoped admin), ike differs from the dialled port → clear.
		{"A true, admin-sport unreadable, ike != dialled port", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Port = 4433
			in.Reads[gdGlobal] = ipsec.GuardRead{StatusCode: 403}
			return in
		}, clear, ""},
		{"port-only translation: dial 8443, admin 443, ike 443", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Port = 8443
			return in
		}, lockout, ""},
		{"ike-tcp-port elsewhere clears", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(settingsBody("4500"))
			return in
		}, clear, ""},

		// DHCP / PPPoE egress: only the live address shows where it lands.
		{"dhcp egress, live address is the host", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "dhcp", "0.0.0.0 0.0.0.0", ""))
			return in
		}, lockout, ""},
		{"dhcp egress, live read failed, host nowhere", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "dhcp", "0.0.0.0 0.0.0.0", ""))
			in.Reads[gdEgressLive] = ipsec.GuardRead{StatusCode: 403}
			in.Reads[gdIfaces] = ok200(tableBody(row("port1", "physical", "0.0.0.0 0.0.0.0")))
			return in
		}, undecidable, "may not read"},
		{"dhcp egress, host on another interface", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Host = "10.9.9.9"
			in.Reads[gdEgress] = ok200(egressBody("port1", "pppoe", "0.0.0.0 0.0.0.0", ""))
			in.Reads[gdEgressLive] = ok200(liveBody("port1", "100.64.0.7"))
			in.Reads[gdIfaces] = ok200(tableBody(row("port1", "physical", "0.0.0.0 0.0.0.0"), row("port5", "physical", "10.9.9.9 255.255.255.0")))
			return in
		}, clearAdvisory, ""},
		{"live read keyed to a different egress", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ok200(egressBody("port1", "dhcp", "0.0.0.0 0.0.0.0", ""))
			in.Reads[gdEgressLive] = ok200(liveBody("port7", "10.0.5.254"))
			return in
		}, undecidable, "cannot read"},

		// A false: the host proven on another, non-loopback interface.
		{"A false, B true → clear with the ingress advisory", "port3", hostElsewhere, clearAdvisory, ""},
		{"management-ip on a non-egress interface → A false", "port3", func() ipsec.GuardInput {
			in := hostElsewhere()
			in.Reads[gdIfaces] = ok200(tableBody(`{"name":"ha","type":"physical","mode":"static","ip":"0.0.0.0 0.0.0.0","management-ip":"10.0.5.254 255.255.255.0"}`))
			return in
		}, clearAdvisory, ""},
		{"settings 403 with A false → clear", "port3", func() ipsec.GuardInput {
			in := hostElsewhere()
			in.Reads[gdSettings] = ipsec.GuardRead{StatusCode: 403}
			in.Reads[gdGlobal] = ipsec.GuardRead{StatusCode: 403}
			return in
		}, clear, ""},
		{"settings 403 with A true → undecidable", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ipsec.GuardRead{StatusCode: 403}
			return in
		}, undecidable, "may not read the IKE TCP port"},
		{"host only on a loopback", "port3", func() ipsec.GuardInput {
			in := hostElsewhere()
			in.Reads[gdIfaces] = ok200(tableBody(row("lo0", "loopback", "10.0.5.254 255.255.255.255")))
			return in
		}, undecidable, "loopback"},
		{"host only in a non-egress secondary ip (slim table)", "port3", func() ipsec.GuardInput {
			in := hostElsewhere()
			in.Reads[gdIfaces] = ok200(tableBody(row("port1", "physical", "10.0.0.1 255.255.255.0")))
			return in
		}, undecidable, "not an interface address"},
		{"egress missing on the device (404)", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdEgress] = ipsec.GuardRead{StatusCode: 404}
			in.Reads[gdEgressLive] = ipsec.GuardRead{StatusCode: 404}
			return in
		}, undecidable, "not found"},
		{"egress read names another interface (edited after preflight)", "port1", func() ipsec.GuardInput {
			in := base()
			// Both egress reads describe the OLD egress (port3).
			in.Reads[gdEgress] = ok200(egressBody("port3", "static", "203.0.113.1 255.255.255.0", ""))
			in.Reads[gdEgressLive] = ok200(liveBody("port3", "203.0.113.1"))
			return in
		}, undecidable, "now egresses through port1"},

		// NAT / port forward: A unknown, B checked against both ports.
		{"NAT, host found nowhere, B true", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Host = "198.51.100.200"
			return in
		}, undecidable, "NAT"},
		{"8443→443 forward, ike 443", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt = ipsec.MgmtAccess{Host: "198.51.100.200", Port: 8443}
			return in
		}, undecidable, ""},
		{"1:1 NAT, ike 4500, admin 443", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Host = "198.51.100.200"
			in.Reads[gdSettings] = ok200(settingsBody("4500"))
			return in
		}, clear, ""},
		{"NAT, admin-sport unreadable", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Host = "198.51.100.200"
			in.Reads[gdSettings] = ok200(settingsBody("4500"))
			in.Reads[gdGlobal] = ipsec.GuardRead{StatusCode: 403}
			return in
		}, undecidable, ""},
		{"hostname device address", "port1", func() ipsec.GuardInput {
			in := base()
			in.Mgmt.Host = "fw-ha.example.com"
			return in
		}, undecidable, "is a hostname"},

		// Firmware / field presence.
		{"ike-tcp-port absent on 7.6", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ok200(`{"results":{}}`)
			return in
		}, undecidable, "did not include ike-tcp-port"},
		{"ike-tcp-port absent on 7.0 (no IKE-TCP)", "port1", func() ipsec.GuardInput {
			in := base()
			in.OSVersion = "v7.0.12"
			in.Reads[gdSettings] = ok200(`{"results":{}}`)
			return in
		}, clear, ""},

		// Collector-side read failures.
		{"old collector: 200 with no body", "port1", func() ipsec.GuardInput {
			in := base()
			in.OldCollector = true
			for k := range in.Reads {
				in.Reads[k] = ipsec.GuardRead{StatusCode: 200}
			}
			return in
		}, undecidable, "collector is too old"},
		{"current collector, empty 2xx", "port1", func() ipsec.GuardInput {
			in := base()
			in.Reads[gdSettings] = ipsec.GuardRead{StatusCode: 200}
			return in
		}, undecidable, "empty response"},
		{"device unreachable mid-preflight", "port1", func() ipsec.GuardInput {
			in := base()
			for k := range in.Reads {
				in.Reads[k] = ipsec.GuardRead{Note: "skipped — device API unreachable"}
			}
			return in
		}, undecidable, "unreachable during preflight"},
		{"table over the 24 KiB echo cap", "port3", func() ipsec.GuardInput {
			in := hostElsewhere()
			in.Reads[gdIfaces] = ipsec.GuardRead{StatusCode: 200, Note: "advisory read returned 30000 bytes (cap 24576) — check skipped"}
			return in
		}, undecidable, "24 KiB"},
		{"unsafe egress name", "port1;rm", base, undecidable, "cannot be read safely"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := guard(t, tc.egress, tc.in())
			if o := classify(got); o != tc.want {
				t.Fatalf("outcome = %s, want %s (%+v)", outcomeName[o], outcomeName[tc.want], got)
			}
			if tc.detail != "" && !strings.Contains(got.Blockers[0].Detail, tc.detail) {
				t.Errorf("detail %q should mention %q", got.Blockers[0].Detail, tc.detail)
			}
			for _, b := range got.Blockers {
				if b.Remedy == "" || !strings.Contains(b.Remedy, "ike-tcp-port") {
					t.Errorf("every blocker carries the standing remedies: %q", b.Remedy)
				}
			}
		})
	}
}

// The cap case must not tell the operator to re-run preflight: the cap is
// deterministic, so only a config change helps.
func TestGuards_CapRemedyIsNotRerun(t *testing.T) {
	in := hostElsewhere()
	in.Reads[gdIfaces] = ipsec.GuardRead{StatusCode: 200, Note: "advisory read returned 30000 bytes (cap 24576) — check skipped"}
	got := guard(t, "port3", in)
	if len(got.Blockers) != 1 || strings.HasPrefix(got.Blockers[0].Remedy, "Re-run") {
		t.Fatalf("the cap remedy must lead with the config fixes: %+v", got.Blockers)
	}
}

// --- GuardProbe structure ---------------------------------------------------

func TestGuardProbe_Structure(t *testing.T) {
	d := fgDriver(t)
	g := d.(ipsec.Guarder)
	view := ipsec.ViewFor(t9Intent(), 0)
	steps := g.GuardProbe(view)
	if len(steps) != 5 {
		t.Fatalf("want the 5 guard reads, got %d", len(steps))
	}
	collision := map[string]bool{}
	for _, s := range d.PreflightProbe(view) {
		collision[s.Check] = true
	}
	for _, s := range d.AdvisoryProbe(view) {
		collision[s.Check] = true
	}
	seen := map[string]bool{}
	for _, s := range steps {
		if !s.ReturnBody || s.ExpectAbsent || s.Method != "GET" {
			t.Errorf("%s must be a ReturnBody GET with no ExpectAbsent: %+v", s.Check, s)
		}
		if seen[s.Check] {
			t.Errorf("guard check %q repeats", s.Check)
		}
		seen[s.Check] = true
		if collision[s.Check] {
			t.Errorf("guard check %q collides with a preflight/advisory check", s.Check)
		}
		if strings.Contains(s.Path, "vdom=") {
			t.Errorf("%s must not pin a VDOM (the writes don't): %s", s.Check, s.Path)
		}
	}
	for _, p := range d.PreflightProbe(view) {
		for _, s := range steps {
			if p.Path == s.Path {
				t.Errorf("guard read %s leaked into PreflightProbe (the collision precheck)", s.Path)
			}
		}
	}
}

func TestGuardProbe_UnsafeEgressOmitted(t *testing.T) {
	g := fgDriver(t).(ipsec.Guarder)
	for _, egress := range []string{"", "port1/../global", "port 1"} {
		in := t9Intent()
		in.Ends[0].EgressIface = egress
		for _, s := range g.GuardProbe(ipsec.ViewFor(in, 0)) {
			if s.Check == gdEgress || s.Check == gdEgressLive {
				t.Errorf("egress %q: %s must not be emitted for an unsafe name (%s)", egress, s.Check, s.Path)
			}
		}
	}
}

// --- golden fixtures ----------------------------------------------------------

// fixtureInput loads testdata/guard/<box>/<check>.json as 200 reads. ok is
// false when the box directory does not exist.
//
// A box may carry mgmt.json ({"host": "…", "port": 443}): the address the
// collector dials. A real capture must, so its addresses can be scrubbed
// consistently before it is committed (this repo is public — no real IPs).
func fixtureInput(t *testing.T, box string, mgmt ipsec.MgmtAccess) (ipsec.GuardInput, bool) {
	t.Helper()
	dir := filepath.Join("testdata", "guard", box)
	if _, err := os.Stat(dir); err != nil {
		return ipsec.GuardInput{}, false
	}
	if b, err := os.ReadFile(filepath.Join(dir, "mgmt.json")); err == nil {
		var m struct {
			Host string `json:"host"`
			Port int    `json:"port"`
		}
		if json.Unmarshal(b, &m) != nil || m.Host == "" || m.Port == 0 {
			t.Fatalf("%s: mgmt.json must be {\"host\": \"…\", \"port\": N}", box)
		}
		mgmt = ipsec.MgmtAccess{Host: m.Host, Port: m.Port}
	} else if mgmt.Host == "" {
		t.Fatalf("%s: a real capture needs mgmt.json (the host and port the collector dials)", box)
	}
	in := ipsec.GuardInput{Mgmt: mgmt, Reads: map[string]ipsec.GuardRead{}}
	for _, check := range []string{gdSettings, gdGlobal, gdEgress, gdIfaces, gdEgressLive} {
		b, err := os.ReadFile(filepath.Join(dir, check+".json"))
		if err != nil {
			t.Fatalf("%s: missing %s.json — capture all five guard URLs", box, check)
		}
		in.Reads[check] = ok200(string(b))
		if v := versionIn(string(b)); v != "" {
			in.OSVersion = v
		}
	}
	return in, true
}

// versionIn reads the firmware version FortiOS stamps on every REST response.
func versionIn(body string) string {
	i := strings.Index(body, `"version"`)
	if i < 0 {
		return ""
	}
	return fortiOSVersion.FindString(body[i:])
}

// fwm-t14 end B: the .254 HA cluster dials out port1, which carries its
// management address 10.0.5.254 (confirmed over SSH: FortiOS v7.6.8
// build3744, ike-tcp-port 443 and admin-sport 443 — both defaults).
func t14EndB() (*ipsec.TunnelIntent, int) {
	in := t9Intent()
	in.ID, in.Name = 14, "fwm-t14"
	in.Ends[0] = ipsec.EndpointSpec{Vendor: "fortigate", PeerIP: "203.0.113.155", EgressIface: "port3", LANIface: "port1",
		LocalID: ipsec.IKEIdentity{Type: ipsec.IDTypeFQDN, Value: "fwm-a"}, ProtectedSubnets: []string{"10.0.25.0/24"}, InnerIP: "169.254.1.57"}
	in.Ends[1] = ipsec.EndpointSpec{Vendor: "fortigate", PeerIP: "10.0.5.254", EgressIface: "port1", LANIface: "port1", Gateway: "10.0.5.2",
		LocalID: ipsec.IKEIdentity{Type: ipsec.IDTypeFQDN, Value: "fwm-b"}, ProtectedSubnets: []string{"10.0.5.0/24"}, InnerIP: "169.254.1.58", Dynamic: true}
	return in, 1
}

func TestGuards_Golden(t *testing.T) {
	in14, self := t14EndB()
	cases := []struct {
		box  string
		self int
		mgmt ipsec.MgmtAccess
		want outcome
		real bool
	}{
		// CLI-confirmed incident state (over SSH, 2026-11-29, before the
		// remediation): FortiOS v7.6.8 build3744, ike-tcp-port 443,
		// admin-sport 443, the management address on the egress port1, API on
		// 443. Addresses are renumbered to a neutral range (public repo).
		{"synthetic-254", self, ipsec.MgmtAccess{Host: "10.0.5.254", Port: 443}, lockout, false},
		{"synthetic-dev10", 0, ipsec.MgmtAccess{Host: "10.0.25.5", Port: 443}, clearAdvisory, false},
		// Real captures (the owner saves the five guard URLs per box, plus
		// mgmt.json). Adding the directory turns the case on. They are
		// POST-REMEDIATION: both boxes moved admin-sport (and Firewall-Mon's API
		// port) to 4433 while ike-tcp-port stays 443, so IKE no longer takes
		// the API port and both are clear.
		{"fgt-254", self, ipsec.MgmtAccess{}, clear, true},
		{"fgt-dev10", 0, ipsec.MgmtAccess{}, clear, true},
	}
	g := fgDriver(t).(ipsec.Guarder)
	for _, tc := range cases {
		t.Run(tc.box, func(t *testing.T) {
			in, ok := fixtureInput(t, tc.box, tc.mgmt)
			if !ok {
				if tc.real {
					t.Skip("awaiting owner capture: testdata/guard/" + tc.box + "/{gd_settings,gd_global,gd_egress,gd_ifaces,gd_egress_live,mgmt}.json")
				}
				t.Fatalf("synthetic fixture %s missing", tc.box)
			}
			if !strings.Contains(in.Reads[gdSettings].Body, `"ike-tcp-port"`) {
				t.Fatalf("%s: the settings capture must contain ike-tcp-port (else the field location is wrong)", tc.box)
			}
			got := g.Guards(ipsec.ViewFor(in14, tc.self), in)
			if o := classify(got); o != tc.want {
				t.Fatalf("%s: outcome = %s, want %s (%+v)", tc.box, outcomeName[o], outcomeName[tc.want], got)
			}
		})
	}
}

// The incident box after remediation: admin-sport and the API port moved to
// 4433, ike-tcp-port still 443 — the same egress now clears.
func TestGuards_PostRemediation_Clear(t *testing.T) {
	in14, self := t14EndB()
	in, ok := fixtureInput(t, "synthetic-254", ipsec.MgmtAccess{Host: "10.0.5.254", Port: 4433})
	if !ok {
		t.Fatal("synthetic-254 fixture missing")
	}
	in.Reads[gdGlobal] = ok200(globalBody("4433"))
	got := fgDriver(t).(ipsec.Guarder).Guards(ipsec.ViewFor(in14, self), in)
	if o := classify(got); o != clear {
		t.Fatalf("outcome = %s, want clear (%+v)", outcomeName[o], got)
	}
}

func TestFortiOSAtLeast(t *testing.T) {
	for v, want := range map[string]bool{"v7.4.2": true, "v7.6.8": true, "v7.4.1": false, "v7.0.12": false, "v8.0.0": true, "7.4.10": true} {
		got, ok := fortiOSAtLeast(v, 7, 4, 2)
		if !ok || got != want {
			t.Errorf("%s ≥ 7.4.2 = %v (ok %v), want %v", v, got, ok, want)
		}
	}
	if _, ok := fortiOSAtLeast("", 7, 4, 2); ok {
		t.Error("an empty version must be unreadable")
	}
}

// --- manual-cleanup CLI ---------------------------------------------------------

// fwm-t14's six remove steps on .254 render as the CLI given to the owner on
// 2026-11-29 — in the order FortiOS needs (the phase1 delete fails with
// "This phase1-interface is currently used" until the policies are gone).
func TestRemoveCLI_T14Golden(t *testing.T) {
	in, self := t14EndB()
	d := fgDriver(t)
	art, err := d.RenderRemove(ipsec.ViewFor(in, self))
	if err != nil {
		t.Fatal(err)
	}
	if len(art.Steps) != 6 {
		t.Fatalf("fwm-t14 end B removes 6 objects, got %d", len(art.Steps))
	}
	confirmed, verify := d.(ipsec.ManualCleanup).RemoveCLI(ipsec.ViewFor(in, self), art.Steps)
	want := `config firewall policy
    delete 42901
    delete 42900
end
config router static
    delete 42801
    delete 42800
end
config vpn ipsec phase2-interface
    delete fwm-t14
end
config vpn ipsec phase1-interface
    delete fwm-t14
end
`
	if confirmed != want {
		t.Fatalf("confirmed CLI:\n%s\nwant:\n%s", confirmed, want)
	}
	if verify != "" {
		t.Errorf("every fwm-t14 key was created by the deploy; verify-first must be empty, got:\n%s", verify)
	}
}

// Swept-but-never-created keys (a dialup peer's unfilled tunnel-route slots)
// land in verify-first: pasted CLI has no ownership check.
func TestRemoveCLI_UnfilledSlotsVerifyFirst(t *testing.T) {
	in := dialupIntent(true)
	d := fgDriver(t)
	art, err := d.RenderRemove(ipsec.ViewFor(in, 0))
	if err != nil {
		t.Fatal(err)
	}
	confirmed, verify := d.(ipsec.ManualCleanup).RemoveCLI(ipsec.ViewFor(in, 0), art.Steps)
	slot0 := strconv.Itoa(ipsec.FGRouteKey(in.ID, 0))
	if strings.Contains(confirmed, "delete "+slot0+"\n") {
		t.Errorf("unfilled route slot %s must not be in the confirmed CLI:\n%s", slot0, confirmed)
	}
	if !strings.Contains(verify, "delete "+slot0+"\n") {
		t.Errorf("unfilled route slot %s belongs in verify-first:\n%s", slot0, verify)
	}
	if !strings.Contains(confirmed, "config vpn ipsec phase1-interface") {
		t.Errorf("the created phase1 is confirmed:\n%s", confirmed)
	}
}

func TestRemoveCLIAll_EverythingVerifyFirst(t *testing.T) {
	in, self := t14EndB()
	d := fgDriver(t)
	art, _ := d.RenderRemove(ipsec.ViewFor(in, self))
	if all := d.(ipsec.ManualCleanup).RemoveCLIAll(art.Steps); strings.Count(all, "delete ") != 6 {
		t.Fatalf("RemoveCLIAll renders every step:\n%s", all)
	}
}

func TestCLIQuote(t *testing.T) {
	for in, want := range map[string]string{"fwm-t14": "fwm-t14", "a b": `"a b"`, `x"y`: `"x\"y"`} {
		if got := cliQuote(in); got != want {
			t.Errorf("cliQuote(%q) = %q, want %q", in, got, want)
		}
	}
}
