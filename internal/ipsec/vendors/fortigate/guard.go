package fortigate

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"firewall-mon/internal/ipsec"
)

// The IKE-TCP lockout guard (ipsec.Guarder).
//
// FortiOS 7.6.1+ defaults `ike-tcp-port` to 443 (IKE-over-TCP arrived in
// 7.4.2). TCP traffic to that port arriving at an interface that is an IPsec
// local gateway goes to the IKE daemon instead of the HTTPS admin. A phase1
// whose `interface` carries the address the collector dials therefore cuts the
// REST API off the moment it is written — the post-write verify still passes,
// and the rollback, which needs the same API, can no longer run (fwm-t13 and
// fwm-t14 on 2026-11-29).
//
// The lockout is a conjunction:
//
//	A — the egress interface owns the management host, and
//	B — ike-tcp-port equals the port the collector's traffic lands on.
//
// Each side is true, false or unknown; the guard fails closed (blocks) unless
// one side is PROVEN false. A=false with B=true clears with an advisory: it
// assumes the takeover is keyed on the destination address, not the ingress
// interface (an accepted residual risk until a controlled test settles it).

// driver is the only Guarder; OPNsense deliberately is not (its API port is not
// taken by IKE).
var _ ipsec.Guarder = driver{}

// Guard check names. Unique, and disjoint from PreflightProbe's checks
// (auth/phase1/phase2/vti/route/policy) and the route_table advisory.
const (
	gdSettings   = "gd_settings"
	gdGlobal     = "gd_global"
	gdEgress     = "gd_egress"
	gdIfaces     = "gd_ifaces"
	gdEgressLive = "gd_egress_live"
)

// guardEgressFormat is the full detail read for the egress interface only.
const guardEgressFormat = "name|type|mode|ip|secondaryip|vrrp|management-ip|allowaccess"

// guardIfacesFormat is the SLIM whole-table read (about 100-150 bytes a row):
// it only has to prove the host sits on ANOTHER interface, and it must fit the
// collector's 24 KiB echo cap on boxes with many interfaces (every VLAN and
// IPsec tunnel is one).
const guardIfacesFormat = "name|type|mode|ip|management-ip"

// GuardProbe reads the IKE TCP port, the HTTPS admin port, the egress
// interface (full detail + its live address) and the slim interface table.
// No path carries ?vdom=, so the reads hit the same VDOM as the writes.
func (d driver) GuardProbe(v ipsec.RenderView) []ipsec.PreflightStep {
	steps := []ipsec.PreflightStep{
		{Check: gdSettings, Method: "GET", Path: "/api/v2/cmdb/system/settings?format=ike-tcp-port", ReturnBody: true},
		{Check: gdGlobal, Method: "GET", Path: "/api/v2/cmdb/system/global?format=admin-sport", ReturnBody: true},
	}
	egress := v.Local().EgressIface
	if egress != "" && ipsec.SafeToken(egress) {
		steps = append(steps,
			ipsec.PreflightStep{Check: gdEgress, Method: "GET", Path: cmdbIface + "/" + url.PathEscape(egress) + "?format=" + guardEgressFormat, ReturnBody: true},
		)
	}
	steps = append(steps, ipsec.PreflightStep{Check: gdIfaces, Method: "GET", Path: cmdbIface + "?format=" + guardIfacesFormat, ReturnBody: true})
	if egress != "" && ipsec.SafeToken(egress) {
		steps = append(steps,
			ipsec.PreflightStep{Check: gdEgressLive, Method: "GET", Path: "/api/v2/monitor/system/interface?interface_name=" + url.QueryEscape(egress), ReturnBody: true},
		)
	}
	return steps
}

// tri is a three-valued truth.
type tri int

const (
	triUnknown tri = iota
	triTrue
	triFalse
)

// readFail explains why a read cannot be used.
type readFail struct {
	why       string // operator-facing cause
	fix       string // the specific fix, if there is one
	transient bool   // re-running preflight may help
}

// guardRemedy is the standing fix list for both blockers.
const guardRemedy = "(a) move IKE-over-TCP off the API port: config system settings / set ike-tcp-port <another port> / end — this may reset the VDOM's existing tunnels; " +
	"(b) move the HTTPS admin port: config system global / set admin-sport <another port> / end (avoid 443, 11443 and 4500), then update this device's API port in Firewall-Mon; " +
	"(c) egress the tunnel through an interface that does not carry the management address."

// usable returns the body of a read that answered 2xx with a non-empty body,
// or why it cannot be used.
func usable(in ipsec.GuardInput, check, what string) ([]byte, *readFail) {
	r, ok := in.Reads[check]
	if !ok {
		if in.OldCollector {
			return nil, oldCollectorFail()
		}
		return nil, &readFail{why: "the preflight did not read " + what, fix: "Re-run preflight.", transient: true}
	}
	switch {
	case r.StatusCode == 0 && strings.HasPrefix(r.Note, "skipped"):
		return nil, &readFail{why: "the device API was unreachable during preflight", fix: "Re-run preflight once the device API answers.", transient: true}
	case r.StatusCode == 0:
		return nil, &readFail{why: "reading " + what + " failed (" + firstLine(r.Note) + ")", fix: "Re-run preflight once the device API answers.", transient: true}
	case r.StatusCode == 401 || r.StatusCode == 403:
		return nil, &readFail{why: fmt.Sprintf("the API user may not read %s (HTTP %d)", what, r.StatusCode), fix: "Give the API admin profile read access to System configuration, then re-run preflight."}
	case r.StatusCode == 404:
		return nil, &readFail{why: what + " was not found on the device (HTTP 404)"}
	case r.StatusCode < 200 || r.StatusCode >= 300:
		return nil, &readFail{why: fmt.Sprintf("reading %s returned HTTP %d", what, r.StatusCode), fix: "Re-run preflight.", transient: true}
	case strings.TrimSpace(r.Body) == "" && strings.Contains(r.Note, "cap"):
		return nil, &readFail{why: what + " is larger than the collector's 24 KiB report limit"}
	case strings.TrimSpace(r.Body) == "" && in.OldCollector:
		return nil, oldCollectorFail()
	case strings.TrimSpace(r.Body) == "":
		return nil, &readFail{why: "reading " + what + " returned an empty response", fix: "Re-run preflight.", transient: true}
	}
	return []byte(r.Body), nil
}

func oldCollectorFail() *readFail {
	return &readFail{why: "the collector is too old to return the device's settings", fix: "Upgrade the collector to 1.3.29 or later, then re-run preflight."}
}

func unparseable(what string) *readFail {
	return &readFail{why: what + " came back in a shape Firewall-Mon cannot read"}
}

// badPort explains a port field that did not read as 1..65535. FortiOS only
// accepts 1-65535 for both fields, so a 0, null or out-of-range value is a
// read problem, not a device setting. Its fix leads with checking the device;
// Guards still appends the general remedies (which include moving a port),
// since those make the lockout impossible whatever the read returned.
func badPort(what string, raw json.RawMessage) *readFail {
	v := strings.TrimSpace(string(raw))
	if v == "" {
		return unparseable(what)
	}
	if len(v) > 24 {
		v = v[:24] + "…"
	}
	return &readFail{
		why: what + " came back as " + v + ", which is not a valid port (FortiOS allows 1-65535)",
		fix: "Check `get system settings | grep ike-tcp-port` and `get system global | grep admin-sport` on the device, then re-run preflight.",
	}
}

// cmdbRows returns a cmdb response's `results` as rows: an array as-is, a
// singleton object as one row. ok is false for anything else.
func cmdbRows(body []byte) ([]map[string]json.RawMessage, bool) {
	var env struct {
		Results json.RawMessage `json:"results"`
	}
	if json.Unmarshal(body, &env) != nil || len(env.Results) == 0 {
		return nil, false
	}
	var arr []map[string]json.RawMessage
	if json.Unmarshal(env.Results, &arr) == nil {
		return arr, true
	}
	var one map[string]json.RawMessage
	if json.Unmarshal(env.Results, &one) == nil && one != nil {
		return []map[string]json.RawMessage{one}, true
	}
	return nil, false
}

// rawInt reads a TCP port given as a JSON number or a numeric string.
//
// It must fail closed: json.Unmarshal accepts `null` into an int and leaves 0,
// which would read as a real (non-matching) port and turn B false — a lockout
// let through on a field the device did not actually report. So null, and any
// value outside 1..65535, is "not read".
func rawInt(raw json.RawMessage) (int, bool) {
	t := strings.TrimSpace(string(raw))
	if t == "" || t == "null" {
		return 0, false
	}
	v := 0
	var n int
	var s string
	switch {
	case json.Unmarshal(raw, &n) == nil:
		v = n
	case json.Unmarshal(raw, &s) == nil:
		p, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			return 0, false
		}
		v = p
	default:
		return 0, false
	}
	if v < 1 || v > 65535 {
		return 0, false
	}
	return v, true
}

func rawString(raw json.RawMessage) string {
	var s string
	_ = json.Unmarshal(raw, &s)
	return s
}

// addrIP parses a FortiOS address — "a.b.c.d m.m.m.m", "a.b.c.d/nn" or a bare
// address. The unset address 0.0.0.0 is nil.
func addrIP(s string) net.IP {
	f := strings.Fields(s)
	if len(f) == 0 {
		return nil
	}
	a := f[0]
	if i := strings.IndexByte(a, '/'); i >= 0 {
		a = a[:i]
	}
	ip := net.ParseIP(a)
	if ip == nil || ip.IsUnspecified() {
		return nil
	}
	return ip
}

// ifaceRow is one interface as the guard reads it.
type ifaceRow struct {
	name, typ, mode string
	addrs           []net.IP // ip, secondaryip[].ip, vrrp[].vrip, management-ip
	primary         []net.IP // ip and management-ip only (what the slim table carries)
}

func parseIface(row map[string]json.RawMessage) ifaceRow {
	r := ifaceRow{name: rawString(row["name"]), typ: rawString(row["type"]), mode: rawString(row["mode"])}
	for _, k := range []string{"ip", "management-ip"} {
		if ip := addrIP(rawString(row[k])); ip != nil {
			r.addrs = append(r.addrs, ip)
			r.primary = append(r.primary, ip)
		}
	}
	var sec []struct {
		IP string `json:"ip"`
	}
	if raw, ok := row["secondaryip"]; ok && json.Unmarshal(raw, &sec) == nil {
		for _, s := range sec {
			if ip := addrIP(s.IP); ip != nil {
				r.addrs = append(r.addrs, ip)
			}
		}
	}
	var vrrp []struct {
		VRIP string `json:"vrip"`
	}
	if raw, ok := row["vrrp"]; ok && json.Unmarshal(raw, &vrrp) == nil {
		for _, v := range vrrp {
			if ip := addrIP(v.VRIP); ip != nil {
				r.addrs = append(r.addrs, ip)
			}
		}
	}
	return r
}

func holds(list []net.IP, ip net.IP) bool {
	for _, a := range list {
		if a.Equal(ip) {
			return true
		}
	}
	return false
}

// dynamicMode reports whether an interface takes its address from DHCP/PPPoE,
// where cmdb `ip` does not hold the live address.
func dynamicMode(mode string) bool { return mode == "dhcp" || mode == "pppoe" }

var fortiOSVersion = regexp.MustCompile(`v?(\d+)\.(\d+)\.(\d+)`)

// fortiOSAtLeast reports whether version is >= maj.min.patch; ok is false when
// the version cannot be read.
func fortiOSAtLeast(version string, maj, min, patch int) (atLeast, ok bool) {
	m := fortiOSVersion.FindStringSubmatch(version)
	if m == nil {
		return false, false
	}
	got := [3]int{}
	for i := range got {
		got[i], _ = strconv.Atoi(m[i+1])
	}
	want := [3]int{maj, min, patch}
	for i := range got {
		if got[i] != want[i] {
			return got[i] > want[i], true
		}
	}
	return true, true
}

// guardSideA decides whether the egress interface owns the management host.
// owner names the non-egress interface holding the host when A is false.
func guardSideA(in ipsec.GuardInput, egress string) (a tri, owner string, fail *readFail) {
	host := net.ParseIP(strings.Trim(strings.TrimSpace(in.Mgmt.Host), "[]"))
	if host == nil {
		return triUnknown, "", &readFail{why: "the device address " + strconvQuote(in.Mgmt.Host) + " is a hostname, so Firewall-Mon cannot tell which interface it lands on", fix: "Set this device's address in Firewall-Mon to its management IP, then re-run preflight."}
	}
	if egress == "" || !ipsec.SafeToken(egress) {
		return triUnknown, "", &readFail{why: "the tunnel's egress interface name cannot be read safely"}
	}

	// The egress itself: full detail, bound to the CURRENT egress name.
	var eg *ifaceRow
	body, f := usable(in, gdEgress, "interface "+egress)
	if f == nil {
		rows, ok := cmdbRows(body)
		if !ok || len(rows) != 1 {
			f = unparseable("interface " + egress)
		} else if r := parseIface(rows[0]); r.name != egress {
			f = &readFail{why: "the preflight read interface " + strconvQuote(r.name) + ", but the tunnel now egresses through " + egress, fix: "Re-run preflight.", transient: true}
		} else {
			eg = &r
		}
	}
	if eg != nil && holds(eg.addrs, host) {
		return triTrue, "", nil
	}
	// The live address — the only place a DHCP/PPPoE egress's address shows.
	liveOK := false
	if eg == nil || dynamicMode(eg.mode) {
		if lb, lf := usable(in, gdEgressLive, "the live address of "+egress); lf == nil {
			if ip, ok := liveIfaceIP(lb, egress); ok {
				liveOK = true
				if ip != nil && ip.Equal(host) {
					return triTrue, "", nil
				}
			} else if f == nil {
				f = unparseable("the live address of " + egress)
			}
		} else if f == nil {
			f = lf
		}
	}
	if f != nil {
		return triUnknown, "", f
	}
	if dynamicMode(eg.mode) && !liveOK {
		return triUnknown, "", &readFail{why: "interface " + egress + " takes its address from " + strings.ToUpper(eg.mode) + " and its live address could not be read", fix: "Re-run preflight.", transient: true}
	}

	// A is false only when the host is PROVEN to sit on another interface.
	tb, tf := usable(in, gdIfaces, "the interface table")
	if tf != nil {
		return triUnknown, "", tf
	}
	rows, ok := cmdbRows(tb)
	if !ok {
		return triUnknown, "", unparseable("the interface table")
	}
	loopbackOnly := false
	for _, row := range rows {
		r := parseIface(row)
		if r.name == egress || !holds(r.primary, host) {
			continue
		}
		if r.typ == "loopback" {
			loopbackOnly = true
			continue
		}
		return triFalse, r.name, nil
	}
	if loopbackOnly {
		return triUnknown, "", &readFail{why: in.Mgmt.Host + " is a loopback address, which may be reached through " + egress}
	}
	return triUnknown, "", &readFail{why: in.Mgmt.Host + " is not an interface address on this box (NAT/VIP, a DHCP interface, or a secondary/VRRP address on another interface)"}
}

// liveIfaceIP reads monitor/system/interface: results is an object keyed by
// interface name with a bare `ip`. ok is false when the body is unreadable or
// does not describe egress; ip is nil when the interface has no address.
func liveIfaceIP(body []byte, egress string) (ip net.IP, ok bool) {
	var env struct {
		Results map[string]struct {
			IP string `json:"ip"`
		} `json:"results"`
	}
	if json.Unmarshal(body, &env) != nil {
		return nil, false
	}
	row, found := env.Results[egress]
	if !found {
		return nil, false
	}
	return addrIP(row.IP), true
}

// guardSideB decides whether IKE-over-TCP takes the port the collector's
// traffic lands on. aKnown is whether side A resolved (the host is an address
// on this box, so the dialled port is the device's own).
func guardSideB(in ipsec.GuardInput, aKnown bool) (b tri, ike int, fail *readFail) {
	body, f := usable(in, gdSettings, "the IKE TCP port (system settings)")
	if f != nil {
		return triUnknown, 0, f
	}
	rows, ok := cmdbRows(body)
	if !ok || len(rows) != 1 {
		return triUnknown, 0, unparseable("system settings")
	}
	raw, present := rows[0]["ike-tcp-port"]
	if !present {
		newer, vok := fortiOSAtLeast(in.OSVersion, 7, 4, 2)
		if vok && !newer {
			return triFalse, 0, nil // this FortiOS has no IKE-over-TCP at all
		}
		return triUnknown, 0, &readFail{why: "system settings did not include ike-tcp-port on FortiOS " + strconvQuote(in.OSVersion)}
	}
	ike, ok = rawInt(raw)
	if !ok {
		return triUnknown, 0, badPort("ike-tcp-port", raw)
	}

	admin, adminOK := 0, false
	if gb, gf := usable(in, gdGlobal, "the HTTPS admin port (system global)"); gf == nil {
		var adminRaw json.RawMessage
		if grows, gok := cmdbRows(gb); gok && len(grows) == 1 {
			if raw, present := grows[0]["admin-sport"]; present {
				adminRaw = raw
				admin, adminOK = rawInt(raw)
			}
		}
		if !adminOK {
			f = badPort("admin-sport", adminRaw)
		}
	} else {
		f = gf
	}

	if ike == in.Mgmt.Port || (adminOK && ike == admin) {
		return triTrue, ike, nil
	}
	// A known (the host is an address on this box): the collector dials the
	// device's own port, so ike != Mgmt.Port settles B even when admin-sport is
	// unreadable (a VDOM-scoped API admin gets 403 on system/global). The one
	// shape this lets through is a port-only translation onto the box's OWN
	// address with admin-sport unreadable — accepted in the approved plan, as
	// blocking it would refuse every VDOM-admin deploy. Pinned by
	// TestGuards_DecisionTable "A true, admin-sport unreadable, ike != dialled port".
	if aKnown || adminOK {
		return triFalse, ike, nil
	}
	// A unknown: the dialled port may be translated, and the device's real
	// listening port could not be read.
	return triUnknown, ike, f
}

// Guards decides whether deploying this end would lock the API out. See the
// package comment above GuardProbe for the decision and its fail-closed rule.
func (d driver) Guards(v ipsec.RenderView, in ipsec.GuardInput) ipsec.GuardResult {
	egress := v.Local().EgressIface
	a, owner, aFail := guardSideA(in, egress)
	b, ike, bFail := guardSideB(in, a != triUnknown)

	var res ipsec.GuardResult
	switch {
	case b == triFalse:
		return res
	case a == triTrue && b == triTrue:
		res.Blockers = append(res.Blockers, ipsec.Blocker{
			Code:    ipsec.BlockerIKETCPLockout,
			Check:   gdEgress,
			Subject: egress,
			Title:   "Deploying would lock Firewall-Mon out of this device's API",
			Detail: fmt.Sprintf("The tunnel's gateway interface %s carries %s, the address the collector uses for the API, and IKE-over-TCP is on port %d (ike-tcp-port%s). "+
				"FortiOS hands TCP %d arriving at an IPsec gateway interface to IKE, so the API — and any rollback — would stop answering the moment the tunnel is written.",
				egress, in.Mgmt.Host, ike, versionNote(in.OSVersion), ike),
			Remedy: guardRemedy,
		})
		return res
	case a == triFalse && b == triTrue:
		res.Advisories = append(res.Advisories, ipsec.Advisory{
			Check:   gdEgress,
			Subject: egress,
			Title:   "HTTPS on " + egress + " will stop answering once this tunnel exists",
			Detail: fmt.Sprintf("IKE-over-TCP is on port %d, so FortiOS will hand TCP %d arriving at %s to IKE. The collector reaches %s on %s, so the API stays up — unless that traffic enters the box through %s.",
				ike, ike, egress, in.Mgmt.Host, owner, egress),
			Remedy: guardRemedy,
		})
		return res
	case a == triFalse:
		return res // B unknown, but the host is proven to sit elsewhere
	}

	// Undecidable: A true with B unknown, or A unknown with B not false.
	var whys, fixes []string
	for _, f := range []*readFail{aFail, bFail} {
		if f == nil {
			continue
		}
		whys = append(whys, f.why)
		if f.fix != "" && !contains(fixes, f.fix) {
			fixes = append(fixes, f.fix)
		}
	}
	remedy := guardRemedy
	if len(fixes) > 0 {
		remedy = strings.Join(fixes, " ") + " Or make the lockout impossible: " + guardRemedy
	}
	res.Blockers = append(res.Blockers, ipsec.Blocker{
		Code:    ipsec.BlockerLockoutUndecidable,
		Check:   gdEgress,
		Subject: egress,
		Title:   "Cannot rule out that deploying would lock Firewall-Mon out of this device's API",
		Detail: "A phase1 on " + egress + " locks the API out when that interface carries the management address and IKE-over-TCP is on the API port. " +
			"Firewall-Mon could not rule that out: " + strings.Join(whys, "; ") + ".",
		Remedy: remedy,
	})
	return res
}

func versionNote(v string) string {
	if v == "" {
		return ""
	}
	return ", FortiOS " + v
}

func strconvQuote(s string) string { return strconv.Quote(s) }

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
