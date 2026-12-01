// Package fortigate renders the vendor-neutral IPSec intent to the FortiOS REST
// cmdb API (route-based / interface-mode IKEv2 site-to-site). A
// phase1-interface POST auto-creates the tunnel interface; phase2 uses 0/0
// selectors; static routes + firewall policies steer traffic. All objects are
// named/tagged `fwm-t<ID>` (and routes/policies use deterministic seq-num/
// policyid keys, see internal/ipsec/allocation.go) so RenderRemove deletes
// exactly what Render created and nothing else.
//
// Writes go over REST (POST to create a cmdb table object, PUT to update one by
// mkey, DELETE by mkey) — the same transport the preflight already proves
// against the live box. FortiGate constraints in the descriptor: phase1 names
// cap at 15 chars; GCM is IKEv2-only; the phase1 `proposal` appends the PRF for
// AEAD ciphers. Bodies are pinned to FortiOS 7.6.7 request shapes.
package fortigate

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"firewall-mon/internal/ipsec"
)

const templateVersion = "fortios-rest-v1"

type driver struct{}

func init() { ipsec.Register(driver{}) }

func (driver) Capabilities() ipsec.CapabilityDescriptor {
	return ipsec.CapabilityDescriptor{
		Vendor:      "fortigate",
		IKEVersions: []ipsec.IKEVersion{ipsec.IKEv2, ipsec.IKEv1},
		// Both modes: route-based = VTI + 0/0 phase2 selectors; policy-based = the
		// same VTI but with SPECIFIC phase2 selectors (FortiOS 7.6 removed the legacy
		// no-VTI action=ipsec mode). Policy-based is what interops with a policy-based
		// OPNsense peer (matching specific selectors).
		Modes:      []ipsec.Mode{ipsec.ModeRouteBased, ipsec.ModePolicyBased},
		Encryption: []ipsec.Encryption{ipsec.EncAES256GCM16, ipsec.EncAES128GCM16, ipsec.EncAES256CBC, ipsec.EncAES128CBC},
		Integrity:  []ipsec.Integrity{ipsec.IntegritySHA512, ipsec.IntegritySHA384, ipsec.IntegritySHA256},
		PRF:        []ipsec.PRF{ipsec.PRFSHA512, ipsec.PRFSHA384, ipsec.PRFSHA256},
		DHGroups:   []ipsec.DHGroup{ipsec.DHGroup21, ipsec.DHGroup20, ipsec.DHGroup19, ipsec.DHGroup16, ipsec.DHGroup15, ipsec.DHGroup14},
		PFS:        true,
		MSSClamp:   true,

		MaxTunnelNameLen:       15,
		RequiresFirewallPolicy: true,
		// FortiGate policies name their src/dst interfaces explicitly.
		UsesLANIface:    true,
		AutoObjects:     []string{"tunnel_interface", "static_route", "blackhole_route", "firewall_policy"},
		SelectorModel:   ipsec.SelectorZero,
		IDTypes:         []ipsec.IDType{ipsec.IDTypeIP, ipsec.IDTypeFQDN, ipsec.IDTypeKeyID},
		PushTransport:   ipsec.PushREST,
		RendererName:    "fortios_rest",
		TemplateVersion: templateVersion,
	}
}

const (
	cmdbPhase1 = "/api/v2/cmdb/vpn.ipsec/phase1-interface"
	cmdbPhase2 = "/api/v2/cmdb/vpn.ipsec/phase2-interface"
	cmdbIface  = "/api/v2/cmdb/system/interface"
	cmdbRoute  = "/api/v2/cmdb/router/static"
	cmdbPolicy = "/api/v2/cmdb/firewall/policy"
)

func (d driver) Render(v ipsec.RenderView) (ipsec.Artifact, error) {
	in := v.Intent
	local, remote := v.Local(), v.Remote()
	name := in.Name

	// VTI addressing is mandatory for this driver in BOTH modes (the design keeps
	// the VTI + routes: FortiOS 7.6 removed the legacy no-VTI action=ipsec mode).
	// An end with no InnerIP is a broken intent (e.g. persisted before policy-mode
	// allocation shipped) — refuse to render rather than emit a step whose empty
	// "ip" the device would reject mid-apply (the fwm-t4 HTTP 500).
	if local.InnerIP == "" || remote.InnerIP == "" {
		return ipsec.Artifact{}, fmt.Errorf("fortigate render needs VTI addressing on both ends (InnerIP empty) — re-save the tunnel to rehydrate its derived fields")
	}
	// Same fail-fast for the inside interfaces: with none, policySteps would emit
	// "srcintf": [] — a body the device rejects and conformance does not model
	// (it validates only `action`). Validation blocks this before deploy, but
	// preview renders without that gate, so keep the invariant local to Render.
	if len(local.EffectiveLANIfaces()) == 0 {
		return ipsec.Artifact{}, fmt.Errorf("fortigate render needs at least one LAN interface — the firewall policies have no source/destination without one")
	}

	p1, err := phase1Proposal(in.IKE)
	if err != nil {
		return ipsec.Artifact{}, err
	}
	p2, err := phase2Proposal(in.ESP)
	if err != nil {
		return ipsec.Artifact{}, err
	}

	// phase1-interface. A dynamic remote peer (RFC1918/behind-NAT initiator) is
	// rendered as type=dynamic with no remote-gw; a static peer sets it. The PSK
	// rides the body via the %PSK% placeholder (injected into the real step,
	// masked in the preview) — validPSK guarantees it stays JSON-safe.
	// net-device=enable: the phase1 POST auto-creates the (kernel) tunnel
	// interface the VTI addressing step and firewall policies depend on — without
	// it the cmdb object exists but nothing forwards. (A STATIC peer's per-subnet
	// routes also ride that interface; a dialup peer gets no driver-owned routes
	// at all — see tunnelRoutesNeeded.)
	p1body := map[string]any{
		"name":         name,
		"interface":    local.EgressIface,
		"ike-version":  ikeVer(in.IKEVersion),
		"net-device":   "enable",
		"proposal":     p1,
		"dhgrp":        string(in.IKE.DH),
		"peertype":     "one",
		"localid-type": idType(local.LocalID.Type),
		"localid":      local.LocalID.Value,
		"peerid":       remote.LocalID.Value,
		"psksecret":    "%PSK%",
	}
	if remote.Dynamic {
		p1body["type"] = "dynamic"
		// Dialup: FortiOS must inject the reverse routes itself, bound to the
		// peer's sub-tunnel, because a static route naming the parent carries the
		// wrong tun_id and cannot select a sub-tunnel (see tunnelRoutesNeeded).
		// Render pairs this with NOT emitting its own per-subnet tunnel routes —
		// the two settings are a matched pair and must not be changed apart.
		p1body["add-route"] = "enable"
	} else {
		p1body["type"] = "static"
		p1body["remote-gw"] = remote.PeerIP
		// Static peer: one tunnel whose tun_id is the remote gateway, so Render's
		// own routes bind correctly and FortiOS must not add competing ones.
		p1body["add-route"] = "disable"
	}
	if in.IKELifetimeSecs > 0 {
		p1body["keylife"] = in.IKELifetimeSecs
	}
	if in.DPD.DelaySecs > 0 {
		p1body["dpd"] = "on-idle"
		p1body["dpd-retryinterval"] = in.DPD.DelaySecs
	}
	p1json := jsonBody(p1body)

	// phase2-interface. Route-based ⇒ one phase2 with 0/0 selectors (routing steers
	// traffic). Policy-based ⇒ one phase2 per (local×remote) subnet pair with the
	// SPECIFIC selectors, so TSi/TSr match a policy-based (specific-selector) peer
	// exactly. The VTI + routes stay either way (FortiOS 7.6 removed no-VTI mode).
	childLife := local.ChildLifetimeSecs
	if childLife <= 0 {
		childLife = 3600
	}
	pfsEnable, pfsGrp := "disable", ""
	if in.ESP.PFS != ipsec.DHGroupNone {
		pfsEnable, pfsGrp = "enable", string(in.ESP.PFS)
	}
	mkPhase2 := func(mkey, src, dst string) ipsec.ApplyStep {
		body := map[string]any{
			"name":           mkey,
			"phase1name":     name,
			"proposal":       p2,
			"keylifeseconds": childLife,
			"src-subnet":     src,
			"dst-subnet":     dst,
			"pfs":            pfsEnable,
		}
		if pfsGrp != "" {
			body["dhgrp"] = pfsGrp
		}
		// Keep the phase 2 up without traffic. FortiOS neither renews an idle
		// phase-2 SA nor brings one back until traffic asks for it, so an idle
		// tunnel dropped at its first lifetime expiry and stayed down (seen live
		// 2026-11-30: phase 1 up, DPD fine, no SA for hours). auto-negotiate
		// negotiates the SA unprompted and renews it before expiry (it implies
		// keepalive). Only an end with a static remote gateway can initiate; a
		// dial-up SERVER end (remote.Dynamic ⇒ phase1 type dynamic) cannot, so
		// the key is left off there and the peer's renewal keeps its SA alive.
		if !remote.Dynamic {
			body["auto-negotiate"] = "enable"
		}
		return fgAPI("phase2-interface ("+src+" ↔ "+dst+")", "POST", cmdbPhase2, jsonBody(body))
	}

	// VTI addressing + MSS clamp — the interface is auto-created by the phase1
	// POST, so PUT (update) it by name rather than POST.
	ifbody := map[string]any{
		"ip":          local.InnerIP + " 255.255.255.255",
		"remote-ip":   remote.InnerIP + " 255.255.255.252",
		"allowaccess": "ping",
	}
	if local.MSSClamp > 0 {
		ifbody["tcp-mss-sender"] = local.MSSClamp
		ifbody["tcp-mss-receiver"] = local.MSSClamp
	}

	steps := []ipsec.ApplyStep{
		fgAPI("phase1-interface (IKE gateway)", "POST", cmdbPhase1, inject(p1json, in.PSK)),
	}
	for _, p := range fgPhase2Pairs(name, in, v.Self) {
		if !p.enabled {
			continue // path switched off: no selector, so it carries nothing
		}
		steps = append(steps, mkPhase2(p.mkey, p.src, p.dst))
	}
	steps = append(steps, fgAPI("tunnel interface addressing"+mssNote(local.MSSClamp), "PUT", cmdbIface+"/"+name, jsonBody(ifbody)))
	steps = append(steps, routeSteps(in.ID, name, local, remote)...)
	steps = append(steps, policySteps(in.ID, name, local.EffectiveLANIfaces())...)

	// Preview: the phase1 body is masked (it carries the PSK); everything else is
	// shown verbatim (no secrets).
	preview := make([]string, 0, len(steps))
	for _, s := range steps {
		body := s.Body
		// Mask the phase1 body (it carries the PSK) — keyed on the step's identity,
		// not its position, so a future reorder can't unmask the PSK in the preview.
		if s.Method == "POST" && s.Path == cmdbPhase1 {
			body = redact(p1json)
		}
		preview = append(preview, s.Method+" "+s.Path+"\n"+body)
	}

	auto := []string{"tunnel interface " + name}
	if tunnelRoutesNeeded(remote) {
		auto = append(auto, "static route(s)")
	} else {
		auto = append(auto, "reverse route(s) injected by the device (dialup peer: phase1 add-route)")
	}
	auto = append(auto, "blackhole route(s) (distance 254)", "2 firewall policies")
	if peerRouteNeeded(local, remote) {
		auto = append(auto, "peer /32 host route (self-lockout guard)")
	}
	return ipsec.Artifact{
		Vendor:          "fortigate",
		Kind:            ipsec.ArtifactApply,
		Steps:           steps,
		Checksum:        ipsec.ChecksumSteps(steps),
		TemplateVersion: templateVersion,
		PreviewText:     strings.Join(preview, "\n\n"),
		AutoObjects:     auto,
	}, nil
}

func (d driver) RenderRemove(v ipsec.RenderView) (ipsec.Artifact, error) {
	in := v.Intent
	local, remote := v.Local(), v.Remote()
	name := in.Name

	// Reverse dependency order: policies → routes → phase2 → phase1. The tunnel
	// interface is owned by the phase1-interface and is reaped when phase1 is
	// deleted, so there is NO explicit interface DELETE (it would 404 after, or
	// be "in use" before). Deletes by the same deterministic mkeys Render used.
	var steps []ipsec.ApplyStep
	// policies (index 1 then 0 — reverse of create)
	steps = append(steps,
		fgDelete("delete firewall policy (tunnel→LAN)", cmdbPolicy+"/"+itoa(ipsec.FGPolicyKey(in.ID, 1))),
		fgDelete("delete firewall policy (LAN→tunnel)", cmdbPolicy+"/"+itoa(ipsec.FGPolicyKey(in.ID, 0))),
	)
	// routes (reverse creation order)
	for i := routeCount(local, remote) - 1; i >= 0; i-- {
		steps = append(steps, fgDelete("delete static route", cmdbRoute+"/"+itoa(ipsec.FGRouteKey(in.ID, i))))
	}
	// phase2 objects (reverse of create) before phase1 — sweeping the WHOLE slot
	// space, disabled paths included, exactly as the route sweep above does.
	//
	// This is not tidiness. RunApply's remove loop is continue-on-error, so a
	// rollback can fail on one phase2 DELETE and still delete phase1, leaving an
	// orphan phase2 with no phase1. ForceResetIPSecDeploy then returns the tunnel
	// to draft; if the operator disables that very path and redeploys, preflight
	// probes only ENABLED mkeys, misses the orphan, recreates phase1 — and the
	// orphan binds to it by phase1name, putting the disabled path back on the
	// wire. Sweeping every slot keeps the orphan in the next rollback's snapshot
	// so it is reaped rather than becoming permanently invisible.
	//
	// A DELETE of a never-created mkey is treated as success by the collector, so
	// the extra steps cost nothing.
	pairs := fgPhase2Pairs(name, in, v.Self)
	for i := len(pairs) - 1; i >= 0; i-- {
		steps = append(steps, fgDelete("delete phase2-interface", cmdbPhase2+"/"+pairs[i].mkey))
	}
	steps = append(steps, fgDelete("delete phase1-interface (reaps the VTI)", cmdbPhase1+"/"+name))

	preview := make([]string, 0, len(steps))
	for _, s := range steps {
		preview = append(preview, s.Method+" "+s.Path)
	}
	return ipsec.Artifact{
		Vendor: "fortigate", Kind: ipsec.ArtifactRemove, Steps: steps,
		Checksum: ipsec.ChecksumSteps(steps), TemplateVersion: templateVersion,
		PreviewText: strings.Join(preview, "\n\n"),
	}, nil
}

func (d driver) StatusProbe(v ipsec.RenderView) []ipsec.ProbeStep {
	return []ipsec.ProbeStep{{
		Kind:   ipsec.StepHTTPAPI,
		Method: "GET",
		Path:   "/api/v2/monitor/vpn/ipsec?vdom=root",
	}}
}

// PreflightProbe emits read-only FortiOS REST GETs: the monitor system-status
// (auth + FortiOS version) and the cmdb objects Render would create — all named
// after the tunnel — so a name/VTI collision is detected before any write. The
// cmdb GETs return 404 when the object is absent (the healthy pre-deploy state).
func (d driver) PreflightProbe(v ipsec.RenderView) []ipsec.PreflightStep {
	in := v.Intent
	local, remote := v.Local(), v.Remote()
	name := in.Name
	steps := []ipsec.PreflightStep{
		{Check: "auth", Method: "GET", Path: "/api/v2/monitor/system/status"},
		{Check: "phase1", Method: "GET", Path: cmdbPhase1 + "/" + name, ExpectAbsent: true},
	}
	for _, p := range fgPhase2Pairs(name, in, v.Self) {
		if !p.enabled {
			// Probing a disabled mkey would demand it be ABSENT, and the collector
			// re-runs these post-write expecting PRESENT — so this cannot become a
			// collision check without a coordinated collector change.
			continue
		}
		steps = append(steps, ipsec.PreflightStep{Check: "phase2", Method: "GET", Path: cmdbPhase2 + "/" + p.mkey, ExpectAbsent: true})
	}
	steps = append(steps, ipsec.PreflightStep{Check: "vti", Method: "GET", Path: cmdbIface + "/" + name, ExpectAbsent: true})
	// The static-route seq-nums and policy IDs a deploy would create use the same
	// deterministic keys Render/RenderRemove use, so the collision precheck reads
	// the EXACT objects and the post-write verify counts them exactly (a test pins
	// PreflightProbe's keys == Render's).
	for _, i := range createdRouteIndices(local, remote) {
		steps = append(steps, ipsec.PreflightStep{
			Check: "route", Method: "GET", Path: cmdbRoute + "/" + itoa(ipsec.FGRouteKey(in.ID, i)), ExpectAbsent: true,
		})
	}
	steps = append(steps,
		ipsec.PreflightStep{Check: "policy", Method: "GET", Path: cmdbPolicy + "/" + itoa(ipsec.FGPolicyKey(in.ID, 0)), ExpectAbsent: true},
		ipsec.PreflightStep{Check: "policy", Method: "GET", Path: cmdbPolicy + "/" + itoa(ipsec.FGPolicyKey(in.ID, 1)), ExpectAbsent: true},
	)
	return steps
}

func (d driver) ParseStatus(raw string, v ipsec.RenderView) (ipsec.TunnelStatus, error) {
	st := ipsec.TunnelStatus{IKE: ipsec.SAUnknown, Child: ipsec.SAUnknown}
	// FortiOS monitor/vpn/ipsec returns one entry per phase1, keyed by name,
	// each with a connection-phase and per-proxyid (phase2) statuses. The device
	// hosts many tunnels, so entries MUST be matched by this tunnel's name —
	// a bare "any status up anywhere" check would false-up.
	//
	// A NAT/dialup peer (e.g. a peer behind NAT dialling in) makes FortiOS split
	// this tunnel across TWO entries: a bare parent (name==tunnel, empty proxyid)
	// and one per-peer instance (name=="<tunnel>_N", parent==tunnel) that carries
	// the live phase2. Match BOTH — name==tunnel OR parent==tunnel — and aggregate
	// across them, or a dialup instance's up proxyid is missed and a healthy
	// tunnel is misreported as child-down.
	var doc struct {
		Results []struct {
			Name            string `json:"name"`
			Parent          string `json:"parent"`
			ConnectionPhase string `json:"connection-phase"`
			ProxyID         []struct {
				Status string `json:"status"`
			} `json:"proxyid"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return st, fmt.Errorf("unparseable FortiOS monitor document: %w", err)
	}
	name := v.Intent.Name
	found, childUp, ikePhaseUp, ikePhaseReported := false, false, false, false
	for _, e := range doc.Results {
		if e.Name != name && e.Parent != name {
			continue
		}
		found = true
		for _, p := range e.ProxyID {
			if strings.EqualFold(p.Status, "up") {
				childUp = true
			}
		}
		switch {
		case strings.EqualFold(e.ConnectionPhase, "up"):
			ikePhaseUp = true
		case e.ConnectionPhase != "":
			ikePhaseReported = true // phase1 state reported, and it isn't up
		}
	}
	if !found {
		// We just deployed this tunnel; its absence from the monitor list is a
		// definitive not-established, not an ambiguity.
		st.IKE, st.Child = ipsec.SADown, ipsec.SADown
		st.RawError = "tunnel " + name + " not present in monitor/vpn/ipsec"
		return st, nil
	}
	if childUp {
		st.Child = ipsec.SAUp
	} else {
		// No phase2 SA up in any matched entry (incl. a bare parent with zero
		// proxyids).
		st.Child = ipsec.SADown
	}
	switch {
	case childUp:
		st.IKE = ipsec.SAUp // a phase2 SA can't exist without phase1
	case ikePhaseUp:
		st.IKE = ipsec.SAUp
	case ikePhaseReported:
		st.IKE = ipsec.SADown
	}
	return st, nil
}

// ---- helpers ----

func fgAPI(desc, method, path, body string) ipsec.ApplyStep {
	return ipsec.ApplyStep{Kind: ipsec.StepHTTPAPI, Description: desc, Method: method, Path: path, Body: body}
}

func fgDelete(desc, path string) ipsec.ApplyStep {
	return ipsec.ApplyStep{Kind: ipsec.StepHTTPAPI, Description: desc, Method: "DELETE", Path: path}
}

// jsonBody marshals a cmdb request body. encoding/json sorts map keys, so the
// output is deterministic (stable checksum across renders).
func jsonBody(m map[string]any) string {
	b, _ := json.Marshal(m)
	return string(b)
}

func inject(block, psk string) string { return strings.ReplaceAll(block, "%PSK%", psk) }
func redact(block string) string      { return strings.ReplaceAll(block, "%PSK%", "********") }
func itoa(n int) string               { return strconv.Itoa(n) }
func mssNote(m int) string {
	if m > 0 {
		return " + MSS clamp"
	}
	return ""
}

// tunnelRoutesNeeded reports whether Render must install its OWN static routes
// for the remote protected subnets.
//
// It must NOT for a dynamic (dialup) peer. Since FortiOS 7.0.1 a route is bound
// to a tunnel by tun_id rather than by a route-tree search, and a dialup phase1
// gives every peer a sub-tunnel with its own tun_id (the peer's address) while
// the PARENT interface keeps a different one. A hand-written static route naming
// the parent therefore carries a tun_id that matches no sub-tunnel, and FortiOS
// has no way to pick the correct outgoing sub-tunnel: traffic decrypts inbound
// but is dropped at IPsec egress ("No matching IPsec selector"), so the tunnel
// comes up and silently carries nothing outbound.
//
// For dialup the supported mechanism is phase1 add-route (set alongside this in
// Render): FortiOS injects a route per negotiated phase2 selector at distance 15
// bound to the correct sub-tunnel. Those injected routes LOSE to a distance-10
// static, so emitting ours as well does not merely duplicate them — it shadows
// them and reinstates the bug. Confirmed live on FortiOS 7.6.7: with the statics
// removed and add-route on, the RIB switched to `iface fwm-t9_0 gw <peer>
// dist 15` and traffic flowed both ways on every subnet pair.
func tunnelRoutesNeeded(remote *ipsec.EndpointSpec) bool { return !remote.Dynamic }

// routeSteps builds the static-route POSTs: one per remote protected subnet via
// the VTI (STATIC peers only — see tunnelRoutesNeeded), a blackhole per subnet
// (distance 254 — drop, don't leak, when the tunnel is down), and the
// conditional peer /32 (see peerRouteNeeded). seq-nums are the deterministic
// keys RenderRemove deletes.
//
// idx advances over the per-subnet tunnel-route slots even when they are not
// emitted, so the blackhole and peer seq-nums are IDENTICAL for a dynamic and a
// static peer. That keeps the key space stable: a tunnel deployed before this
// fix has its blackholes at the same seq-nums, so RenderRemove still reaps them.
func routeSteps(tid uint, name string, local, remote *ipsec.EndpointSpec) []ipsec.ApplyStep {
	var steps []ipsec.ApplyStep
	idx := 0
	for _, s := range remote.ProtectedSubnets {
		if !tunnelRoutesNeeded(remote) {
			idx++ // slot reserved but deliberately not created (dialup: add-route owns it)
			continue
		}
		steps = append(steps, fgAPI("static route "+s+" via tunnel", "POST", cmdbRoute, jsonBody(map[string]any{
			"seq-num": ipsec.FGRouteKey(tid, idx), "dst": cidrToFGT(s), "device": name, "comment": name,
		})))
		idx++
	}
	for _, s := range remote.ProtectedSubnets {
		steps = append(steps, fgAPI("blackhole route "+s+" (distance 254)", "POST", cmdbRoute, jsonBody(map[string]any{
			"seq-num": ipsec.FGRouteKey(tid, idx), "dst": cidrToFGT(s), "blackhole": "enable", "distance": 254, "comment": name,
		})))
		idx++
	}
	if peerRouteNeeded(local, remote) {
		steps = append(steps, fgAPI("peer /32 host route via WAN (self-lockout guard)", "POST", cmdbRoute, jsonBody(map[string]any{
			"seq-num": ipsec.FGRouteKey(tid, idx), "dst": remote.PeerIP + " 255.255.255.255",
			"gateway": local.Gateway, "device": local.EgressIface, "comment": name,
		})))
	}
	return steps
}

// policySteps emits the two accept policies that carry tunnel traffic to and
// from the inside network(s).
//
// It stays TWO policies regardless of how many LAN interfaces are given:
// FortiOS models srcintf/dstintf as member tables (verified against a live
// FortiOS 7.6 box — `firewall/policy?action=schema` reports
// "category":"table","member_table":true), so N interfaces are N members of one
// policy rather than N policies. That keeps the policy ids, names and the whole
// preflight/remove key space identical to the single-interface case — and avoids
// the name collision that per-interface policies would hit, since FortiOS
// enforces unique non-empty policy names and every copy would want `<name>-out`.
//
// Members are OR-matched at policy lookup, so a subnet list spanning several
// ports is covered by one pair. The one operator-visible cost is that a
// multi-interface policy disables the GUI's Interface Pair View for that list.
func policySteps(tid uint, name string, lans []string) []ipsec.ApplyStep {
	members := func(names ...string) []map[string]string {
		out := make([]map[string]string, 0, len(names))
		for _, n := range names {
			out = append(out, map[string]string{"name": n})
		}
		return out
	}
	lanMembers := members(lans...)
	tunMembers := members(name)
	mkPolicy := func(id int, pname string, srcintf, dstintf []map[string]string) string {
		return jsonBody(map[string]any{
			"policyid": id, "name": pname,
			"srcintf": srcintf,
			"dstintf": dstintf,
			"srcaddr": []map[string]string{{"name": "all"}},
			"dstaddr": []map[string]string{{"name": "all"}},
			"action":  "accept", "schedule": "always",
			"service":  []map[string]string{{"name": "ALL"}},
			"comments": name,
		})
	}
	return []ipsec.ApplyStep{
		fgAPI("firewall policy (LAN → tunnel)", "POST", cmdbPolicy, mkPolicy(ipsec.FGPolicyKey(tid, 0), name+"-out", lanMembers, tunMembers)),
		fgAPI("firewall policy (tunnel → LAN)", "POST", cmdbPolicy, mkPolicy(ipsec.FGPolicyKey(tid, 1), name+"-in", tunMembers, lanMembers)),
	}
}

// peerRouteNeeded reports whether a peer /32 host route must be pinned: a local
// protected-subnet route would otherwise pull the peer's own WAN IP into the
// tunnel (self-lockout). Needs a Gateway to point the /32 at; without one the
// route isn't rendered and validation raises a self_lockout WARNING (a WAN
// default route may already cover the peer, so it's acknowledgeable, not a block).
// It is meaningless — and actively harmful — for a DYNAMIC peer. This FortiGate
// never dials a dialup peer (the peer initiates, and ESP returns to whatever
// source the NAT presents), so its PeerIP is not an IKE endpoint that could be
// locked out; for a dynamic end it is the management address. Pinning a /32 for
// it out the WAN at FortiOS's default distance 10 would beat the add-route
// injected /24 at distance 15 and send traffic destined for a legitimate host
// inside the peer's LAN out the WAN in cleartext instead of down the tunnel.
func peerRouteNeeded(local, remote *ipsec.EndpointSpec) bool {
	if remote.Dynamic {
		return false
	}
	return local.Gateway != "" && ipsec.SubnetContainsIP(remote.ProtectedSubnets, remote.PeerIP)
}

// routeCount is the size of the route-key SLOT SPACE, not the number of routes
// actually created (a dialup peer reserves but does not fill the per-subnet
// tunnel-route slots). RenderRemove sweeps the whole slot space deliberately:
// a DELETE of a never-created key is treated as success by the collector, and
// sweeping it also reaps the parent-bound statics left by a tunnel deployed
// before the dialup fix.
func routeCount(local, remote *ipsec.EndpointSpec) int {
	n := len(remote.ProtectedSubnets) * 2
	if peerRouteNeeded(local, remote) {
		n++
	}
	return n
}

// createdRouteIndices lists the route slots Render actually POSTs. PreflightProbe
// checks exactly these: a slot Render skips must not be probed, because the
// collector re-runs the same GETs after the write expecting each object to be
// PRESENT, and a never-created route would fail that verification.
func createdRouteIndices(local, remote *ipsec.EndpointSpec) []int {
	n := len(remote.ProtectedSubnets)
	idx := make([]int, 0, routeCount(local, remote))
	if tunnelRoutesNeeded(remote) {
		for i := 0; i < n; i++ {
			idx = append(idx, i)
		}
	}
	for i := n; i < 2*n; i++ {
		idx = append(idx, i) // blackholes are always created
	}
	if peerRouteNeeded(local, remote) {
		idx = append(idx, 2*n)
	}
	return idx
}

// fgPhase2Pair is one phase2-interface: its cmdb mkey (name) + FortiGate-format
// selectors, plus whether the operator has this path switched ON.
//
// RenderRemove/PreflightProbe enumerate the SAME pairs to stay in sync — but
// they do NOT all consume `enabled` the same way; see fgPhase2Pairs.
type fgPhase2Pair struct {
	mkey, src, dst string
	enabled        bool
}

// fgPhase2Pairs returns EVERY phase2 slot for the tunnel, enabled or not.
// Route-based = one 0/0 pair keyed by the tunnel name. Policy-based = one pair
// per (local×remote) protected-subnet, keyed `name` (first) then `name-<k>` —
// FortiGate holds a single src/dst pair per phase2, so multiple selectors need
// multiple phase2s.
//
// The mkey suffix comes from the pair's index in the FULL cross product and is
// never compacted, so disabling a path leaves every other path's device object
// exactly where it was. Compacting would slide `name-3` down to `name-2` and
// silently re-point a live object at a different selector.
//
// Callers decide what to do with disabled slots:
//   - Render and PreflightProbe SKIP them (nothing is created, nothing probed).
//   - RenderRemove sweeps them ALL. That is deliberate — see its comment.
func fgPhase2Pairs(name string, in *ipsec.TunnelIntent, self int) []fgPhase2Pair {
	paths := in.PathsFor(self)
	if len(paths) == 0 {
		// Either side empty: FortiOS still needs a selector, and 0/0 is what this
		// driver has always fallen back to here.
		return []fgPhase2Pair{{name, "0.0.0.0 0.0.0.0", "0.0.0.0 0.0.0.0", true}}
	}
	if in.Mode != ipsec.ModePolicyBased {
		return []fgPhase2Pair{{name, "0.0.0.0 0.0.0.0", "0.0.0.0 0.0.0.0", true}}
	}
	pairs := make([]fgPhase2Pair, 0, len(paths))
	for _, p := range paths {
		mkey := name
		if p.Index > 0 {
			mkey = fmt.Sprintf("%s-%d", name, p.Index)
		}
		pairs = append(pairs, fgPhase2Pair{mkey, cidrToFGT(p.Local), cidrToFGT(p.Remote), p.Enabled})
	}
	return pairs
}

func ikeVer(v ipsec.IKEVersion) string {
	if v == ipsec.IKEv1 {
		return "1"
	}
	return "2"
}

func idType(t ipsec.IDType) string {
	switch t {
	case ipsec.IDTypeFQDN:
		return "fqdn"
	case ipsec.IDTypeKeyID:
		return "keyid"
	default:
		return "address"
	}
}

// phase1Proposal maps the neutral IKE proposal to a FortiOS phase1 proposal
// string. GCM (AEAD) appends the PRF; CBC appends the integrity hash.
func phase1Proposal(p ipsec.IKEProposal) (string, error) {
	enc, err := encToken(p.Enc)
	if err != nil {
		return "", err
	}
	if isGCM(p.Enc) {
		prf, err := prfToken(p.PRF)
		if err != nil {
			return "", err
		}
		return enc + "-" + prf, nil
	}
	integ, err := integToken(p.Integ)
	if err != nil {
		return "", err
	}
	return enc + "-" + integ, nil
}

func phase2Proposal(p ipsec.ESPProposal) (string, error) {
	enc, err := encToken(p.Enc)
	if err != nil {
		return "", err
	}
	if isGCM(p.Enc) {
		return enc, nil
	}
	integ, err := integToken(p.Integ)
	if err != nil {
		return "", err
	}
	return enc + "-" + integ, nil
}

func isGCM(e ipsec.Encryption) bool {
	return e == ipsec.EncAES256GCM16 || e == ipsec.EncAES128GCM16
}

func encToken(e ipsec.Encryption) (string, error) {
	switch e {
	case ipsec.EncAES256GCM16:
		return "aes256gcm", nil
	case ipsec.EncAES128GCM16:
		return "aes128gcm", nil
	case ipsec.EncAES256CBC:
		return "aes256", nil
	case ipsec.EncAES128CBC:
		return "aes128", nil
	case ipsec.Enc3DES:
		return "3des", nil
	}
	return "", fmt.Errorf("fortigate: unsupported encryption %q", e)
}

func integToken(i ipsec.Integrity) (string, error) {
	switch i {
	case ipsec.IntegritySHA512:
		return "sha512", nil
	case ipsec.IntegritySHA384:
		return "sha384", nil
	case ipsec.IntegritySHA256:
		return "sha256", nil
	case ipsec.IntegritySHA1:
		return "sha1", nil
	}
	return "", fmt.Errorf("fortigate: unsupported integrity %q", i)
}

func prfToken(p ipsec.PRF) (string, error) {
	switch p {
	case ipsec.PRFSHA512:
		return "prfsha512", nil
	case ipsec.PRFSHA384:
		return "prfsha384", nil
	case ipsec.PRFSHA256:
		return "prfsha256", nil
	}
	return "", fmt.Errorf("fortigate: unsupported prf %q", p)
}

// cidrToFGT turns "10.0.0.0/24" into FortiGate "10.0.0.0 255.255.255.0".
func cidrToFGT(cidr string) string {
	ip, mask, ok := splitCIDR(cidr)
	if !ok {
		return cidr
	}
	return ip + " " + mask
}
