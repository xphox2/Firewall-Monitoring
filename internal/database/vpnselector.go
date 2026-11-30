package database

import (
	"log"
	"strings"
	"time"

	"firewall-mon/internal/models"
	"firewall-mon/internal/netclass"
)

// ProvisionedTunnelFor resolves the provisioned tunnel a vpn_status row belongs
// to — the ONE rule the poller's connection detector, the map's peer
// attribution and the readers' dial-up state step share, so the edge, the
// panel and the badge cannot give three different answers about one row.
//
//  1. By NAME: tunnel_name, then phase1_name. The reporting device must be one
//     of the recorded endpoints — vpn_status names are free text read off a
//     device and only ipsec_tunnels.name is unique, so an unrelated firewall
//     reporting a same-named tunnel must not claim the pair.
//  2. Failing that, and ONLY for a dial-up instance row (TunnelType
//     "ipsec-dialup"), by SELECTORS. A FortiGate dial-up row carries no usable
//     name — the collector synthesizes "dialup-<peer-ip>" — so its selectors
//     are the only self-describing thing on it. MatchProvisionedBySubnets
//     requires the reporting device to be an endpoint and refuses ties.
//
// Restricting the selector arm to dial-up rows is what keeps a genuine
// road-warrior a road-warrior: a FortiClient user's row is attributed only if
// its assigned address falls inside ONE provisioned tunnel's protected subnets
// on that same device. TunnelType — not the "dialup-" name prefix — is the key,
// because the prefix is a collector fallback, not a contract.
func ProvisionedTunnelFor(provPairs map[string]ProvisionedTunnelPair, vpn models.VPNStatus) (ProvisionedTunnelPair, bool) {
	if pp, ok := provisionedByName(provPairs, vpn); ok {
		return pp, true
	}
	if vpn.TunnelType == vpnTypeDialup {
		return MatchProvisionedBySubnets(provPairs, vpn)
	}
	return ProvisionedTunnelPair{}, false
}

// vpnTypeDialup is the tunnel_type the collector stamps on every FortiGate
// dial-up table row: one row per connected PEER, always "up" (the table lists
// only connected instances), named "dialup-<peer-ip>" with no phase1 name.
const vpnTypeDialup = "ipsec-dialup"

// provisionedByName is arm 1 of ProvisionedTunnelFor.
func provisionedByName(provPairs map[string]ProvisionedTunnelPair, vpn models.VPNStatus) (ProvisionedTunnelPair, bool) {
	for _, n := range []string{vpn.TunnelName, vpn.Phase1Name} {
		if n == "" {
			continue
		}
		if pp, ok := provPairs[strings.ToLower(n)]; ok &&
			(vpn.DeviceID == pp.A || vpn.DeviceID == pp.B) {
			return pp, true
		}
	}
	return ProvisionedTunnelPair{}, false
}

// attachDialupInstanceState gives a provisioned dial-up phase1's CONFIG row the
// liveness of its connected dial-up instances.
//
// A FortiGate dial-up server reports one tunnel through two unrelated rows: the
// SSH config row carries the provisioned name (`fwm-t15`) but, being config, no
// liveness ("unknown"); the SNMP dial-up table reports each connected peer as
// its own "dialup-<peer-ip>" row. mergeVPNWriters pairs writers by NAME, so the
// two never meet and the config row sat on the map, the panels and the badges
// as a permanently gray "unknown" tunnel beside a green one (owner report,
// 2026-11-30).
//
// The rule, all of it deliberate:
//
//   - Tunnel level, not per path. A dial-up row is one entry per PEER, narrowed
//     to one arbitrary selector, and same-named instances collapse in the merge —
//     so EVERY config row of the tunnel on that device inherits from ANY of its
//     instances there. A per-selector test would leave all but one path gray.
//   - FRESH instances only (VPNEvidenceFresh). The collector hardcodes dial-up
//     rows "up" and a disconnected peer's last row is served until the grace
//     horizon, so an ungated inheritance would keep a dropped tunnel green for
//     hours.
//   - "up" only. A dial-up instance cannot report down; there is nothing else
//     to inherit, and never inheriting down keeps this off the alert path's
//     down branch entirely.
//   - The config row is MARKED (StatusInferred): it is still metadata, not an
//     observation, so counter cells must not read its 0/0 as "zero bytes
//     passed". Its timestamp becomes the instance's — the state row's, as
//     mergeVPNWriters keeps it — so freshness reflects the liveness evidence.
//   - Rows are never removed or renamed. The instance stays a visible dial-up
//     row; the config row stays the path list the panels and the phase2
//     matching read.
//
// It runs after mergeVPNWriters in all three readers, so the map, device page,
// dashboard and badge agree. A failed provisioning lookup leaves the rows
// exactly as they were.
func (d *Database) attachDialupInstanceState(rows []models.VPNStatus, now time.Time) {
	// Cheap precheck, no query: only a device carrying BOTH a config row and a
	// dial-up state row can need this. GetVPNTunnelCounts runs once per device
	// per badge refresh, so every other device must stay query-free.
	hasConfig := make(map[uint]bool)
	hasDialup := make(map[uint]bool)
	candidate := false
	for i := range rows {
		r := &rows[i]
		if isVPNStateRow(*r) {
			if r.TunnelType == vpnTypeDialup {
				hasDialup[r.DeviceID] = true
			}
		} else {
			hasConfig[r.DeviceID] = true
		}
		if hasConfig[r.DeviceID] && hasDialup[r.DeviceID] {
			candidate = true
		}
	}
	if !candidate {
		return
	}

	var provPairs map[string]ProvisionedTunnelPair
	var err error
	if d.provisionedPairsLoader != nil {
		provPairs, err = d.provisionedPairsLoader()
	} else {
		provPairs, err = d.GetProvisionedTunnelPairs()
	}
	if err != nil {
		log.Printf("VPN readers: provisioned tunnel lookup failed, dial-up state not attached: %v", err)
		return
	}
	if len(provPairs) == 0 {
		return
	}

	type tunnelOnDevice struct {
		device uint
		name   string // lower(provisioned name)
	}
	// newest fresh "up" instance per provisioned tunnel per device
	newest := make(map[tunnelOnDevice]time.Time)
	freshFrom := now.Add(-VPNEvidenceFresh)
	for i := range rows {
		r := rows[i]
		if r.TunnelType != vpnTypeDialup || r.Status != "up" || r.Timestamp.Before(freshFrom) {
			continue
		}
		// The instance carries no name, so only the selector arm can claim it.
		if _, named := provisionedByName(provPairs, r); named {
			continue
		}
		pp, ok := MatchProvisionedBySubnets(provPairs, r)
		if !ok {
			continue
		}
		k := tunnelOnDevice{r.DeviceID, strings.ToLower(pp.Name)}
		if ts, seen := newest[k]; !seen || r.Timestamp.After(ts) {
			newest[k] = r.Timestamp
		}
	}
	if len(newest) == 0 {
		return
	}

	for i := range rows {
		r := &rows[i]
		if isVPNStateRow(*r) || r.TunnelType == vpnTypeDialup {
			continue
		}
		pp, ok := provisionedByName(provPairs, *r)
		if !ok {
			continue
		}
		ts, ok := newest[tunnelOnDevice{r.DeviceID, strings.ToLower(pp.Name)}]
		if !ok {
			continue
		}
		r.Status = "up"
		r.StatusInferred = true
		r.Timestamp = ts
	}
}

// Selector matching for VPN telemetry attribution.
//
// These live here rather than in cmd/poller because they are coupled to
// ProvisionedTunnelPair (this package's type) and are needed by BOTH the
// poller's connection detection and the read paths that resolve a tunnel's
// identity for display. They were in package main, which no other package can
// import — the dependency was backwards.

// MatchProvisionedBySubnets identifies the provisioned tunnel an unnamed row
// belongs to, using the traffic it carries.
//
// A FortiGate dialup instance carries no usable tunnel name — the collector
// synthesizes one from the peer's observed address — so the selectors are the
// only self-describing thing on the row. Both must line up with the same
// tunnel's intent, from the reporting device's point of view.
//
// A tie is resolved by refusing to answer: attributing a tunnel to the wrong
// parent is worse than leaving it unattributed, because the result wears the
// "provisioned" label and looks authoritative.
func MatchProvisionedBySubnets(provPairs map[string]ProvisionedTunnelPair, vpn models.VPNStatus) (ProvisionedTunnelPair, bool) {
	if vpn.LocalSubnet == "" || vpn.RemoteSubnet == "" {
		return ProvisionedTunnelPair{}, false
	}
	var hit ProvisionedTunnelPair
	found := 0
	for _, pp := range provPairs {
		if _, _, ok := pp.SubnetsFor(vpn.DeviceID); !ok {
			continue // this device is not an endpoint of that tunnel
		}
		if provisionedCarries(pp, vpn) {
			hit = pp
			found++
		}
	}
	if found != 1 {
		return ProvisionedTunnelPair{}, false
	}
	return hit, true
}

// resolveTunnelGroups labels each row with the LOGICAL tunnel it belongs to.
//
// One tunnel arrives as several rows from several writers under unrelated
// names. On a FortiGate the SSH row carries the provisioned name (`fwm-t11`)
// but no counters — `show ... phase1-interface` reads config, not state — while
// the SNMP dialup row carries the counters under a name the collector
// synthesizes from the peer's observed address, with an EMPTY phase1_name.
// No single existing field unites them, which is why the connection-detail page
// renders a chart per row and one of them is always blank.
//
// Precedence mirrors the connection map's, so the page and the map cannot give
// different answers about which rows are one tunnel:
//
//  1. the provisioned tunnel whose NAME the row reports (tunnel_name or
//     phase1_name), guarded so the reporting device is one of its endpoints;
//  2. failing that, the provisioned tunnel whose SELECTORS the row matches —
//     this is what catches the unnamed dialup child;
//  3. failing that, phase1_name, then tunnel_name, so a row is never groupless.
//
// A failed provisioning lookup is not fatal: the fallbacks still group rows
// that share a phase1 name, which is the pre-existing behaviour.
func (d *Database) ResolveTunnelGroups(statuses []models.VPNStatus) {
	if len(statuses) == 0 {
		return
	}
	provPairs, err := d.GetProvisionedTunnelPairs()
	if err != nil {
		provPairs = nil
	}
	for i := range statuses {
		statuses[i].TunnelGroup = tunnelGroupFor(provPairs, statuses[i])
	}
}

func tunnelGroupFor(provPairs map[string]ProvisionedTunnelPair, vpn models.VPNStatus) string {
	// The reporting device must be an endpoint (provisionedByName): vpn_status
	// tunnel names are free text and only ipsec_tunnels.name is unique, so an
	// unrelated box reporting a same-named tunnel must not join the group.
	if pp, ok := provisionedByName(provPairs, vpn); ok {
		return pp.Name
	}
	// Unlike ProvisionedTunnelFor, the selector arm here is NOT limited to
	// dial-up rows: an OPNsense child of a provisioned tunnel is grouped (and
	// drawn) with it this way. The cost is accepted: a hand-built tunnel on the
	// same device whose selectors sit inside a provisioned tunnel's would join
	// that group too — but overlapping selectors on one device are already a
	// misconfiguration.
	if pp, ok := MatchProvisionedBySubnets(provPairs, vpn); ok {
		return pp.Name
	}
	if vpn.Phase1Name != "" {
		return vpn.Phase1Name
	}
	return vpn.TunnelName
}

// provisionedCarries reports whether a provisioned tunnel actually carries the
// traffic this row describes.
//
// The test is EXISTENTIAL over enabled pairs — "is there a single enabled path
// whose local side covers the reported local AND whose remote side covers the
// reported remote" — and that shape is load-bearing rather than stylistic.
// SelectorCovered is one-way containment, not equality, because IKEv2 narrowing
// legitimately reports a configured /24 as a /32. Overlapping networks within
// one end are still legal (only identical ones are rejected), so a reported
// address can sit inside BOTH an enabled and a disabled entry. Testing the
// lists independently, or finding "the" covering pair and asking whether it is
// disabled, would then reject a row that genuinely belongs to an enabled child.
//
// Falling back to the flat lists when there is no pair detail keeps route-based
// tunnels — which negotiate one 0.0.0.0/0 selector — matching as they always have.
func provisionedCarries(pp ProvisionedTunnelPair, vpn models.VPNStatus) bool {
	paths, ok := pp.PathsFor(vpn.DeviceID)
	if !ok {
		// No pair detail (route-based): the flat lists are authoritative.
		local, remote, isEnd := pp.SubnetsFor(vpn.DeviceID)
		return isEnd &&
			netclass.SelectorCovered(local, vpn.LocalSubnet) &&
			netclass.SelectorCovered(remote, vpn.RemoteSubnet)
	}
	for _, path := range paths {
		if netclass.SelectorCovered(path[:1], vpn.LocalSubnet) &&
			netclass.SelectorCovered(path[1:2], vpn.RemoteSubnet) {
			return true
		}
	}
	return false
}
