package handlers

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"
)

// The server side of the IKE-TCP lockout guard (ipsec.Guarder): the deploy
// gate and the preflight report both judge an end from its LATEST preflight's
// device reads, evaluated against the CURRENT intent and device address.

// ipsecPreflightMaxAge bounds how old a preflight the deploy gate accepts.
// Same horizon as ipsecAutoRollbackMaxAge: device state an hour old (a
// firmware upgrade can flip ike-tcp-port to its 7.6.1 default of 443) is not
// evidence about the box being written now.
const ipsecPreflightMaxAge = time.Hour

// ipsecTokenFingerprint is a short one-way fingerprint of a device API token,
// recorded with a preflight so a token change (possibly to another VDOM)
// invalidates it. Never the token itself: the preflight state is stored in
// plain JSON on the tunnel row.
func ipsecTokenFingerprint(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte("fwmon-preflight-token:" + token))
	return hex.EncodeToString(sum[:8])
}

// ipsecPreflightClockSkew is how far in the future a preflight's recorded start
// may sit (server clock adjustments) before it is treated as unreadable.
const ipsecPreflightClockSkew = 5 * time.Minute

// ipsecAPIPort is the port the collector dials for a device's REST API.
func ipsecAPIPort(dev *models.Device) int {
	if dev.APIPort == 0 {
		return 443
	}
	return dev.APIPort
}

// preflightReportView is the part of the collector's PreflightReport the
// server reads: the firmware version from the auth step and each check row.
type preflightReportView struct {
	OSVersion string `json:"os_version"`
	Checks    []struct {
		Check      string `json:"check"`
		StatusCode int    `json:"status_code"`
		Note       string `json:"note"`
		Body       string `json:"body"`
	} `json:"checks"`
}

func parsePreflightReport(result []byte) (*preflightReportView, bool) {
	var rep preflightReportView
	if json.Unmarshal(result, &rep) != nil {
		return nil, false
	}
	return &rep, true
}

// preflightReads collects the rows of the given (ReturnBody) checks. guard
// reports whether ANY guardChecks row is present (a report from before the
// guard existed has none). old reports a collector that predates ReturnBody:
// at least one ReturnBody row answered 2xx and none carries a body or a note
// (a current collector always returns one or the other for a 2xx).
func preflightReads(rep *preflightReportView, returnBody, guardChecks map[string]bool) (reads map[string]ipsec.GuardRead, guard, old bool) {
	reads = map[string]ipsec.GuardRead{}
	answered, echoed := false, false
	for _, c := range rep.Checks {
		if !returnBody[c.Check] {
			continue
		}
		if guardChecks[c.Check] {
			reads[c.Check] = ipsec.GuardRead{StatusCode: c.StatusCode, Body: c.Body, Note: c.Note}
			guard = true
		}
		if c.StatusCode >= 200 && c.StatusCode < 300 {
			answered = true
			if c.Body != "" || c.Note != "" {
				echoed = true
			}
		}
	}
	return reads, guard, answered && !echoed
}

// guardCheckSets returns the ReturnBody checks of an end's preflight (advisory
// + guard reads) and the guard checks alone.
func guardCheckSets(drv ipsec.VendorDriver, g ipsec.Guarder, view ipsec.RenderView) (returnBody, guard map[string]bool) {
	returnBody, guard = map[string]bool{}, map[string]bool{}
	for _, s := range drv.AdvisoryProbe(view) {
		if s.ReturnBody {
			returnBody[s.Check] = true
		}
	}
	for _, s := range g.GuardProbe(view) {
		returnBody[s.Check] = true
		guard[s.Check] = true
	}
	return returnBody, guard
}

// preflightRequired is the blocker for an end with no usable, fresh preflight.
func preflightRequired(end int, why string) ipsec.GuardResult {
	return ipsec.GuardResult{Blockers: []ipsec.Blocker{{
		Code:   ipsec.BlockerPreflightRequired,
		Title:  "Run preflight before deploying",
		Detail: fmt.Sprintf("End %c: %s.", 'A'+end, why),
		Remedy: "Run preflight, let it finish, then deploy within the hour. Preflight also checks that the tunnel cannot take over the port Firewall-Mon uses for the device's API.",
	}}}
}

// preflightGuard judges one end for the deploy gate.
//
// It fails closed: an end with no preflight, a preflight of another device or
// address, one older than ipsecPreflightMaxAge, one still running, failed,
// truncated, or from before the guard existed, yields a preflight_required
// blocker. Otherwise the driver decides from the reads (Guards), against the
// CURRENT intent — so an egress edited after the preflight is caught by the
// driver's name binding.
//
// pending is true when the end's preflight is still running; the preflight
// report suppresses its blocker then, so the panel does not flash red mid-run.
func preflightGuard(db database.Store, m *models.IPSecTunnel, intent *ipsec.TunnelIntent, end int, dev *models.Device, drv ipsec.VendorDriver, g ipsec.Guarder, now time.Time) (res ipsec.GuardResult, pending bool, err error) {
	pf, perr := parsePreflightState(m)
	if perr != nil || pf == nil {
		return preflightRequired(end, "no preflight has been run for this tunnel"), false, nil
	}
	var rec *ipsec.PreflightEndState
	for i := range pf.Ends {
		if pf.Ends[i].End == end {
			rec = &pf.Ends[i]
		}
	}
	switch {
	case rec == nil || rec.CommandID == "":
		return preflightRequired(end, "no preflight has been run for this end"), false, nil
	case rec.DeviceID != dev.ID:
		return preflightRequired(end, "the last preflight checked a different device"), false, nil
	case rec.Host != dev.IPAddress || rec.Port != ipsecAPIPort(dev):
		return preflightRequired(end, "the device's address or API port is not the one the last preflight checked"), false, nil
	case dev.ProbeID == nil || rec.ProbeID != *dev.ProbeID:
		return preflightRequired(end, "the device's collector is not the one that ran the last preflight"), false, nil
	case rec.TokenFP == "" || rec.TokenFP != ipsecTokenFingerprint(dev.APIToken):
		return preflightRequired(end, "the device's API token changed since the last preflight (it may reach a different VDOM)"), false, nil
	}
	at, terr := time.Parse(time.RFC3339, strings.TrimSpace(pf.EnqueuedAt))
	switch {
	case terr != nil:
		return preflightRequired(end, "the last preflight has no readable start time"), false, nil
	case now.Sub(at) > ipsecPreflightMaxAge:
		return preflightRequired(end, "the last preflight is more than an hour old"), false, nil
	case at.Sub(now) > ipsecPreflightClockSkew:
		// A start time in the future (clock skew, or a hand-edited record)
		// would otherwise pass the age check indefinitely.
		return preflightRequired(end, "the last preflight's start time is in the future"), false, nil
	}
	cmd, cerr := db.GetProbeCommandByCommandID(rec.CommandID)
	if cerr != nil {
		return ipsec.GuardResult{}, false, cerr
	}
	if cmd == nil {
		return preflightRequired(end, "the last preflight's result is no longer available"), false, nil
	}
	switch cmd.Status {
	case database.ProbeCommandStatusSucceeded:
	case database.ProbeCommandStatusPending, database.ProbeCommandStatusDispatched:
		return preflightRequired(end, "the last preflight is still running — wait for it to finish"), true, nil
	default:
		return preflightRequired(end, "the last preflight did not complete ("+cmd.Status+")"), false, nil
	}
	if database.ProbeCommandResultTruncated(cmd.Result) {
		return preflightRequired(end, "the last preflight's report was too large to store"), false, nil
	}
	rep, ok := parsePreflightReport([]byte(cmd.Result))
	if !ok {
		return preflightRequired(end, "the last preflight's report could not be read"), false, nil
	}
	view := ipsec.ViewFor(intent, end)
	returnBody, guardChecks := guardCheckSets(drv, g, view)
	reads, hasGuard, old := preflightReads(rep, returnBody, guardChecks)
	if !hasGuard {
		return preflightRequired(end, "the last preflight ran before Firewall-Mon checked for the IKE-TCP lockout"), false, nil
	}
	return g.Guards(view, ipsec.GuardInput{
		Reads:        reads,
		Mgmt:         ipsec.MgmtAccess{Host: dev.IPAddress, Port: ipsecAPIPort(dev)},
		OSVersion:    rep.OSVersion,
		OldCollector: old,
	}), false, nil
}

// preflightReportGuard is preflightGuard for the preflight report: ok is false
// when the end's vendor has no guard, its device cannot be read, or the
// preflight is still running (no verdict to show yet).
func preflightReportGuard(db database.Store, m *models.IPSecTunnel, intent *ipsec.TunnelIntent, end int, devID uint, now time.Time) (ipsec.GuardResult, bool) {
	drv, ok := ipsec.Driver(intent.Ends[end].Vendor)
	if !ok {
		return ipsec.GuardResult{}, false
	}
	g, ok := drv.(ipsec.Guarder)
	if !ok {
		return ipsec.GuardResult{}, false
	}
	dev, err := db.GetDevice(devID)
	if err != nil || dev == nil {
		return ipsec.GuardResult{}, false
	}
	gr, pending, gerr := preflightGuard(db, m, intent, end, dev, drv, g, now)
	if gerr != nil || pending {
		return ipsec.GuardResult{}, false
	}
	return gr, true
}

// ipsecDeployBlocker is one blocker in a refused deploy's 409 body.
type ipsecDeployBlocker struct {
	End        int    `json:"end"`
	DeviceID   uint   `json:"device_id"`
	DeviceName string `json:"device_name"`
	ipsec.Blocker
}

// ipsecBlockedMessage is the 409's human-readable error: every blocker's
// title, detail and fix, so a client that shows only the error string still
// tells the operator what to do.
func ipsecBlockedMessage(bs []ipsecDeployBlocker) string {
	parts := make([]string, 0, len(bs))
	for _, b := range bs {
		parts = append(parts, fmt.Sprintf("end %c (%s): %s. %s Fix: %s", 'A'+b.End, b.DeviceName, b.Title, b.Detail, b.Remedy))
	}
	return "deploy refused — " + strings.Join(parts, " | ")
}

// ipsecManualCleanup is one end's hand-cleanup CLI, offered when a rollback
// could not reach that end's API on any step.
type ipsecManualCleanup struct {
	End         int    `json:"end"`
	DeviceID    uint   `json:"device_id"`
	DeviceName  string `json:"device_name"`
	OwnerTag    string `json:"owner_tag"`
	Cause       string `json:"cause"`
	CLI         string `json:"cli"`
	VerifyFirst string `json:"verify_first"`
}

// ipsecManualCleanupFor builds the manual-cleanup blocks for a rollback_failed
// tunnel: one per end whose remove reached the device on NO step. It never
// returns nil, so the frame always carries a list.
//
// Ownership: the collector only deletes an object whose comment names the
// tunnel; pasted CLI does not check. So the keys go in CLI (confirmed) only
// when that end's apply fully applied — the deploy created exactly the keys
// its precheck proved absent. An apply aborted on a COLLISION created nothing
// (no block at all). Any other outcome — a partial apply, an abort for another
// reason, a failed or pruned apply command — puts every key in VerifyFirst.
func ipsecManualCleanupFor(db database.Store, m *models.IPSecTunnel) []ipsecManualCleanup {
	out := []ipsecManualCleanup{}
	if m.Status != ipsecStatusRollbackFailed || strings.TrimSpace(m.DeployJSON) == "" {
		return out
	}
	var st ipsec.DeployState
	if json.Unmarshal([]byte(m.DeployJSON), &st) != nil || st.Rollback == nil {
		return out
	}
	intent, ierr := database.IPSecModelToIntent(m)
	for i, e := range st.Ends {
		drv, ok := ipsec.Driver(e.Vendor)
		if !ok || len(e.RemoveSteps) == 0 {
			continue
		}
		mc, ok := drv.(ipsec.ManualCleanup)
		if !ok {
			continue
		}
		cid := ""
		if i < len(st.Rollback.Ends) {
			cid = st.Rollback.Ends[i].CommandID
		} else if i < len(st.Rollback.CommandIDs) {
			cid = st.Rollback.CommandIDs[i]
		}
		if cid == "" {
			continue
		}
		rcmd, err := db.GetProbeCommandByCommandID(cid)
		if err != nil || rcmd == nil || rcmd.Status != database.ProbeCommandStatusSucceeded {
			continue
		}
		all, cause := database.IPSecRemoveAllUnreachable([]byte(rcmd.Result))
		if !all {
			continue
		}
		block := ipsecManualCleanup{End: e.End, DeviceID: e.DeviceID, OwnerTag: m.Name, Cause: cause}
		if dev, derr := db.GetDevice(e.DeviceID); derr == nil && dev != nil {
			block.DeviceName = dev.Name
		}
		var rv ipsecApplyReportView
		acmd, aerr := db.GetProbeCommandByCommandID(e.CommandID)
		applied, collision := false, false
		if aerr == nil && acmd != nil && acmd.Status == database.ProbeCommandStatusSucceeded && json.Unmarshal([]byte(acmd.Result), &rv) == nil {
			applied = rv.Applied && !rv.Aborted
			collision = rv.Aborted && rv.Conflict
		}
		switch {
		case collision:
			continue // the apply created nothing; nothing is ours to delete
		case applied && ierr == nil && e.End < len(intent.Ends):
			block.CLI, block.VerifyFirst = mc.RemoveCLI(ipsec.ViewFor(intent, e.End), e.RemoveSteps)
		default:
			block.VerifyFirst = mc.RemoveCLIAll(e.RemoveSteps)
		}
		out = append(out, block)
	}
	return out
}
