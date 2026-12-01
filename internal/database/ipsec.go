package database

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"

	"gorm.io/gorm"
)

// ErrIPSecConcurrentDeploy is returned by TransitionIPSecDeploy when the tunnel's
// status isn't in the expected set — i.e. a concurrent deploy/rollback already
// moved it, or it's in a state that forbids the transition. Handlers map it to
// HTTP 409 so a second concurrent deploy can't double-write the device.
var ErrIPSecConcurrentDeploy = errors.New("ipsec: tunnel busy or not in a deployable state")

// ErrIPSecDeployRecordChanged is the guarded write refused because the deploy
// record changed under the caller while its status still allowed the move
// (another writer kept the status: the captured-UUID banking, a discovery).
// It IS an ErrIPSecConcurrentDeploy — every caller's lost-race handling still
// applies — but a caller that answers an operator can say "try again" instead
// of "not in a deployable state".
var ErrIPSecDeployRecordChanged = fmt.Errorf("%w: the deploy record changed while this was being written — try again", ErrIPSecConcurrentDeploy)

// IPSec tunnel persistence for the provisioning wizard. The structured
// vendor-neutral intent (ipsec.TunnelIntent) is stored as IntentJSON WITHOUT the
// PSK; the PSK lives in its own column, encrypted at rest via the field crypto,
// and is never serialized into IntentJSON or returned unmasked by handlers.

// redactedMask mirrors httputil.RedactedMask; duplicated here to keep the
// database layer from importing the http layer. A PSK equal to this on update
// means "unchanged".
const redactedMask = "********"

// IPSecIntentToModel serializes a vendor-neutral intent into a persistable row.
// The PSK is split out of IntentJSON into the (to-be-encrypted) PSK column.
func IPSecIntentToModel(t *ipsec.TunnelIntent) (*models.IPSecTunnel, error) {
	clone := *t
	clone.PSK = "" // never persist the PSK inside IntentJSON
	blob, err := json.Marshal(&clone)
	if err != nil {
		return nil, fmt.Errorf("marshal ipsec intent: %w", err)
	}
	return &models.IPSecTunnel{
		ID:         t.ID,
		Name:       t.Name,
		Enabled:    t.Enabled,
		ADeviceID:  t.Ends[0].DeviceID,
		BDeviceID:  t.Ends[1].DeviceID,
		AVendor:    t.Ends[0].Vendor,
		BVendor:    t.Ends[1].Vendor,
		IntentJSON: string(blob),
		PSK:        t.PSK, // plaintext here; encrypted by the store on write
	}, nil
}

// IPSecModelToIntent reconstructs the runtime intent from a stored row, folding
// the (already-decrypted) PSK back in.
func IPSecModelToIntent(m *models.IPSecTunnel) (*ipsec.TunnelIntent, error) {
	var t ipsec.TunnelIntent
	if m.IntentJSON != "" {
		if err := json.Unmarshal([]byte(m.IntentJSON), &t); err != nil {
			return nil, fmt.Errorf("unmarshal ipsec intent %d: %w", m.ID, err)
		}
	}
	t.ID = m.ID
	t.Name = m.Name
	t.Enabled = m.Enabled
	t.PSK = m.PSK
	// Both ends always get the same child lifetime — here, in the ONE decoder
	// of a stored intent, so deploy, preview, GET and list cannot disagree and
	// a tunnel saved with the old 3600/7200 stagger deploys equal timers
	// without being edited.
	ipsec.NormalizeLifetimes(&t)
	return &t, nil
}

// CreateIPSecTunnel persists a new tunnel row, encrypting the PSK at rest.
func (d *Database) CreateIPSecTunnel(m *models.IPSecTunnel) error {
	psk, err := d.EncryptField(m.PSK)
	if err != nil {
		return fmt.Errorf("create ipsec tunnel: %w", err)
	}
	m.PSK = psk
	if m.Status == "" {
		m.Status = "draft"
	}
	return d.db.Create(m).Error
}

// GetIPSecTunnel loads a tunnel and decrypts its PSK in place.
func (d *Database) GetIPSecTunnel(id uint) (*models.IPSecTunnel, error) {
	var m models.IPSecTunnel
	if err := d.db.First(&m, id).Error; err != nil {
		return nil, err
	}
	m.PSK = d.DecryptField(m.PSK)
	return &m, nil
}

// ListIPSecTunnels returns all tunnels (newest first). PSK is left encrypted —
// list responses never expose it.
func (d *Database) ListIPSecTunnels() ([]models.IPSecTunnel, error) {
	var ms []models.IPSecTunnel
	err := d.db.Order("id DESC").Find(&ms).Error
	for i := range ms {
		ms[i].PSK = "" // never leak even the ciphertext in a list
	}
	return ms, err
}

// ProvisionedTunnelPair is the authoritative endpoint pair of a tunnel THIS
// system deployed, keyed by its name.
//
// Subnets carries each end's protected selectors so a caller can recognise an
// unnamed tunnel row by the traffic it carries. They are resolved here rather
// than by the caller because they live inside the serialized intent, not in a
// promoted column, and reading them correctly means going through the intent
// accessors — which is this package's job, not the poller's.
type ProvisionedTunnelPair struct {
	Name string
	A    uint
	B    uint
	// ASubnets/BSubnets are the protected subnets of ends A and B respectively.
	ASubnets []string
	BSubnets []string
	// EnabledPaths are the (A-side, B-side) subnet pairs the tunnel actually
	// provisions, once individually disabled paths are removed.
	//
	// Carried as PAIRS because the enabled set generally cannot be expressed as
	// two lists: disable one path of a 2x2 and the surviving three are not the
	// cross product of any pair of lists. Filtering ASubnets/BSubnets instead
	// would be a no-op precisely when it matters, since every subnet still has
	// at least one enabled path.
	//
	// Meaningful only when PathDetail is true.
	EnabledPaths [][2]string
	// PathDetail says EnabledPaths is authoritative. It exists because an empty
	// EnabledPaths is otherwise ambiguous between "route-based, so there are no
	// pairs and the flat lists are what to match on" and "policy-based with
	// every path switched off, so this tunnel carries nothing" — opposite
	// answers to the same question.
	PathDetail bool
}

// PathsFor returns this tunnel's enabled subnet pairs oriented for deviceID —
// (local, remote) from that device's point of view. ok is false if deviceID is
// not an endpoint, or if the tunnel has no pair-level detail (route-based).
func (p ProvisionedTunnelPair) PathsFor(deviceID uint) (paths [][2]string, ok bool) {
	if !p.PathDetail {
		return nil, false
	}
	switch deviceID {
	case p.A:
		return p.EnabledPaths, true
	case p.B:
		flipped := make([][2]string, 0, len(p.EnabledPaths))
		for _, pr := range p.EnabledPaths {
			flipped = append(flipped, [2]string{pr[1], pr[0]})
		}
		return flipped, true
	}
	return nil, false
}

// SubnetsFor returns the protected subnets of whichever end is deviceID, and
// those of its peer. ok is false if deviceID is not part of this tunnel.
func (p ProvisionedTunnelPair) SubnetsFor(deviceID uint) (local, remote []string, ok bool) {
	switch deviceID {
	case p.A:
		return p.ASubnets, p.BSubnets, true
	case p.B:
		return p.BSubnets, p.ASubnets, true
	}
	return nil, nil, false
}

// GetProvisionedTunnelPairs returns lower(name) → endpoint pair for every tunnel
// whose configuration may currently be on the devices.
//
// It exists so the connection-map detector can stop *guessing* who a tunnel
// connects. Peer attribution is otherwise derived from the tunnel's remote IP,
// which is structurally wrong for a dialup peer behind NAT: the address observed
// by the responder is the NAT gateway's, so the tunnel is attributed to whatever
// monitored device owns that public IP rather than to the peer sitting behind
// it. For a tunnel we provisioned, the endpoints are a recorded fact.
//
// STATE FILTER: only draft and rolled_back are excluded — the two states where
// the config is definitively not on the devices. Everything else (including
// rollback_failed and error, where config is very likely still live) is trusted,
// because if a device reports a tunnel by that name the recorded pair is the
// truth about it.
//
// Callers MUST additionally check that the device reporting the tunnel is one of
// the returned pair. vpn_status.tunnel_name is free text read off a device and
// only ipsec_tunnels.name is unique, so an unrelated device reporting a
// same-named tunnel would otherwise attribute a pair it has nothing to do with.
func (d *Database) GetProvisionedTunnelPairs() (map[string]ProvisionedTunnelPair, error) {
	var ms []models.IPSecTunnel
	err := d.db.
		Select("name", "a_device_id", "b_device_id", "intent_json").
		Where("status NOT IN ?", []string{"draft", "rolled_back"}).
		Find(&ms).Error
	if err != nil {
		return nil, err
	}
	out := make(map[string]ProvisionedTunnelPair, len(ms))
	for i := range ms {
		m := ms[i]
		// A tunnel with an unresolved endpoint can't attribute anything.
		if m.Name == "" || m.ADeviceID == 0 || m.BDeviceID == 0 {
			continue
		}
		out[strings.ToLower(m.Name)] = provisionedPairFromModel(&m)
	}
	return out, nil
}

// provisionedPairFromModel projects a tunnel row onto the pair the
// connection-map detector and the VPN tombstones match by. Shared by
// GetProvisionedTunnelPairs and writeIPSecTombstonesTx so the two can never
// derive different selectors from the same intent.
func provisionedPairFromModel(m *models.IPSecTunnel) ProvisionedTunnelPair {
	p := ProvisionedTunnelPair{Name: m.Name, A: m.ADeviceID, B: m.BDeviceID}
	// Selectors are best-effort: a tunnel whose intent won't decode can still
	// attribute by name, which is the primary job. Losing the subnets only
	// costs the caller the ability to recognise unnamed rows.
	if in, ierr := IPSecModelToIntent(m); ierr == nil && in != nil {
		p.ASubnets = append([]string(nil), in.Ends[0].ProtectedSubnets...)
		p.BSubnets = append([]string(nil), in.Ends[1].ProtectedSubnets...)
		// Pair-level detail only where pairs exist. Route-based negotiates a
		// single 0.0.0.0/0 selector, and PathsFor reports exactly that — which
		// would match every row on the box if used for attribution, so it is
		// deliberately left nil and the subnet lists stay authoritative there.
		if in.Mode == ipsec.ModePolicyBased {
			p.PathDetail = true
			for _, path := range in.PathsFor(0) {
				if path.Enabled {
					p.EnabledPaths = append(p.EnabledPaths, [2]string{path.Local, path.Remote})
				}
			}
		}
	}
	return p
}

// UpdateIPSecTunnel updates a tunnel. A PSK equal to the redaction mask (or
// empty) is treated as "leave unchanged" so a round-tripped masked value can't
// clobber the stored secret; any other value is re-encrypted.
func (d *Database) UpdateIPSecTunnel(m *models.IPSecTunnel) error {
	fields := map[string]interface{}{
		"name":        m.Name,
		"enabled":     m.Enabled,
		"status":      m.Status,
		"last_error":  m.LastError,
		"a_device_id": m.ADeviceID,
		"b_device_id": m.BDeviceID,
		"a_vendor":    m.AVendor,
		"b_vendor":    m.BVendor,
		"intent_json": m.IntentJSON,
	}
	if m.PSK != "" && m.PSK != redactedMask {
		psk, err := d.EncryptField(m.PSK)
		if err != nil {
			return fmt.Errorf("update ipsec tunnel: %w", err)
		}
		fields["psk"] = psk
	}
	return d.db.Model(&models.IPSecTunnel{}).Where("id = ?", m.ID).Updates(fields).Error
}

// UpdateIPSecTunnelStatus is the deploy-saga fast path: set status + last_error
// without touching config or deploy state. Use MarkIPSecTunnelDeployed when a
// transition to a deployed state must also stamp last_deployed_at.
func (d *Database) UpdateIPSecTunnelStatus(id uint, status, lastErr string) error {
	return d.db.Model(&models.IPSecTunnel{}).Where("id = ?", id).
		Updates(map[string]interface{}{"status": status, "last_error": lastErr}).Error
}

// MarkIPSecTunnelDeployed sets status + last_error AND stamps last_deployed_at =
// now — the deploy-succeeded path (fixes the old UpdateIPSecTunnelStatus, whose
// doc claimed to set last_deployed_at but never did).
func (d *Database) MarkIPSecTunnelDeployed(id uint, status, lastErr string) error {
	now := time.Now()
	return d.db.Model(&models.IPSecTunnel{}).Where("id = ?", id).
		Updates(map[string]interface{}{"status": status, "last_error": lastErr, "last_deployed_at": now}).Error
}

// SetIPSecPreflightState records the per-end preflight command IDs on the tunnel
// (AUDIT-258). Written after the preflight commands are enqueued so the status
// poll can read each end's OWN command by ID (tunnel-scoped) rather than the
// device's latest preflight command. Touches only preflight_json — never status
// or deploy_json, so it is independent of the deploy saga.
func (d *Database) SetIPSecPreflightState(id uint, preflightJSON string) error {
	return d.db.Model(&models.IPSecTunnel{}).Where("id = ?", id).
		Update("preflight_json", preflightJSON).Error
}

// TransitionIPSecDeploy atomically (1) UPDATEs the tunnel's status + last_error +
// deploy_json (+ last_deployed_at when setDeployedAt), guarded on its current
// status being in fromStatuses (optimistic lock — 0 rows affected ⇒
// ErrIPSecConcurrentDeploy), and (2) enqueues each command in the SAME
// transaction. Either all of it commits or none does, so a status poll can never
// observe a deploy_json whose command rows don't exist yet, two concurrent
// deploys can't both pass the guard and double-write, and every terminal poll
// outcome (deploying/degraded/error/rolling_back) is exactly ONE guarded write —
// the caller must NEVER chain a second status/deploy_json setter after this (that
// reopens the terminal-write race). The caller pre-generates each cmd.CommandID
// and records it in deployJSON before calling.
func (d *Database) TransitionIPSecDeploy(id uint, fromStatuses []string, toStatus, lastErr, deployJSON string, setDeployedAt bool, cmds []*models.ProbeCommand) error {
	return d.transitionIPSecDeploy(id, fromStatuses, nil, toStatus, lastErr, deployJSON, setDeployedAt, cmds)
}

// TransitionIPSecDeployIfUnchanged is TransitionIPSecDeploy guarded ALSO on
// the deploy record's revision the caller read (prevRev = m.DeployRev).
//
// WHY: the status guard alone does not see a writer that keeps the status —
// the captured-UUID banking, the discover POST and merge, and a recheck
// (degraded → degraded with fresh SA probes). A transition computed from the
// record read BEFORE such a write would otherwise overwrite it with the stale
// blob: an orphaned probe, a lost discovery state. With this guard the stale
// writer loses the race (ErrIPSecConcurrentDeploy) and re-reads instead.
//
// On success the row's deploy_rev is exactly prevRev+1.
func (d *Database) TransitionIPSecDeployIfUnchanged(id uint, fromStatuses []string, prevRev uint64, toStatus, lastErr, deployJSON string, setDeployedAt bool, cmds []*models.ProbeCommand) error {
	return d.transitionIPSecDeploy(id, fromStatuses, &prevRev, toStatus, lastErr, deployJSON, setDeployedAt, cmds)
}

// transitionIPSecDeploy is the ONE writer of ipsec_tunnels.deploy_json (a
// guardrail test enforces it): every write increments deploy_rev in the same
// UPDATE, which is what makes the revision guard sound.
func (d *Database) transitionIPSecDeploy(id uint, fromStatuses []string, prevRev *uint64, toStatus, lastErr, deployJSON string, setDeployedAt bool, cmds []*models.ProbeCommand) error {
	return d.db.Transaction(func(tx *gorm.DB) error {
		fields := map[string]interface{}{
			"status":      toStatus,
			"last_error":  lastErr,
			"deploy_json": deployJSON,
			"deploy_rev":  gorm.Expr("deploy_rev + 1"),
		}
		if setDeployedAt {
			fields["last_deployed_at"] = time.Now()
		}
		q := tx.Model(&models.IPSecTunnel{}).Where("id = ? AND status IN ?", id, fromStatuses)
		if prevRev != nil {
			q = q.Where("deploy_rev = ?", *prevRev)
		}
		res := q.Updates(fields)
		if res.Error == nil && res.RowsAffected == 0 && prevRev != nil {
			// Tell the two refusals apart: the status still allows the move
			// but the record changed under the caller (another writer kept the
			// status) — a retry will succeed — versus a status that no longer
			// allows it.
			var n int64
			if cerr := tx.Model(&models.IPSecTunnel{}).Where("id = ? AND status IN ?", id, fromStatuses).Count(&n).Error; cerr == nil && n > 0 {
				return ErrIPSecDeployRecordChanged
			}
		}
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return ErrIPSecConcurrentDeploy
		}
		for _, cmd := range cmds {
			if err := d.enqueueProbeCommandTx(tx, cmd); err != nil {
				return err
			}
		}
		// VPN tombstones ride the same transaction: written on rolled_back,
		// cleared on a new deploy (see writeIPSecTombstonesTx).
		return writeIPSecTombstonesTx(tx, id, toStatus, time.Now())
	})
}

// DeleteIPSecTunnel removes a tunnel row.
func (d *Database) DeleteIPSecTunnel(id uint) error {
	return d.db.Delete(&models.IPSecTunnel{}, id).Error
}

// IPSecRollbackStatusRollingBack is the one status a rollback can be resolved
// from. Kept as a literal here rather than imported from the handler package:
// the database layer must not depend on the http layer.
const IPSecRollbackStatusRollingBack = "rolling_back"

// IPSecRollbackStatusRolledBack / IPSecRollbackStatusRollbackFailed are the two
// terminals a rollback can reach.
const (
	IPSecRollbackStatusRolledBack     = "rolled_back"
	IPSecRollbackStatusRollbackFailed = "rollback_failed"
)

// IPSecDeployStatusDeploying is the status a deploy starts in. Mirrors the
// handler's literal for the same reason as IPSecRollbackStatusRollingBack: the
// database layer must not depend on the http layer.
const IPSecDeployStatusDeploying = "deploying"

// ipsecApplyReportView is the minimal shape of the collector's ApplyReport the
// server needs to decide per-end success and to recover the UUIDs the device
// assigned. It carries no secrets.
type ipsecApplyReportView struct {
	Applied       bool              `json:"applied"`
	Verified      bool              `json:"verified"`
	Aborted       bool              `json:"aborted"`
	Conflict      bool              `json:"conflict"`
	Error         string            `json:"error"`
	CapturedUUIDs map[string]string `json:"captured_uuids"`
	// The collector lists only NON-OK steps (capped at 40, the rest counted in
	// StepsOmitted); successes are only counted in StepsOK/StepsTotal.
	StepsOK      int                  `json:"steps_ok"`
	StepsTotal   int                  `json:"steps_total"`
	StepsOmitted int                  `json:"steps_omitted"`
	Steps        []ipsecApplyStepView `json:"steps"`
}

type ipsecApplyStepView struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Note   string `json:"note"`
}

// ipsecUnreachablePrefix is the note the collector's FortiGate remove gives a
// step whose GET-before-DELETE never reached the API (fwapi/apply.go). The
// OPNsense remove reports "delete failed: …" instead, so the all-unreachable
// reading below is FortiGate-only by construction.
const ipsecUnreachablePrefix = "unreachable: "

// IPSecRemoveAllUnreachable reports whether a remove report reached the
// device's API on NO step, and the underlying cause of the first failure
// (e.g. "connection reset by peer").
//
// "Nothing was removed" is proven by steps_ok == 0, not inferred from the
// listed steps. The report lists only non-OK steps, capped at 40, so a large
// remove omits some; those are still failures (steps_ok counts every success).
// It is true when there was at least one step, none succeeded, the listed and
// omitted steps account for all of them, and every LISTED step failed with the
// unreachable note. Requiring the full list would drop the wording and the
// cleanup CLI for exactly the big tunnels where hand cleanup is most work.
func IPSecRemoveAllUnreachable(result []byte) (bool, string) {
	var rv ipsecApplyReportView
	if json.Unmarshal(result, &rv) != nil {
		return false, ""
	}
	if rv.StepsTotal <= 0 || rv.StepsOK != 0 || len(rv.Steps) == 0 || rv.StepsOmitted < 0 || len(rv.Steps)+rv.StepsOmitted != rv.StepsTotal {
		return false, ""
	}
	for _, s := range rv.Steps {
		if !strings.HasPrefix(s.Note, ipsecUnreachablePrefix) {
			return false, ""
		}
	}
	return true, ipsecNetCause(strings.TrimPrefix(rv.Steps[0].Note, ipsecUnreachablePrefix))
}

// ipsecNetCause reduces a raw Go network error ("Get \"https://…\": read tcp
// a->b: read: connection reset by peer") to its cause ("connection reset by
// peer"), capped so a message without ": " stays short.
func ipsecNetCause(s string) string {
	s = strings.TrimSpace(s)
	// The collector's friendlyNetErr rewrites some errors into a cause plus
	// advice ("connection timed out — the API did not respond. Check that …");
	// keep only the cause.
	if i := strings.Index(s, " — "); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if r := []rune(s); len(r) > 120 {
		s = string(r[:120]) + "…"
	}
	return s
}

// ipsecFirstNonEmpty returns the first non-blank value, or "".
func ipsecFirstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// ResolveIPSecRollback advances a rolling_back tunnel to its terminal state.
//
// done=false while commands are still in flight. Performs EXACTLY ONE guarded
// write when it reaches a terminal (the F2 invariant at TransitionIPSecDeploy) —
// the caller must never chain a second status/deploy_json setter.
//
// This is the ONE implementation of the rollback terminal rules. It is called
// by the deploy poll, by the bulk orphaned-rollback endpoint and by the
// background reconciler, so all three agree on what "rolled back" means.
//
// Terminal rules (preserved verbatim from the poll):
//   - a SKIPPED end (its device was retired or purged, so there is nothing left
//     to clean) counts as DONE, not as a failure — its reason is appended to
//     the terminal reason so the operator sees what was not touched;
//   - a non-skipped end marked RollbackUnproven still forces rollback_failed
//     even on a clean-looking report — a skipped OPNsense remove proves
//     nothing about the device's state;
//   - a lost race (another writer already wrote the terminal) is benign: the
//     guarded write affects 0 rows and the current row is re-read.
func (d *Database) ResolveIPSecRollback(id uint) (status, reason string, done bool, err error) {
	var m models.IPSecTunnel
	if e := d.db.First(&m, id).Error; e != nil {
		return "", "", false, e
	}
	if m.Status != IPSecRollbackStatusRollingBack {
		// Not ours to resolve — already terminal, or never started.
		return m.Status, m.LastError, true, nil
	}

	var st ipsec.DeployState
	if strings.TrimSpace(m.DeployJSON) != "" {
		if e := json.Unmarshal([]byte(m.DeployJSON), &st); e != nil {
			return m.Status, "", false, fmt.Errorf("decode deploy state %d: %w", id, e)
		}
	}
	if st.Rollback == nil || len(st.Ends) == 0 {
		// A rollback was started but its record is gone/malformed. Nothing can be
		// proven, so this is an honest failure — never a silent clean.
		return d.writeIPSecRollbackTerminal(id, m, IPSecRollbackStatusRollbackFailed,
			"the rollback record is missing — verify the device manually", m.DeployJSON)
	}

	doneEnds, anyFail := 0, false
	var reasons []string
	for i := range st.Ends {
		e := st.Ends[i]
		label := fmt.Sprintf("end %c", 'A'+e.End)
		cid, skipped, skipReason, failReason := "", false, "", ""
		if i < len(st.Rollback.Ends) {
			re := st.Rollback.Ends[i]
			cid, skipped, skipReason, failReason = re.CommandID, re.Skipped, re.SkipReason, re.FailReason
		} else if i < len(st.Rollback.CommandIDs) {
			// LEGACY fallback: records written before per-end rollbacks carry only
			// the index-aligned CommandIDs.
			cid = st.Rollback.CommandIDs[i]
		}
		if skipped {
			// The device is gone (retired or purged): there is nothing to clean,
			// so this is DONE — not a failure. The reason is surfaced so the
			// operator knows which objects (if any) may still be on the device.
			doneEnds++
			if skipReason != "" {
				reasons = append(reasons, skipReason)
			}
			continue
		}
		if failReason != "" {
			// The end was attempted but could not be built — a live device that
			// genuinely cannot be cleaned. A real failure.
			doneEnds++
			anyFail = true
			reasons = append(reasons, failReason)
			continue
		}
		if cid == "" {
			doneEnds++
			anyFail = true
			reasons = append(reasons, label+": a rollback command was not recorded — verify the device")
			continue
		}
		cmd, cerr := d.GetProbeCommandByCommandID(cid)
		if cerr != nil {
			return m.Status, "", false, cerr
		}
		if cmd == nil { // pruned/missing → terminal-unknown
			doneEnds++
			anyFail = true
			reasons = append(reasons, label+": a rollback command result was lost — verify the device")
			continue
		}
		switch cmd.Status {
		case ProbeCommandStatusSucceeded:
			doneEnds++
			var rv ipsecApplyReportView
			if json.Unmarshal([]byte(cmd.Result), &rv) != nil {
				anyFail = true
				reasons = append(reasons, label+": rollback report unparseable")
			} else if !rv.Applied {
				anyFail = true
				if all, cause := IPSecRemoveAllUnreachable([]byte(cmd.Result)); all {
					// Nothing reached the device, so nothing was removed — say so
					// instead of "see steps", and say how to get unstuck. (A
					// FortiGate whose gateway interface carries the management
					// address loses its API to IKE-over-TCP; SSH still works.)
					reasons = append(reasons, label+": the device API could not be reached ("+cause+") and no object was removed. "+
						"Restore API access (or remove the objects from the device CLI), then Retry rollback")
				} else {
					reasons = append(reasons, label+": "+ipsecFirstNonEmpty(rv.Error, "some objects could not be removed"))
				}
			} else if e.RollbackUnproven {
				anyFail = true
				reasons = append(reasons, label+" apply outcome was unknown and rollback could not prove the device is clean — verify manually")
			}
		case ProbeCommandStatusFailed, ProbeCommandStatusExpired:
			doneEnds++
			anyFail = true
			reasons = append(reasons, label+": "+ipsecFirstNonEmpty(cmd.Result, "rollback command failed"))
		default:
			// pending/dispatched — the command is still in flight.
		}
	}

	if doneEnds < len(st.Ends) {
		// Still rolling back.
		return m.Status, "", false, nil
	}

	if anyFail {
		msg := strings.Join(reasons, "; ")
		return d.writeIPSecRollbackTerminal(id, m, IPSecRollbackStatusRollbackFailed, msg, m.DeployJSON)
	}
	// Preserve WHY we rolled back: the deploy→rolling_back transition stored the
	// deploy-failure reason (or "operator-initiated rollback") in last_error.
	base := "rolled back — " + ipsecFirstNonEmpty(m.LastError, "deploy failed")
	if len(reasons) > 0 {
		base += " (" + strings.Join(reasons, "; ") + ")"
	}
	// The deploy_json record is CLEARED on a clean rollback so the tunnel becomes
	// eligible for edit/delete again (the "delete-allowed-from-empty-deploy" rule).
	return d.writeIPSecRollbackTerminal(id, m, IPSecRollbackStatusRolledBack, base, "")
}

// writeIPSecRollbackTerminal performs the ONE guarded write that moves a
// rolling_back tunnel to its terminal status. A lost race (another writer — the
// UI poll or the reconciler — already wrote the terminal) is benign: the guarded
// write affects 0 rows and the current row is re-read so the caller still sees
// the winner's status and reason.
func (d *Database) writeIPSecRollbackTerminal(id uint, m models.IPSecTunnel, status, reason, deployJSON string) (string, string, bool, error) {
	// Guarded on the record read too: the captured-UUID banking keeps the
	// status, and a terminal computed from the record before it must not
	// write the stale record back.
	terr := d.TransitionIPSecDeployIfUnchanged(id, []string{IPSecRollbackStatusRollingBack}, m.DeployRev, status, reason, deployJSON, false, nil)
	if terr == nil {
		return status, reason, true, nil
	}
	if errors.Is(terr, ErrIPSecConcurrentDeploy) {
		var cur models.IPSecTunnel
		if e := d.db.First(&cur, id).Error; e != nil {
			return status, reason, true, e
		}
		return cur.Status, cur.LastError, true, nil
	}
	return status, reason, false, terr
}

// ListIPSecTunnelsByStatus returns the ids of every tunnel in one of the given
// statuses. It is the focused query the rollback reconciler uses — deliberately
// NOT ListIPSecTunnels, which loads every intent (and every PSK ciphertext)
// just to find the handful of rows that are rolling back.
func (d *Database) ListIPSecTunnelsByStatus(statuses []string) ([]uint, error) {
	if len(statuses) == 0 {
		return nil, nil
	}
	var ids []uint
	err := d.db.Model(&models.IPSecTunnel{}).
		Where("status IN ?", statuses).
		Order("id ASC").
		Pluck("id", &ids).Error
	return ids, err
}

// ListIPSecTunnelRevsByStatus returns, for every tunnel in one of the given
// statuses, its deploy record's revision — id and deploy_rev only, so a
// caller can tell whether the record changed without loading (and
// decrypting) the tunnel.
func (d *Database) ListIPSecTunnelRevsByStatus(statuses []string) (map[uint]uint64, error) {
	out := map[uint]uint64{}
	if len(statuses) == 0 {
		return out, nil
	}
	type row struct {
		ID        uint
		DeployRev uint64
	}
	var rows []row
	err := d.db.Model(&models.IPSecTunnel{}).
		Select("id", "deploy_rev").
		Where("status IN ?", statuses).
		Find(&rows).Error
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		out[r.ID] = r.DeployRev
	}
	return out, nil
}

// MergeIPSecCapturedUUIDs re-reads each end's apply command result and merges
// the UUIDs the collector captured into the deploy state.
//
// WHY this exists: the captured UUIDs were merged in exactly ONE place — the
// deploy poll. A tunnel that never reached a terminal poll (the one wedged in
// `deploying` when its peer was decommissioned mid-deploy) therefore has NO
// captured UUIDs in its record, even though the collector captured them and
// the apply command's result still holds them (terminal command rows are kept
// 30 days). The rollback then had nothing to delete by, and — correctly —
// refused to claim a clean rollback instead of reporting a false clean.
//
// The apply command's result is the AUTHORITATIVE record of what the device
// assigned; the deploy record is only a cache of it. Re-reading it here makes
// the rollback self-sufficient: no human poll required.
//
// It does NOT write — the caller persists the returned state (the rollback's
// own guarded transition, or the reconciler's banking write). Returns the
// number of ends that gained captures.
func (d *Database) MergeIPSecCapturedUUIDs(st *ipsec.DeployState) int {
	if st == nil {
		return 0
	}
	merged := 0
	for i := range st.Ends {
		e := &st.Ends[i]
		if len(e.CapturedUUIDs) > 0 || e.CommandID == "" {
			continue
		}
		cmd, err := d.GetProbeCommandByCommandID(e.CommandID)
		if err != nil || cmd == nil || cmd.Result == "" {
			continue
		}
		var rv ipsecApplyReportView
		if json.Unmarshal([]byte(cmd.Result), &rv) != nil || len(rv.CapturedUUIDs) == 0 {
			continue
		}
		captured := make(map[string]string, len(rv.CapturedUUIDs))
		for k, v := range rv.CapturedUUIDs {
			captured[k] = v
		}
		e.CapturedUUIDs = captured
		merged++
	}
	return merged
}

// BankIPSecCapturedUUIDs merges the apply's captured UUIDs into a tunnel's
// deploy record and persists it.
//
// WHY bank them separately from the rollback: the captured UUIDs live in the
// apply command's result, and terminal command rows are PRUNED after 30 days.
// The deploy record is never pruned — so once the captures are banked there,
// they survive for the life of the tunnel and the rollback never depends on a
// command row still existing. This is what turns "the result is gone" from a
// permanent loss into a repairable one.
//
// ONE guarded write (the status is unchanged, so this is not a saga
// transition): a concurrent poll that already merged — or already moved the
// tunnel on — wins, the write affects 0 rows, and we skip. Benign.
func (d *Database) BankIPSecCapturedUUIDs(id uint) (bool, error) {
	var m models.IPSecTunnel
	if err := d.db.First(&m, id).Error; err != nil {
		return false, err
	}
	if strings.TrimSpace(m.DeployJSON) == "" {
		return false, nil
	}
	var st ipsec.DeployState
	if err := json.Unmarshal([]byte(m.DeployJSON), &st); err != nil {
		return false, nil // a malformed record is not ours to repair
	}
	if d.MergeIPSecCapturedUUIDs(&st) == 0 {
		return false, nil
	}
	blob, err := json.Marshal(&st)
	if err != nil {
		return false, err
	}
	terr := d.TransitionIPSecDeployIfUnchanged(id, []string{m.Status}, m.DeployRev, m.Status, m.LastError, string(blob), false, nil)
	if errors.Is(terr, ErrIPSecConcurrentDeploy) {
		return false, nil // lost the race — the poll merged them already
	}
	if terr != nil {
		return false, terr
	}
	return true, nil
}
