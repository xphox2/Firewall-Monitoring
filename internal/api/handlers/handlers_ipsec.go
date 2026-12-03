package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"firewall-mon/internal/api/response"
	"firewall-mon/internal/database"
	"firewall-mon/internal/httputil"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/ipsec/conformance"
	_ "firewall-mon/internal/ipsec/vendors" // register fortigate + opnsense drivers
	"firewall-mon/internal/models"
	"firewall-mon/internal/netclass"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"gorm.io/gorm"
)

// IPSec tunnel provisioning-wizard handlers (PR-A: intent CRUD + capabilities +
// per-vendor preview; NO live device writes). The PSK is generated server-side
// when absent, encrypted at rest by the store, and masked in every response.

const ipsecPSKMask = "********"

// tunnelResponse is the masked API view of a stored tunnel plus its validation.
type tunnelResponse struct {
	Intent     *ipsec.TunnelIntent `json:"intent"`
	Status     string              `json:"status"`
	LastError  string              `json:"last_error,omitempty"`
	Validation []ipsec.Finding     `json:"validation,omitempty"`
}

// resolveCaps returns both ends' capability descriptors, or a non-nil error if a
// vendor has no provisioning driver. It returns an ERROR (not a bad-vendor
// string) so an EMPTY vendor — which is a valid "no driver" case — can't collide
// with the "" all-good sentinel and slip a nil-driver intent through to Render.
func resolveCaps(intent *ipsec.TunnelIntent) (caps [2]ipsec.CapabilityDescriptor, err error) {
	for i := range intent.Ends {
		c, e := ipsec.Capabilities(intent.Ends[i].Vendor)
		if e != nil {
			return caps, fmt.Errorf("end %c: %v", 'A'+i, e)
		}
		caps[i] = c
	}
	return caps, nil
}

// hydrateDerived fills the ID-derived, wizard-owned fields (name, VTI addressing,
// reqids) deterministically so both ends stay consistent and a redeploy is
// stable. Called after the row has an ID.
func hydrateDerived(intent *ipsec.TunnelIntent) {
	id := intent.ID
	intent.Name = fmt.Sprintf("fwm-t%d", id)
	cidr, innerA, innerB := ipsec.AllocateVTI(id)
	// VTI addressing is allocated in BOTH modes: the FortiGate driver keeps the
	// VTI + routes for policy-based too (FortiOS 7.6 removed no-VTI mode), so its
	// render needs InnerIP on every intent. OPNsense's policy render ignores
	// these fields. Allocating unconditionally also fixes tunnels persisted
	// before policy-mode allocation shipped (re-save rehydrates them).
	intent.VTISubnet = cidr
	intent.Ends[0].InnerIP = innerA
	intent.Ends[1].InnerIP = innerB
	// A per-tunnel reqid keeps both ends' child SA / VTI aligned. Derived
	// deterministically from the tunnel ID (no live device read-back); the
	// preflight collision-check is what guards against a clash on the device.
	intent.Ends[0].Reqid = int(id)
	intent.Ends[1].Reqid = int(id)
	// Normalize the LAN interface list on save and mirror the head back into the
	// legacy singular, so the stored JSON stays readable by anything still using
	// it (the wizard's edit path, older builds). Nothing DEPENDS on this having
	// run — EffectiveLANIfaces resolves the same thing on every read path,
	// including the deploy path, which never hydrates.
	for i := range intent.Ends {
		eff := intent.Ends[i].EffectiveLANIfaces()
		intent.Ends[i].LANIfaces = eff
		if len(eff) > 0 {
			intent.Ends[i].LANIface = eff[0]
		}
	}
}

// CreateIPSecTunnel persists a new tunnel intent (draft). Generates a PSK if
// absent, validates, and returns the masked intent + validation findings. No
// device is touched.
func (h *Handler) CreateIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	var intent ipsec.TunnelIntent
	if err := c.ShouldBindJSON(&intent); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	intent.ID = 0 // the server assigns the ID; never trust a client-supplied one
	if _, err := resolveCaps(&intent); err != nil {
		c.JSON(http.StatusBadRequest, response.Error(err.Error()))
		return
	}
	// Generate a PSK when absent OR when the client round-tripped the mask.
	if intent.PSK == "" || intent.PSK == ipsecPSKMask {
		psk, err := ipsec.GeneratePSK()
		if err != nil {
			httputil.InternalError(c, "Failed to generate PSK", err)
			return
		}
		intent.PSK = psk
	}

	m, err := database.IPSecIntentToModel(&intent)
	if err != nil {
		httputil.InternalError(c, "Failed to encode tunnel", err)
		return
	}
	// Insert with a UNIQUE placeholder name so concurrent creates can't collide
	// on an empty name; then rename to fwm-t<ID>. On failure the placeholder row
	// is removed so it can't linger.
	m.Name = "fwm-new-" + uuid.NewString()
	if err := db.CreateIPSecTunnel(m); err != nil {
		httputil.InternalError(c, "Failed to create tunnel", err)
		return
	}
	intent.ID = m.ID
	hydrateDerived(&intent)
	// Coerce IKE identity types to ones both ends can render identically (e.g.
	// OPNsense can't encode keyid) BEFORE persisting, so the stored intent is clean.
	if caps, cerr := resolveCaps(&intent); cerr == nil {
		ipsec.NormalizeIdentities(&intent, caps)
	}
	ipsec.NormalizeLifetimes(&intent) // equal child lifetimes on both ends, stored that way
	m2, err := database.IPSecIntentToModel(&intent)
	if err != nil {
		_ = db.DeleteIPSecTunnel(m.ID)
		httputil.InternalError(c, "Failed to encode tunnel", err)
		return
	}
	m2.ID = m.ID
	m2.Status = "draft"
	if err := db.UpdateIPSecTunnel(m2); err != nil {
		_ = db.DeleteIPSecTunnel(m.ID)
		httputil.InternalError(c, "Failed to finalize tunnel", err)
		return
	}

	caps, _ := resolveCaps(&intent)
	findings := ipsec.Validate(&intent, caps)
	// Device-fact findings (warn-only) live outside ipsec.Validate, which is pure
	// by design. Not appended at the deploy gate, which stays a blocking check.
	findings = append(findings, h.lanCoherenceFindings(db, &intent)...)
	intent.PSK = ipsecPSKMask
	c.JSON(http.StatusCreated, response.Success(tunnelResponse{Intent: &intent, Status: "draft", Validation: findings}))
}

// ipsecTunnelListItem is a tunnel in the LIST response: the row plus the two
// lifecycle facts the UI cannot derive from the status alone.
//
// `deletable` is the SERVER'S rule (no deploy record), not a status
// approximation: a partially-deployed `error` tunnel still carries its record,
// so the server refuses the delete even though the status would allow it. The
// deploy record is the removal snapshot and is never serialized, so the UI has
// no other way to know — and a delete button that is enabled but always
// answers 409 is a lie the operator has to learn the hard way.
type ipsecTunnelListItem struct {
	models.IPSecTunnel
	Deletable bool `json:"deletable"`
	Editable  bool `json:"editable"`
	// IKEVersion is the intent's REAL IKE version ("ikev1" / "ikev2").
	//
	// It is not a promoted column: the version lives inside the serialized
	// intent, so the list has to decode it. The alternative was worse than the
	// decode — the console rendered a hardcoded "IKEv2" for every tunnel,
	// which is a false statement about the IKEv1 tunnels the validator still
	// accepts (it warns, but accepts).
	//
	// Decoding is cheap: IntentJSON is unmarshalled without touching the
	// encrypted PSK, and a tunnel whose intent cannot be decoded reports no
	// version rather than a wrong one.
	IKEVersion string `json:"ike_version,omitempty"`
}

// ListIPSecTunnels returns all tunnels (no intent/PSK detail).
func (h *Handler) ListIPSecTunnels(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	list, err := db.ListIPSecTunnels()
	if err != nil {
		httputil.InternalError(c, "Failed to list tunnels", err)
		return
	}
	items := make([]ipsecTunnelListItem, 0, len(list))
	for i := range list {
		item := ipsecTunnelListItem{
			IPSecTunnel: list[i],
			Deletable:   ipsecDeletable(&list[i]),
			Editable:    ipsecEditable(&list[i]),
		}
		if intent, ierr := database.IPSecModelToIntent(&list[i]); ierr == nil {
			item.IKEVersion = string(intent.IKEVersion)
		}
		items = append(items, item)
	}
	c.JSON(http.StatusOK, response.Success(items))
}

// GetIPSecTunnel returns one tunnel's intent (PSK masked) + current validation.
func (h *Handler) GetIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		httputil.InternalError(c, "Failed to decode tunnel", err)
		return
	}
	var findings []ipsec.Finding
	if caps, err := resolveCaps(intent); err == nil {
		findings = ipsec.Validate(intent, caps)
		findings = append(findings, h.lanCoherenceFindings(db, intent)...)
	}
	intent.PSK = ipsecPSKMask
	c.JSON(http.StatusOK, response.Success(tunnelResponse{Intent: intent, Status: m.Status, LastError: m.LastError, Validation: findings}))
}

// UpdateIPSecTunnel replaces a tunnel's intent. A masked PSK is left unchanged.
func (h *Handler) UpdateIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	existing, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	// A deployed tunnel must be rolled back before its config can change — editing
	// the intent would leave the device objects (rendered from the OLD intent)
	// orphaned and the rollback snapshot mismatched.
	if !ipsecEditable(existing) {
		c.JSON(http.StatusConflict, response.Error(fmt.Sprintf("tunnel is %s — roll back the deployment before editing", existing.Status)))
		return
	}
	var intent ipsec.TunnelIntent
	if err := c.ShouldBindJSON(&intent); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	if _, err := resolveCaps(&intent); err != nil {
		c.JSON(http.StatusBadRequest, response.Error(err.Error()))
		return
	}
	// A masked/empty PSK means "unchanged": fold the real stored (decrypted) key
	// back in so validation sees a valid PSK and the store re-persists it. The
	// store's mask-guard also protects direct model writes.
	if intent.PSK == "" || intent.PSK == ipsecPSKMask {
		intent.PSK = existing.PSK
	}
	intent.ID = id
	hydrateDerived(&intent)
	// Coerce IKE identity types to ones both ends can render identically (e.g.
	// OPNsense can't encode keyid) BEFORE persisting, so the stored intent is clean.
	if caps, cerr := resolveCaps(&intent); cerr == nil {
		ipsec.NormalizeIdentities(&intent, caps)
	}
	ipsec.NormalizeLifetimes(&intent) // equal child lifetimes on both ends, stored that way
	m, err := database.IPSecIntentToModel(&intent)
	if err != nil {
		httputil.InternalError(c, "Failed to encode tunnel", err)
		return
	}
	m.ID = id
	m.Status = "draft" // config changed → back to draft until re-deployed
	if err := db.UpdateIPSecTunnel(m); err != nil {
		httputil.InternalError(c, "Failed to update tunnel", err)
		return
	}
	caps, _ := resolveCaps(&intent)
	findings := ipsec.Validate(&intent, caps)
	// Device-fact findings (warn-only) live outside ipsec.Validate, which is pure
	// by design. Not appended at the deploy gate, which stays a blocking check.
	findings = append(findings, h.lanCoherenceFindings(db, &intent)...)
	intent.PSK = ipsecPSKMask
	c.JSON(http.StatusOK, response.Success(tunnelResponse{Intent: &intent, Status: "draft", Validation: findings}))
}

// DeleteIPSecTunnel removes a draft tunnel.
func (h *Handler) DeleteIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	existing, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	// Deleting a deployed tunnel would orphan its device objects (the remove
	// snapshot in DeployJSON is the only thing that can reverse them). Require a
	// rollback first — delete is allowed only from a clean/rolled-back state.
	if !ipsecDeletable(existing) {
		c.JSON(http.StatusConflict, response.Error(fmt.Sprintf("tunnel is %s with an active deployment — roll back before deleting", existing.Status)))
		return
	}
	if err := db.DeleteIPSecTunnel(id); err != nil {
		httputil.InternalError(c, "Failed to delete tunnel", err)
		return
	}
	c.JSON(http.StatusOK, response.Message("Tunnel deleted"))
}

// Tunnel lifecycle statuses that mean "config is live on a device" (or a deploy /
// rollback is in flight). Editing or deleting from these would orphan device
// objects or race an in-flight command.
const (
	ipsecStatusDraft          = "draft"
	ipsecStatusDeploying      = "deploying"
	ipsecStatusDegraded       = "degraded"
	ipsecStatusUp             = "up"
	ipsecStatusDown           = "down"
	ipsecStatusRollingBack    = "rolling_back"
	ipsecStatusRolledBack     = "rolled_back"
	ipsecStatusRollbackFailed = "rollback_failed"
	ipsecStatusError          = "error"
)

// ipsecHasDeployRecord reports whether a tunnel still carries a deploy record —
// i.e. device objects MAY be outstanding and only a rollback (which reverses the
// stored snapshot) can safely remove them. A successful rollback clears it; a
// pre-write failure (error before any enqueue) never wrote it. This is the single
// source of truth for edit/delete safety — keying on status alone was unsafe
// because editing a partially-deployed `error` tunnel reset it to `draft` (which
// then allowed delete + blocked rollback, orphaning the device objects).
func ipsecHasDeployRecord(m *models.IPSecTunnel) bool {
	return strings.TrimSpace(m.DeployJSON) != ""
}

// ipsecEditable / ipsecDeletable: an intent may be edited and the row deleted ONLY
// when no deploy record is present. This blocks deploying/degraded/up/
// rolling_back/rollback_failed (all carry a record) and a partially-deployed
// `error` (record kept), while allowing draft, rolled_back (record cleared), and a
// pre-write `error` (record never written). The operator's path out of a partial
// deploy is Rollback, never Edit/Delete.
func ipsecEditable(m *models.IPSecTunnel) bool  { return !ipsecHasDeployRecord(m) }
func ipsecDeletable(m *models.IPSecTunnel) bool { return !ipsecHasDeployRecord(m) }

// endPreview is one end's rendered config for the preview pane.
type endPreview struct {
	End         int      `json:"end"`
	Vendor      string   `json:"vendor"`
	Preview     string   `json:"preview"` // native syntax, PSK redacted
	AutoObjects []string `json:"auto_objects"`
	Steps       int      `json:"steps"`
}

// PreviewIPSecTunnel renders the exact per-vendor config each end will receive,
// with the PSK redacted, plus the validation findings. It performs NO device
// write — this is the "see exactly what each side gets before it goes live" step.
func (h *Handler) PreviewIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		httputil.InternalError(c, "Failed to decode tunnel", err)
		return
	}
	caps, cerr := resolveCaps(intent)
	if cerr != nil {
		c.JSON(http.StatusBadRequest, response.Error(cerr.Error()))
		return
	}
	ipsec.NormalizeIdentities(intent, caps) // coerce keyid→fqdn so the preview matches what deploy renders
	// Validate BEFORE rendering: the render is the thing most likely to fail on a
	// bad intent, and it used to bail before the findings that explain why had
	// even been computed.
	findings := ipsec.Validate(intent, caps)
	findings = append(findings, h.lanCoherenceFindings(db, intent)...)
	previews, findings := renderPreviewEnds(intent, findings)
	c.JSON(http.StatusOK, response.Success(gin.H{"ends": previews, "validation": findings}))
}

// renderPreviewEnds renders both ends for a PREVIEW response, converting a
// render failure into a blocking finding instead of an error.
//
// A failed render is not an HTTP error here. The preview exists to explain what
// is wrong with an intent, and a bad intent is precisely when the driver cannot
// render it — so returning 400 threw away the findings that name the offending
// field, and the wizard showed a dismissible toast instead of anchoring anything
// to the control the operator has to fix. Concretely: an empty IKE identity
// produces id_missing, and an unparseable gateway produces gateway_invalid, and
// neither ever reached the client.
//
// Empty ends is a valid preview: there is nothing to show yet, and the findings
// carry the answer.
//
// When the render fails but validation found nothing blocking, the error is
// surfaced as a synthetic blocking finding rather than swallowed. That case is a
// validation gap (the intent passed every linter yet cannot be rendered), and it
// must still gate Save — the client disables Save whenever any finding blocks.
//
// This is preview-only. The deploy gate keeps its hard error: refusing to deploy
// something that will not render is correct there.
//
// An intent validation already BLOCKS is not rendered at all (D-34). Deploy
// refuses such an intent before its render (DeployIPSecTunnel's HasBlock gate),
// so the preview must too: otherwise the stateless POST /ipsec/preview is a way
// to drive the vendor drivers with values the linters exist to keep out of them
// (reserved <uuid:> tokens, unsupported crypto, malformed identities) and to get
// device config text back for a tunnel that can never be deployed. The blocking
// findings still return — they are what the wizard anchors — and the client
// already renders "no configuration yet" for empty ends.
//
// Both slices are always non-nil. A nil slice marshals to JSON null, and the v2
// wizard reads `ends.length` and `validation.length` directly: a blocked intent
// (no ends) or a clean one (no findings) crashed the whole workspace with
// "Cannot read properties of null (reading 'length')". An empty list is the
// honest answer in both cases.
func renderPreviewEnds(intent *ipsec.TunnelIntent, findings []ipsec.Finding) ([]endPreview, []ipsec.Finding) {
	if findings == nil {
		findings = []ipsec.Finding{}
	}
	if ipsec.HasBlock(findings) {
		return []endPreview{}, findings
	}
	previews, cfindings, rerr := renderBothEnds(intent)
	if rerr == nil {
		// Preview and Deploy must AGREE: the deploy path (DeployIPSecTunnel) runs
		// conformance.Validate on each rendered end and 400s on any violation, but
		// PreviewIPSecTunnel/PreviewIPSecIntent never did — so a FortiGate end with
		// e.g. child_lifetime=60 or dpd.delay=120 (which ipsec.Validate only WARNs
		// about, if at all) previewed green and then failed conformance on deploy,
		// leaving the tunnel undeployable via the wizard. Surfacing the same
		// conformance findings here makes a green preview imply a deployable config.
		return previews, append(findings, cfindings...)
	}
	// Nothing blocked (checked above), so this is a validation gap: surface it.
	return []endPreview{}, append(findings, ipsec.Finding{
		Severity: ipsec.SeverityBlock,
		Code:     "render_failed",
		Message:  "this tunnel cannot be rendered as configuration: " + rerr.Error(),
	})
}

// renderBothEnds renders each end's redacted preview. It returns ONLY endPreview
// (PreviewText + step count) — never the raw Artifact/Steps, which carry the
// plaintext PSK. Shared by the stored-tunnel and stateless preview handlers.
//
// It ALSO returns the per-vendor conformance findings for the rendered steps,
// mapped to blocking ipsec.Findings anchored to the end they belong to. This is
// the exact check DeployIPSecTunnel runs before dispatch, so the preview cannot
// show green for a config the deploy would reject on conformance (AUDIT-274/275).
// conformance.Validate is a no-op for a vendor with no spec, so it never
// over-blocks — and only fortigate/opnsense have render drivers anyway.
func renderBothEnds(intent *ipsec.TunnelIntent) ([]endPreview, []ipsec.Finding, error) {
	previews := make([]endPreview, 0, 2)
	var cfindings []ipsec.Finding
	for i := range intent.Ends {
		vendor := intent.Ends[i].Vendor
		d, ok := ipsec.Driver(vendor)
		if !ok {
			return nil, nil, fmt.Errorf("end %c (%q): no IPSec provisioning driver", 'A'+i, vendor)
		}
		art, err := d.Render(ipsec.ViewFor(intent, i))
		if err != nil {
			return nil, nil, fmt.Errorf("end %c (%s): %v", 'A'+i, vendor, err)
		}
		end := i // stable address per iteration for Finding.End
		for _, cf := range conformance.Validate(vendor, art.Steps) {
			cfindings = append(cfindings, ipsec.Finding{
				Severity: ipsec.SeverityBlock,
				Code:     "conformance",
				End:      &end,
				Subject:  cf.Field,
				Message:  fmt.Sprintf("end %c (%s): the device would reject this config — %s", 'A'+i, vendor, cf.String()),
			})
		}
		autoObjects := art.AutoObjects
		if autoObjects == nil {
			autoObjects = []string{} // null would break the client's .length, as above
		}
		previews = append(previews, endPreview{
			End: i, Vendor: vendor, Preview: art.PreviewText,
			AutoObjects: autoObjects, Steps: len(art.Steps),
		})
	}
	return previews, cfindings, nil
}

// ipsecPreviewPlaceholderPSK is a synthetic valid PSK used ONLY to render/validate
// a pre-save preview when the operator hasn't set one yet (it will be generated
// server-side on save). It is never rendered (PreviewText redacts) nor echoed.
const ipsecPreviewPlaceholderPSK = "preview_placeholder_psk_generated_on_save_00"

// PreviewIPSecIntent renders both ends' config + validation from a POSTed intent,
// WITHOUT persisting — the wizard's "preview before you save" step. PSK is never
// echoed; a blank/masked PSK is treated as "will be auto-generated on save". For
// a create preview (id=0) the derived names/VTI/reqid are PROVISIONAL — the UI
// labels them so, and re-fetches the authoritative /:id/preview after save.
func (h *Handler) PreviewIPSecIntent(c *gin.Context) {
	var intent ipsec.TunnelIntent
	if err := c.ShouldBindJSON(&intent); err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Invalid request"))
		return
	}
	caps, cerr := resolveCaps(&intent)
	if cerr != nil {
		c.JSON(http.StatusBadRequest, response.Error(cerr.Error()))
		return
	}
	ipsec.NormalizeIdentities(&intent, caps) // coerce keyid→fqdn so the stateless preview matches deploy
	ipsec.NormalizeLifetimes(&intent)        // …and equal child lifetimes, as save and deploy render them
	pskAutogen := intent.PSK == "" || intent.PSK == ipsecPSKMask
	if pskAutogen {
		intent.PSK = ipsecPreviewPlaceholderPSK // validate/render only; never returned
	}
	// Honor a client-supplied id for edit-mode previews (read-only endpoint —
	// trusting the id is harmless) so an edit preview is exact; id=0 → provisional.
	hydrateDerived(&intent)
	findings := ipsec.Validate(&intent, caps)
	// Device-fact findings (warn-only) live outside ipsec.Validate, which is pure
	// by design. Not appended at the deploy gate, which stays a blocking check.
	findings = append(findings, h.lanCoherenceFindings(h.reqDB(c), &intent)...)
	previews, findings := renderPreviewEnds(&intent, findings)
	c.JSON(http.StatusOK, response.Success(gin.H{
		"ends":        previews,
		"validation":  findings,
		"psk_autogen": pskAutogen,
		"provisional": intent.ID == 0, // names/VTI/reqid assigned on save
	}))
}

// IPSecCapabilities returns the option set BOTH selected vendors support (the
// intersection), so the wizard offers only mutually-honorable choices, plus each
// vendor's own descriptor.
func (h *Handler) IPSecCapabilities(c *gin.Context) {
	a, b := c.Query("a"), c.Query("b")
	capA, err := ipsec.Capabilities(a)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Unknown or unsupported vendor: "+a))
		return
	}
	capB, err := ipsec.Capabilities(b)
	if err != nil {
		c.JSON(http.StatusBadRequest, response.Error("Unknown or unsupported vendor: "+b))
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"a":        capA,
		"b":        capB,
		"allowed":  ipsec.Intersect(capA, capB),
		"profiles": ipsec.Presets(),
	}))
}

// --- IPSec deploy preflight (READ-ONLY; PR-C1) --------------------------------
//
// PreflightIPSecTunnel enqueues a read-only REST preflight command to EACH end's
// collector: authenticate to the device API and GET the objects a deploy would
// create (name/VTI/connection collisions) — WITHOUT writing anything. It is the
// de-risking step before the apply saga (PR-C2). The API token is decrypted
// server-side, placed in the command payload, and re-encrypted at rest by
// EnqueueProbeCommand; it is delivered to the collector over TLS and never
// logged. Returns the per-end command IDs; poll the GET below for results.

// ipsecPreflightPayload is the JSON contract delivered to the collector. It
// carries ONLY read-only GET steps (from the driver's PreflightProbe) — no PSK,
// no write steps. The API token is the sole secret and rides the encrypted
// command payload.
type ipsecPreflightPayload struct {
	TunnelID   uint   `json:"tunnel_id"`
	TunnelName string `json:"tunnel_name"`
	End        int    `json:"end"` // 0=A, 1=B
	Vendor     string `json:"vendor"`
	DeviceID   uint   `json:"device_id"`
	BaseURL    string `json:"base_url"`
	// APIToken is deliberately marshaled — the collector needs it to
	// authenticate to the device API. This is not an API response: the payload
	// is encrypted at rest by EnqueueProbeCommand (AES-256-GCM), delivered over
	// TLS, and never logged. (The gosec G117 marshaled-secret finding is
	// suppressed at the json.Marshal call site, where it is raised.)
	APIToken    string                `json:"api_token"`
	InsecureTLS bool                  `json:"insecure_tls"`
	Steps       []ipsec.PreflightStep `json:"steps"`
}

type ipsecPreflightEnqueued struct {
	End       int    `json:"end"`
	DeviceID  uint   `json:"device_id"`
	Vendor    string `json:"vendor"`
	ProbeID   uint   `json:"probe_id"`
	CommandID string `json:"command_id"`
}

func (h *Handler) PreflightIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		httputil.InternalError(c, "Failed to decode tunnel", err)
		return
	}

	// A tunnel always has exactly two ends (create/hydrate enforce it); guard
	// defensively so a malformed stored intent can't panic the fixed-size index.
	if len(intent.Ends) != 2 {
		httputil.InternalError(c, "Malformed tunnel intent", fmt.Errorf("expected 2 ends, got %d", len(intent.Ends)))
		return
	}
	deviceIDs := [2]uint{m.ADeviceID, m.BDeviceID}
	enqueued := make([]ipsecPreflightEnqueued, 0, 2)
	// AUDIT-258: record each end's preflight command ID so the status poll reads
	// the EXACT command for this tunnel, not the device's latest preflight command
	// (which bleeds across two tunnels sharing a hub device). Same pattern as the
	// deploy path's DeployState.
	pfEnds := make([]ipsec.PreflightEndState, 0, 2)
	for i := range intent.Ends {
		dev, derr := db.GetDevice(deviceIDs[i])
		if derr != nil {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c device (id %d) not found", 'A'+i, deviceIDs[i])))
			return
		}
		if dev.ProbeID == nil || *dev.ProbeID == 0 {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): device has no collector assigned — preflight runs from the collector", 'A'+i, dev.Name)))
			return
		}
		if dev.APIToken == "" {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): no API token set — add one on the device before preflight", 'A'+i, dev.Name)))
			return
		}
		drv, ok := ipsec.Driver(intent.Ends[i].Vendor)
		if !ok {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%q): no IPSec driver", 'A'+i, intent.Ends[i].Vendor)))
			return
		}
		port := ipsecAPIPort(dev)
		view := ipsec.ViewFor(intent, i)
		steps := append(drv.PreflightProbe(view), drv.AdvisoryProbe(view)...)
		// The IKE-TCP lockout guard's reads ride the same command. Like the
		// advisory reads they are ReturnBody GETs kept OUT of PreflightProbe, so
		// the deploy saga's collision precheck never sees them; only the
		// server-side deploy gate (preflightGuard) evaluates them.
		if g, ok := drv.(ipsec.Guarder); ok {
			steps = append(steps, g.GuardProbe(view)...)
		}
		payload := ipsecPreflightPayload{
			TunnelID:    m.ID,
			TunnelName:  intent.Name,
			End:         i,
			Vendor:      intent.Ends[i].Vendor,
			DeviceID:    dev.ID,
			BaseURL:     fmt.Sprintf("https://%s:%d", dev.IPAddress, port),
			APIToken:    dev.APIToken,
			InsecureTLS: dev.APIInsecureTLS,
			// Advisory reads ride the preflight command but are kept OUT of
			// PreflightProbe (and therefore out of the deploy saga's collision
			// precheck), so nothing derived from them can abort a write.
			Steps: steps,
		}
		// api_token is intentionally marshaled here: this is the collector command
		// payload (encrypted at rest by EnqueueProbeCommand, TLS-delivered, never
		// an API response), not a client-facing object. (gosec G117 is excluded in
		// CI — its inline #nosec is not honored for this rule.)
		buf, merr := json.Marshal(payload)
		if merr != nil {
			httputil.InternalError(c, "Failed to build preflight payload", merr)
			return
		}
		// Pre-generate the CommandID (honored by EnqueueProbeCommand) so it can be
		// recorded on the tunnel below, exactly as the deploy path does.
		commandID := uuid.NewString()
		cmd := &models.ProbeCommand{
			ProbeID:   *dev.ProbeID,
			DeviceID:  dev.ID,
			CommandID: commandID,
			Type:      database.ProbeCommandTypeIPSecPreflight,
			Payload:   string(buf),
		}
		if eerr := db.EnqueueProbeCommand(cmd); eerr != nil {
			httputil.InternalError(c, "Failed to enqueue preflight", eerr)
			return
		}
		pfEnds = append(pfEnds, ipsec.PreflightEndState{End: i, DeviceID: dev.ID, CommandID: cmd.CommandID, Host: dev.IPAddress, Port: port, ProbeID: *dev.ProbeID, TokenFP: ipsecTokenFingerprint(dev.APIToken)})
		enqueued = append(enqueued, ipsecPreflightEnqueued{
			End: i, DeviceID: dev.ID, Vendor: intent.Ends[i].Vendor, ProbeID: *dev.ProbeID, CommandID: cmd.CommandID,
		})
	}

	// Persist the per-end command IDs for this run (AUDIT-258). A failure here is
	// non-fatal to the enqueue — the commands are already queued and will run — but
	// the poll would then fall back to the previous run's IDs, so log it loudly.
	pfState := ipsec.PreflightState{EnqueuedAt: time.Now().UTC().Format(time.RFC3339), Ends: pfEnds}
	if blob, merr := json.Marshal(&pfState); merr != nil {
		log.Printf("ipsec preflight: failed to encode preflight state for tunnel %d: %v", m.ID, merr)
	} else if serr := db.SetIPSecPreflightState(m.ID, string(blob)); serr != nil {
		log.Printf("ipsec preflight: failed to persist preflight state for tunnel %d: %v", m.ID, serr)
	}

	c.JSON(http.StatusOK, response.Success(gin.H{"tunnel_id": m.ID, "commands": enqueued}))
}

// GetIPSecPreflightResult returns the latest preflight command status + result
// for each of the tunnel's two ends, so the wizard can poll after enqueuing.
// The collector returns a structured JSON report as the command Result; it is
// passed through as an opaque object (no secrets — the report has no token/PSK).
func (h *Handler) GetIPSecPreflightResult(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	type endReport struct {
		End      int             `json:"end"`
		DeviceID uint            `json:"device_id"`
		Status   string          `json:"status"` // pending/dispatched/succeeded/failed/expired, or "none"
		Report   json.RawMessage `json:"report"` // structured collector report (when succeeded)
		// Advisories are NON-BLOCKING findings the server derives from the
		// advisory step bodies in Report. They are advice about pre-existing
		// device state, never a reason to withhold a deploy.
		Advisories []ipsec.Advisory `json:"advisories,omitempty"`
		// Blockers are what the deploy gate would refuse on, judged exactly as
		// DeployIPSecTunnel judges them (preflightGuard). Always a list; empty
		// while the preflight is still running, so the panel never flashes red
		// mid-run.
		Blockers  []ipsec.Blocker `json:"blockers"`
		RawResult string          `json:"raw_result,omitempty"`
	}
	// The intent is only needed to derive advisories; a stored intent that no
	// longer decodes must not break reporting the preflight itself.
	intent, ierr := database.IPSecModelToIntent(m)

	// AUDIT-258: read the per-end command IDs recorded at enqueue so each end is
	// polled by its OWN command (tunnel-scoped), not the device's latest preflight
	// command — which, on a hub device terminating two tunnels, would return the
	// other tunnel's report. A tunnel not yet preflighted (or preflighted before
	// this field existed) has no recorded ID for an end, so it reports "none"
	// rather than another tunnel's stale result.
	// Key the recorded command by end AND the device it was preflighted against.
	// UpdateIPSecTunnel can reassign a_device_id/b_device_id without clearing
	// preflight_json, so a recorded end whose device no longer matches the
	// tunnel's current device is stale — report "none" rather than attribute
	// the old device's report (and advisories derived against the new intent) to
	// the new device.
	type pfRec struct {
		cmdID string
		devID uint
	}
	pfByEnd := map[int]pfRec{}
	if pf, perr := parsePreflightState(m); perr != nil {
		log.Printf("IPSec preflight: tunnel %d has unparsable preflight state: %v (reporting none)", m.ID, perr)
	} else if pf != nil {
		for _, e := range pf.Ends {
			pfByEnd[e.End] = pfRec{cmdID: e.CommandID, devID: e.DeviceID}
		}
	}

	out := make([]endReport, 0, 2)
	now := time.Now()
	for i, devID := range [2]uint{m.ADeviceID, m.BDeviceID} {
		er := endReport{End: i, DeviceID: devID, Status: "none", Blockers: []ipsec.Blocker{}}
		var cmd *models.ProbeCommand
		var cerr error
		if rec := pfByEnd[i]; rec.cmdID != "" && rec.devID == devID {
			cmd, cerr = db.GetProbeCommandByCommandID(rec.cmdID)
		}
		if cerr == nil && cmd != nil {
			er.Status = cmd.Status
			if json.Valid([]byte(cmd.Result)) {
				er.Report = json.RawMessage(cmd.Result)
				if ierr == nil && i < len(intent.Ends) {
					er.Advisories = preflightAdvisories(intent, i, []byte(cmd.Result))
				}
			} else if cmd.Result != "" {
				er.RawResult = cmd.Result
			}
			// The deploy gate's verdict for this end, once its preflight has
			// finished, failed or expired (a running preflight shows no blocker
			// yet; preflightReportGuard drops the pending case). A failed run
			// must show the same "run preflight" blocker the deploy 409 gives.
			if cmd.Status != database.ProbeCommandStatusPending && cmd.Status != database.ProbeCommandStatusDispatched && ierr == nil && i < len(intent.Ends) {
				if gr, ok := preflightReportGuard(db, m, intent, i, devID, now); ok {
					er.Blockers = append(er.Blockers, gr.Blockers...)
					er.Advisories = append(er.Advisories, gr.Advisories...)
				}
			}
		}
		out = append(out, er)
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"tunnel_id": m.ID, "ends": out}))
}

// preflightAdvisories derives an end's non-blocking advisories from the raw
// collector report. Advisory step bodies are echoed back under checks[].body
// (only for steps the driver marked ReturnBody), and the vendor parsing happens
// here on the server — mirroring StatusProbe/ParseStatus, so the collector stays
// a transport and vendor knowledge lives in one repo.
//
// Every failure mode degrades to "no advisories": a collector predating the body
// field, a step that errored, an unparseable body. An advisory is only ever
// raised from device state actually read.
func preflightAdvisories(intent *ipsec.TunnelIntent, end int, result []byte) []ipsec.Advisory {
	drv, ok := ipsec.Driver(intent.Ends[end].Vendor)
	if !ok {
		return nil
	}
	rep, ok := parsePreflightReport(result)
	if !ok {
		return nil
	}
	bodies := make(map[string]string, len(rep.Checks))
	for _, c := range rep.Checks {
		if c.Body != "" {
			bodies[c.Check] = c.Body
		}
	}
	if len(bodies) == 0 {
		return nil
	}
	return drv.Advisories(ipsec.ViewFor(intent, end), bodies)
}

// --- IPSec deploy / rollback (WRITES config; C2b-1: FortiGate end only) -------
//
// DeployIPSecTunnel renders each deployable end's config (PSK-bearing REST cmdb
// steps) and enqueues an apply_ipsec command to that end's collector, which
// checksum-verifies, collision-prechecks, writes, then verifies. RollbackIPSecTunnel
// reverses it from a stored remove-steps snapshot. The device write itself happens
// on the collector; the server only renders, gates (HasBlock + concurrency), and
// tracks status via a per-deploy record persisted on the tunnel (DeployJSON).
//
// C2b-1 deploys ONLY FortiGate ends (named cmdb objects, explicit mkeys). A
// FortiGate⇄OPNsense tunnel deploys its FortiGate end and leaves the OPNsense end
// for C2b-2 (status → degraded with an informational note). A tunnel with no
// FortiGate end is rejected (400) rather than silently doing nothing.

// ipsecApplyPayload is the JSON contract delivered to the collector for a write.
// Steps are the exact bytes to apply (PSK injected — this is why the payload is
// encrypted at rest + TLS-delivered + never logged); Checksum is verified before
// any write; CollisionSteps are the read-only ExpectAbsent GETs used to precheck
// (before) and verify (after); OwnerTag scopes the remove ownership check.
type ipsecApplyPayload struct {
	TunnelID   uint   `json:"tunnel_id"`
	TunnelName string `json:"tunnel_name"`
	End        int    `json:"end"`
	Vendor     string `json:"vendor"`
	DeviceID   uint   `json:"device_id"`
	BaseURL    string `json:"base_url"`
	Op         string `json:"op"` // "apply" | "remove"
	OwnerTag   string `json:"owner_tag"`
	// APIToken is deliberately marshaled — the collector authenticates with it.
	// Not an API response: encrypted at rest by EnqueueProbeCommand, TLS-delivered,
	// never logged. (gosec G117 is excluded in CI — inline #nosec isn't honored.)
	APIToken       string                `json:"api_token"`
	InsecureTLS    bool                  `json:"insecure_tls"`
	Steps          []ipsec.ApplyStep     `json:"steps"`
	Checksum       string                `json:"checksum"`
	CollisionSteps []ipsec.PreflightStep `json:"collision_steps,omitempty"`
	// ValidationSpec is the vendor's conformance spec (conformance.MarshalSpec),
	// so the collector re-validates every step's field VALUES before the first
	// write and aborts with the full findings list — defense-in-depth for the
	// server-side pre-dispatch guard, and it kills first-step failure masking.
	ValidationSpec json.RawMessage `json:"validation_spec,omitempty"`
	// Substitutions resolves <uuid:NAME> tokens for a REMOVE (the UUIDs captured at
	// apply, stored in the deploy record). Empty for apply (captured live) and for
	// FortiGate (no tokens).
	Substitutions map[string]string `json:"substitutions,omitempty"`
}

// ipsecApplyRunnerSupported reports whether the collector can APPLY this vendor.
// FortiGate (named objects, explicit mkeys) shipped in C2b-1; OPNsense (UUID
// chaining) in C2b-2a. The collector independently rejects anything else.
func ipsecApplyRunnerSupported(vendor string) bool {
	return vendor == "fortigate" || vendor == "opnsense"
}

// ipsecStatusPayload is the ipsec_status command payload (C2b-2b): a READ-ONLY
// SA-liveness probe of one deployed end. The collector runs the GET steps and
// returns the raw device documents; the SERVER parses them (driver ParseStatus)
// so the repos can never drift on what "up" means.
type ipsecStatusPayload struct {
	Vendor     string `json:"vendor"`
	DeviceID   uint   `json:"device_id,omitempty"`
	TunnelName string `json:"tunnel_name,omitempty"`
	BaseURL    string `json:"base_url"`
	// APIToken is deliberately marshaled — the collector authenticates with it.
	// Same contract as ipsecApplyPayload: encrypted at rest, TLS-delivered,
	// never logged (gosec G117 CI-excluded).
	APIToken    string            `json:"api_token"`
	InsecureTLS bool              `json:"insecure_tls,omitempty"`
	Steps       []ipsec.ProbeStep `json:"steps"`
}

// ipsecStatusReportView mirrors the collector's fwapi.StatusReport envelope.
type ipsecStatusReportView struct {
	Vendor string `json:"vendor"`
	Steps  []struct {
		Path   string `json:"path"`
		Status int    `json:"status"`
		Body   string `json:"body"`
		Note   string `json:"note"`
	} `json:"steps"`
	Error string `json:"error"`
}

// ipsecDiscoveredObject is one object the device reported as belonging to this
// tunnel.
type ipsecDiscoveredObject struct {
	// Token is the capture name the object resolves ("conn", "psk",
	// "rule_out_0") — the same name the removal's <uuid:NAME> step uses.
	Token string `json:"token"`
	// ObjectType labels the object kind ("connection", "pre_shared_key",
	// "firewall_rule").
	ObjectType string `json:"object_type"`
	// UUID is the device-assigned uuid the removal must address.
	UUID string `json:"uuid"`
	// Description is the object's owner tag — it equals the tunnel's name.
	Description string `json:"description"`
	// Matched are the field→value pairs that identified the object: the owner
	// tag plus every selector that was present and equal.
	Matched map[string]string `json:"matched,omitempty"`
	// Unverified names the selectors the device's document did NOT carry. The
	// object was still identified by the owner tag, but the operator must see
	// that it was NOT also confirmed by every selector.
	Unverified []string `json:"unverified,omitempty"`
	// Duplicate marks an object the removal will NOT address: the capture map
	// holds one uuid per token, so a second object of the same kind stays on
	// the device. The operator must see it — and the end stays unproven,
	// because a leftover object means the device is not clean.
	Duplicate bool `json:"duplicate,omitempty"`
}

// ipsecDiscoveryReport is what the operator sees before anything is deleted.
type ipsecDiscoveryReport struct {
	TunnelID uint `json:"tunnel_id"`
	// End is the deploy end the objects were looked up on.
	End int `json:"end"`
	// Status is "pending", "complete" or "failed".
	Status string `json:"status"`
	// Found are the objects the device reported as this tunnel's.
	Found []ipsecDiscoveredObject `json:"found"`
	// Unresolved names the capture tokens the device was searched for and did
	// NOT report — the device does not hold those objects.
	Unresolved []string `json:"unresolved"`
	// Unsearched names the capture tokens whose search the device did not
	// answer — their absence is NOT proven, so the removal refuses to call the
	// device clean.
	Unsearched []string `json:"unsearched,omitempty"`
	// Duplicates names the capture tokens whose object the device holds more
	// than once. The removal can address one uuid per token, so the extra
	// object stays on the device.
	Duplicates []string `json:"duplicates,omitempty"`
	// Captures are the discovered uuids, keyed by capture token.
	Captures map[string]string `json:"captures"`
	// Note explains a failure or a partial result.
	Note string `json:"note,omitempty"`
	// MergeRaced is set when the findings could not be saved into the deploy
	// record because another writer changed it first. Reading again saves
	// them; nothing may be removed on the strength of this read.
	MergeRaced bool `json:"merge_raced,omitempty"`
}

// ipsecDiscoveryUUIDRe validates a device-assigned uuid before it is stored.
// It mirrors the collector's own substitution-time check (the collector drops
// a malformed uuid, so storing one would be storing a value that can never be
// used) — this is defence in depth, so a garbled document never becomes a
// persisted capture.
var ipsecDiscoveryUUIDRe = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// ipsecDiscoveryRows extracts the candidate rows from a device search
// document.
//
// OPNsense's search endpoints answer with the standard grid shape:
// {"total":N,"rowCount":N,"current":1,"rows":[{…,"uuid":"…"}]}. A body that
// does not parse yields NO row: the discovery must never invent an object.
func ipsecDiscoveryRows(body string) []map[string]any {
	var doc struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err == nil && doc.Rows != nil {
		return doc.Rows
	}
	// A bare array is accepted too: some device builds answer with the rows
	// directly.
	var rows []map[string]any
	if err := json.Unmarshal([]byte(body), &rows); err == nil {
		return rows
	}
	return nil
}

// ipsecMatchDiscoveryRow decides whether a device row is THIS tunnel's
// object.
//
// EXACT DESCRIPTION plus the SELECTORS: the description is the owner tag the
// apply wrote, so it must match exactly; a selector the document carries must
// equal the value the apply used, so a row with someone else's subnets is not
// ours. A selector the document does NOT carry is reported as unverified
// rather than treated as a match — the operator sees it in the report instead
// of the server quietly assuming it.
func ipsecMatchDiscoveryRow(row map[string]any, desc string, match map[string]string) (bool, map[string]string, []string) {
	d, _ := row["description"].(string)
	if d != desc {
		return false, nil, nil
	}
	matched := map[string]string{"description": d}
	var unverified []string
	for field, want := range match {
		got, present := row[field]
		if !present {
			unverified = append(unverified, field)
			continue
		}
		s, ok := got.(string)
		if !ok {
			s = fmt.Sprint(got)
		}
		if s != want {
			return false, nil, nil
		}
		matched[field] = s
	}
	sort.Strings(unverified)
	return true, matched, unverified
}

// ipsecDiscoveryOutcome is what a discovery probe found.
type ipsecDiscoveryOutcome struct {
	// Captures are the discovered uuids, keyed by capture token.
	Captures map[string]string
	// Found are the objects the device reported as this tunnel's.
	Found []ipsecDiscoveredObject
	// Unresolved names the tokens the device was searched for and did NOT
	// report — the device does not hold those objects, so their absence IS
	// proven.
	Unresolved []string
	// Unsearched names the tokens whose search the device did not ANSWER (the
	// endpoint failed, or the result could not be parsed). Their absence is NOT
	// proven, so the end stays unproven and the removal refuses to call the
	// device clean.
	Unsearched []string
	// Duplicates names the tokens whose object the device holds MORE THAN
	// ONCE. The capture map holds one uuid per token, so the extra object
	// stays on the device — the end stays unproven and the operator sees it.
	Duplicates []string
}

// ipsecParseDiscovery turns a discovery probe's result into the objects the
// device holds for this tunnel.
//
// The steps are matched to the probe's documents by PATH — the probe asks for
// each distinct path ONCE, so the rules (which share a path) cost one GET.
// The report's step order follows the payload's, and a path that does not line
// up yields NO object (the parse fails safe).
func ipsecParseDiscovery(steps []ipsec.DiscoverStep, tunnelName string, result string) ipsecDiscoveryOutcome {
	out := ipsecDiscoveryOutcome{Captures: map[string]string{}}
	var rep struct {
		Steps []struct {
			Path   string `json:"path"`
			Status int    `json:"status"`
			Body   string `json:"body"`
			Note   string `json:"note"`
		} `json:"steps"`
		Error string `json:"error"`
	}
	parsed := json.Unmarshal([]byte(result), &rep) == nil
	bodyByPath := make(map[string]string, len(rep.Steps))
	answered := make(map[string]bool, len(rep.Steps))
	if parsed {
		for _, s := range rep.Steps {
			if s.Status < 200 || s.Status >= 300 {
				continue
			}
			answered[s.Path] = true
			if _, seen := bodyByPath[s.Path]; !seen {
				bodyByPath[s.Path] = s.Body
			}
		}
	}
	for _, step := range steps {
		body, ok := bodyByPath[step.Path]
		if !ok {
			// The device was not asked, or did not answer: the object's absence
			// is NOT proven.
			out.Unsearched = append(out.Unsearched, step.Token)
			continue
		}
		for _, row := range ipsecDiscoveryRows(body) {
			ok, fields, unverified := ipsecMatchDiscoveryRow(row, tunnelName, step.Match)
			if !ok {
				continue
			}
			uuid, _ := row["uuid"].(string)
			if !ipsecDiscoveryUUIDRe.MatchString(uuid) {
				continue // a malformed uuid can never address an object
			}
			// EVERY match is reported. The capture map holds one uuid per token,
			// so a second object of the same kind is reported as a duplicate:
			// the removal cannot address it, and it would otherwise be an
			// invisible leftover on the device.
			_, dup := out.Captures[step.Token]
			if !dup {
				out.Captures[step.Token] = uuid
			} else {
				out.Duplicates = append(out.Duplicates, step.Token)
			}
			out.Found = append(out.Found, ipsecDiscoveredObject{
				Token:       step.Token,
				ObjectType:  step.ObjectType,
				UUID:        uuid,
				Description: tunnelName,
				Matched:     fields,
				Unverified:  unverified,
				Duplicate:   dup,
			})
		}
	}
	// Every token the device did not report is UNRESOLVED. An unresolved token
	// is never invented: it means "the device does not hold it".
	for _, step := range steps {
		if _, ok := out.Captures[step.Token]; ok {
			continue
		}
		if answered[step.Path] {
			out.Unresolved = append(out.Unresolved, step.Token)
			continue
		}
	}
	return out
}

// ipsecMergeDiscovery merges a completed discovery probe's findings into the
// tunnel's deploy record.
//
// The captured uuids go into the END the discovery targeted — each end has its
// own capture map (the capture names are per end, so two OPNsense ends never
// collide). A uuid that is ALREADY captured is never overwritten: the apply's
// own record is the authoritative one.
//
// ONE guarded write. A concurrent poll that already merged wins benignly.
//
// m is the caller's snapshot of the row and is UPDATED on a successful write
// (m.DeployJSON becomes the record written), deliberately: the caller's next
// guarded write must be guarded on what is stored now. st is likewise
// replaced by the merged state.
func ipsecMergeDiscovery(db database.Store, m *models.IPSecTunnel, st *ipsec.DeployState, outcome ipsecDiscoveryOutcome, end int) error {
	// Merge onto the FRESHEST state: the reconciler may have banked the
	// apply's captures into the record since this snapshot was read, and the
	// merge must not overwrite them with a stale copy. The WHOLE state is
	// refreshed, not just the ends — the rollback record and the discovery
	// fields are written by other writers too.
	//
	// The write is guarded on the record it merged ONTO, and on success the
	// caller's snapshot (m.DeployJSON / m.DeployRev) is moved to what was
	// written: a caller
	// that goes on to write the record again in the same request (the bulk
	// rollback) must not then be refused for holding the pre-merge copy.
	// The status and last_error carried through come from the SAME fresh read
	// as the record: writing the caller's older last_error back onto a newer
	// record would undo another writer's.
	base, baseRev, baseStatus, baseLastErr := m.DeployJSON, m.DeployRev, m.Status, m.LastError
	fresh, ferr := db.GetIPSecTunnel(m.ID)
	if ferr == nil {
		if fst, perr := parseDeployState(fresh); perr == nil && fst != nil {
			*st = *fst
			base, baseRev, baseStatus, baseLastErr = fresh.DeployJSON, fresh.DeployRev, fresh.Status, fresh.LastError
		}
	}
	// adopt moves the caller's snapshot to what is stored now.
	adopt := func(deployJSON string, rev uint64) {
		m.DeployJSON, m.DeployRev, m.Status, m.LastError = deployJSON, rev, baseStatus, baseLastErr
	}
	changed := false
	for i := range st.Ends {
		if st.Ends[i].End != end {
			continue
		}
		// PER KEY: a re-search that finds MORE objects adds them. The map is
		// never wholesale-replaced, and a captured uuid is never overwritten —
		// so a second search can complete a first, partial one.
		for k, v := range outcome.Captures {
			if _, ok := st.Ends[i].CapturedUUIDs[k]; ok {
				continue
			}
			if st.Ends[i].CapturedUUIDs == nil {
				st.Ends[i].CapturedUUIDs = map[string]string{}
			}
			st.Ends[i].CapturedUUIDs[k] = v
			changed = true
		}
		// What the discovery PROVED about the device:
		//   - a search that did not answer leaves the absence UNPROVEN, and the
		//     end can be searched again;
		//   - a duplicate object cannot be addressed (the capture map holds one
		//     uuid per token), so a leftover remains and the device is not clean;
		//   - a complete discovery that found the objects proves them, and one
		//     that found NOTHING proves the device holds none of them.
		state := ipsec.DiscoveryStateFound
		switch {
		case len(outcome.Unsearched) > 0:
			state = ipsec.DiscoveryStatePartial
		case len(outcome.Captures) == 0:
			state = ipsec.DiscoveryStateClean
		}
		if st.Ends[i].DiscoveryState != state {
			st.Ends[i].DiscoveryState = state
			changed = true
		}
		if len(outcome.Unsearched) > 0 || len(outcome.Duplicates) > 0 {
			if !st.Ends[i].RollbackUnproven {
				st.Ends[i].RollbackUnproven = true
				changed = true
			}
			continue
		}
		// The marker may only be cleared when EVERY object the removal
		// addresses is accounted for — addressable (its uuid is known) or
		// proven absent (the complete discovery did not report it). Clearing it
		// on "the discovery found something" alone would strand an object the
		// search never covered.
		if st.Ends[i].RollbackUnproven && ipsecEndFullyAccounted(st.Ends[i], ipsecRemoveStepTokens(st.Ends[i])) {
			st.Ends[i].RollbackUnproven = false
			changed = true
		}
	}
	if !changed {
		// Nothing to save — but st is already the fresh state, so the caller's
		// snapshot must match it too, or its next guarded write is refused.
		adopt(base, baseRev)
		return nil
	}
	blob, err := json.Marshal(st)
	if err != nil {
		return err
	}
	// The status and last_error are carried through unchanged: the merge is
	// bookkeeping, not a saga transition.
	terr := db.TransitionIPSecDeployIfUnchanged(m.ID, []string{baseStatus}, baseRev, baseStatus, baseLastErr, string(blob), false, nil)
	if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
		// Lost the race: the merge is not stored. The next read merges it from
		// the fresh record (it is idempotent); a caller about to act on it is
		// told, rather than acting on an unsaved merge.
		return errIPSecMergeRaced
	}
	if terr == nil {
		// The guarded write moved the revision by exactly one.
		adopt(string(blob), baseRev+1)
	}
	return terr
}

// errIPSecMergeRaced reports a discovery merge that lost its write to another
// writer. It is not a failure: reading again merges it.
var errIPSecMergeRaced = errors.New("ipsec: the tunnel changed while the discovery result was being saved — read it again")

// ipsecDiscoveryReportFor renders the report for a tunnel's discovery probe.
//
// The probe's result is re-read on every call, so the report is always
// available — and the merge is idempotent, so a second call changes nothing.
func ipsecDiscoveryReportFor(db database.Store, m *models.IPSecTunnel, st *ipsec.DeployState, intent *ipsec.TunnelIntent) (ipsecDiscoveryReport, error) {
	// Found and Unresolved start as empty lists, not nil: a nil slice marshals
	// to JSON null, and the v2 Topology workspace reads `found.length` and
	// `unresolved.length` directly, so a "none", "failed" or clean report
	// crashed the page.
	rep := ipsecDiscoveryReport{
		TunnelID: m.ID, End: st.DiscoveryEnd, Status: "pending", Captures: map[string]string{},
		Found: []ipsecDiscoveredObject{}, Unresolved: []string{},
	}
	if st.DiscoveryCommandID == "" {
		rep.Status = "none"
		rep.Note = "no discovery probe has been run for this tunnel"
		return rep, nil
	}
	cmd, cerr := db.GetProbeCommandByCommandID(st.DiscoveryCommandID)
	if cerr != nil {
		return rep, cerr
	}
	if cmd == nil {
		rep.Status = "failed"
		rep.Note = "the discovery probe's result is gone — run the discovery again"
		return rep, nil
	}
	switch cmd.Status {
	case database.ProbeCommandStatusPending, database.ProbeCommandStatusDispatched:
		return rep, nil
	case database.ProbeCommandStatusFailed:
		rep.Status = "failed"
		rep.Note = "the discovery probe failed: " + firstNonEmpty(cmd.Result, "no detail")
		return rep, nil
	}
	steps, serr := ipsecDiscoverySteps(intent, st.DiscoveryEnd)
	if serr != nil {
		rep.Status = "failed"
		rep.Note = serr.Error()
		return rep, nil
	}
	outcome := ipsecParseDiscovery(steps, m.Name, cmd.Result)
	rep.Status = "complete"
	if outcome.Found != nil {
		rep.Found = outcome.Found
	}
	if outcome.Unresolved != nil {
		rep.Unresolved = outcome.Unresolved
	}
	rep.Unsearched = outcome.Unsearched
	rep.Duplicates = outcome.Duplicates
	rep.Captures = outcome.Captures
	if len(outcome.Found) == 0 {
		rep.Note = "the device reports no object of this tunnel's — it may already be clean"
	}
	if len(outcome.Unsearched) > 0 {
		rep.Note = "the device did not answer for: " + strings.Join(outcome.Unsearched, ", ") +
			" — those objects were NOT looked for, so their absence is not proven"
	}
	if len(outcome.Duplicates) > 0 {
		rep.Note = "the device holds more than one object for: " + strings.Join(outcome.Duplicates, ", ") +
			" — the removal addresses one of them, so the other stays on the device"
	}
	// Merge the discovered uuids into the record so the removal can use them.
	//
	// A merge that lost its write is tried once more: it re-reads the fresh
	// record, so the second attempt usually lands. If that loses too, the
	// report says so — the operator must not roll back on findings that were
	// not saved (the removal would have no uuids for them).
	err := ipsecMergeDiscovery(db, m, st, outcome, st.DiscoveryEnd)
	if errors.Is(err, errIPSecMergeRaced) {
		err = ipsecMergeDiscovery(db, m, st, outcome, st.DiscoveryEnd)
	}
	if errors.Is(err, errIPSecMergeRaced) {
		rep.MergeRaced = true
		rep.Note = strings.TrimSpace(rep.Note + " The findings could not be saved yet (the tunnel changed at the same moment) — read them again before rolling back.")
		return rep, nil
	}
	return rep, err
}

// DiscoverIPSecTunnel asks the DEVICE where this tunnel's objects are.
//
// The OPNsense removal deletes objects by their device-assigned UUID, and
// those UUIDs come from the apply's response. When the server has lost them
// (the apply command's result was pruned, or the apply never reported), the
// only way to clean the device is to ASK it.
//
// The probe is READ-ONLY: it changes nothing on the device. It only tells the
// server which UUIDs the objects have, so the removal can address them.
//
// Nothing is deleted here. The operator reads the report (GET) and then runs
// the rollback.
func (h *Handler) DiscoverIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	st, perr := parseDeployState(m)
	if perr != nil {
		httputil.InternalError(c, "Failed to read deploy state", perr)
		return
	}
	if st == nil || len(st.Ends) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("nothing to discover — no deploy record for this tunnel"))
		return
	}
	intent, ierr := database.IPSecModelToIntent(m)
	if ierr != nil {
		c.JSON(http.StatusBadRequest, response.Error("cannot discover — the tunnel intent is malformed: "+ierr.Error()))
		return
	}
	// The end to look up: the first deployable end that still has no captured
	// uuids and whose vendor can locate its objects on the device.
	target, terr := ipsecDiscoveryTarget(st)
	if terr != nil {
		c.JSON(http.StatusBadRequest, response.Error(terr.Error()))
		return
	}
	steps, serr := ipsecDiscoverySteps(intent, target)
	if serr != nil {
		c.JSON(http.StatusBadRequest, response.Error(serr.Error()))
		return
	}
	cmd, cerr := ipsecBuildDiscoveryCmd(db, m, intent, target, steps)
	if cerr != nil {
		c.JSON(http.StatusBadRequest, response.Error(cerr.Error()))
		return
	}
	// Record the probe on the deploy record and enqueue it in ONE guarded
	// write, so the poll can never see a command id whose row does not exist.
	st.DiscoveryCommandID = cmd.CommandID
	st.DiscoveryEnd = target
	blob, merr := json.Marshal(st)
	if merr != nil {
		httputil.InternalError(c, "Failed to encode deploy state", merr)
		return
	}
	werr := db.TransitionIPSecDeployIfUnchanged(id, []string{m.Status}, m.DeployRev, m.Status, m.LastError, string(blob), false, []*models.ProbeCommand{cmd})
	if werr != nil {
		if errors.Is(werr, database.ErrIPSecConcurrentDeploy) {
			c.JSON(http.StatusConflict, response.Error("the tunnel changed while the discovery was starting — refresh and retry"))
			return
		}
		httputil.InternalError(c, "Failed to start the discovery probe", werr)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"tunnel_id":  id,
		"status":     "discovering",
		"end":        target,
		"command_id": cmd.CommandID,
		"searching":  steps,
	}))
}

// GetIPSecDiscovery reports what the device holds for this tunnel.
//
// Nothing is deleted: the report is the operator's review of what the removal
// WOULD address, before they confirm it.
func (h *Handler) GetIPSecDiscovery(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	st, perr := parseDeployState(m)
	if perr != nil {
		httputil.InternalError(c, "Failed to read deploy state", perr)
		return
	}
	if st == nil {
		c.JSON(http.StatusNotFound, response.Error("no deploy record for this tunnel"))
		return
	}
	intent, ierr := database.IPSecModelToIntent(m)
	if ierr != nil {
		c.JSON(http.StatusBadRequest, response.Error("cannot report — the tunnel intent is malformed: "+ierr.Error()))
		return
	}
	rep, rerr := ipsecDiscoveryReportFor(db, m, st, intent)
	if rerr != nil {
		httputil.InternalError(c, "Failed to read the discovery result", rerr)
		return
	}
	c.JSON(http.StatusOK, response.Success(rep))
}

// ipsecDiscoveryTarget picks the end whose objects should be looked up on the
// device: the first deployable end that does not already KNOW its objects.
//
// "Knows" means either the apply's captured uuids are there, or a complete
// discovery proved the device holds none of them. An end whose last discovery
// was PARTIAL (some searches did not answer) does NOT know — it is searched
// again, so an object that could not be looked for can still be found later.
func ipsecDiscoveryTarget(st *ipsec.DeployState) (int, error) {
	for i := range st.Ends {
		e := st.Ends[i]
		if e.DiscoveryState == ipsec.DiscoveryStateClean {
			continue // the device provably holds none of this end's objects
		}
		if e.DiscoveryState != ipsec.DiscoveryStatePartial && len(e.CapturedUUIDs) > 0 {
			continue // already known
		}
		drv, ok := ipsec.Driver(e.Vendor)
		if !ok {
			continue
		}
		if _, ok := drv.(ipsec.Discoverer); !ok {
			continue
		}
		return e.End, nil
	}
	return 0, fmt.Errorf("every deployable end already knows its objects — there is nothing to discover")
}

// ipsecDiscoverySteps re-renders the discovery steps for one end. The render
// is deterministic (it reads the stored intent), so the probe's steps and the
// parse's steps always agree.
func ipsecDiscoverySteps(intent *ipsec.TunnelIntent, end int) ([]ipsec.DiscoverStep, error) {
	drv, ok := ipsec.Driver(intent.Ends[end].Vendor)
	if !ok {
		return nil, fmt.Errorf("no IPSec driver for vendor %q", intent.Ends[end].Vendor)
	}
	disc, ok := drv.(ipsec.Discoverer)
	if !ok {
		return nil, fmt.Errorf("vendor %q does not support discovery", intent.Ends[end].Vendor)
	}
	steps := disc.Discovery(ipsec.ViewFor(intent, end))
	if len(steps) == 0 {
		return nil, fmt.Errorf("vendor %q rendered no discovery steps", intent.Ends[end].Vendor)
	}
	return steps, nil
}

// ipsecBuildDiscoveryCmd builds the READ-ONLY discovery probe for one end.
//
// It rides the SAME collector mechanism as the SA-liveness probe (the
// ipsec_status command type): the server renders the GETs, the collector runs
// them and returns the raw documents, and the SERVER parses them. The
// collector stays a transport and learns no vendor knowledge — and NO
// collector release is needed, so the collectors the operator already runs
// understand these steps.
func ipsecBuildDiscoveryCmd(db database.Store, m *models.IPSecTunnel, intent *ipsec.TunnelIntent, end int, steps []ipsec.DiscoverStep) (*models.ProbeCommand, error) {
	dev, derr := db.GetDevice(intent.Ends[end].DeviceID)
	if derr != nil {
		return nil, fmt.Errorf("end %c device (id %d) not found", 'A'+end, intent.Ends[end].DeviceID)
	}
	if dev.ProbeID == nil || *dev.ProbeID == 0 {
		return nil, fmt.Errorf("end %c (%s): device has no collector assigned", 'A'+end, dev.Name)
	}
	port := dev.APIPort
	if port == 0 {
		port = 443
	}
	// One GET per DISTINCT path: the firewall rules share a search endpoint.
	seen := map[string]bool{}
	probeSteps := make([]ipsec.ProbeStep, 0, len(steps))
	for _, s := range steps {
		if seen[s.Path] {
			continue
		}
		seen[s.Path] = true
		probeSteps = append(probeSteps, ipsec.ProbeStep{Kind: ipsec.StepHTTPAPI, Method: http.MethodGet, Path: s.Path})
	}
	payload := ipsecStatusPayload{
		Vendor:      intent.Ends[end].Vendor,
		DeviceID:    dev.ID,
		TunnelName:  m.Name,
		BaseURL:     fmt.Sprintf("https://%s:%d", dev.IPAddress, port),
		APIToken:    dev.APIToken,
		InsecureTLS: dev.APIInsecureTLS,
		Steps:       probeSteps,
	}
	// api_token marshaled intentionally (gosec G117 CI-excluded).
	buf, merr := json.Marshal(payload)
	if merr != nil {
		return nil, merr
	}
	return &models.ProbeCommand{
		ProbeID:   *dev.ProbeID,
		DeviceID:  dev.ID,
		CommandID: uuid.NewString(),
		Type:      database.ProbeCommandTypeIPSecStatus,
		Payload:   string(buf),
	}, nil
}

// ipsecBuildStatusCmd builds the ipsec_status probe for one deployed end: the
// vendor driver's StatusProbe steps against the device's REST API. A build
// failure is NOT fatal to the deploy terminal — the caller falls back to a
// degraded-without-SA-check outcome.
func ipsecBuildStatusCmd(db database.Store, m *models.IPSecTunnel, intent *ipsec.TunnelIntent, e ipsec.DeployEndState) (*models.ProbeCommand, error) {
	dev, derr := db.GetDevice(e.DeviceID)
	if derr != nil {
		return nil, fmt.Errorf("end %c device (id %d) not found — cannot probe SA", 'A'+e.End, e.DeviceID)
	}
	if dev.ProbeID == nil || *dev.ProbeID == 0 {
		return nil, fmt.Errorf("end %c (%s): device has no collector assigned", 'A'+e.End, dev.Name)
	}
	drv, ok := ipsec.Driver(e.Vendor)
	if !ok {
		return nil, fmt.Errorf("end %c (%q): no IPSec driver", 'A'+e.End, e.Vendor)
	}
	steps := drv.StatusProbe(ipsec.ViewFor(intent, e.End))
	if len(steps) == 0 {
		return nil, fmt.Errorf("end %c (%s): driver ships no status probe", 'A'+e.End, e.Vendor)
	}
	port := dev.APIPort
	if port == 0 {
		port = 443
	}
	payload := ipsecStatusPayload{
		Vendor:      e.Vendor,
		DeviceID:    dev.ID,
		TunnelName:  m.Name,
		BaseURL:     fmt.Sprintf("https://%s:%d", dev.IPAddress, port),
		APIToken:    dev.APIToken,
		InsecureTLS: dev.APIInsecureTLS,
		Steps:       steps,
	}
	// api_token marshaled intentionally (gosec G117 CI-excluded).
	buf, merr := json.Marshal(payload)
	if merr != nil {
		return nil, merr
	}
	return &models.ProbeCommand{
		ProbeID:   *dev.ProbeID,
		DeviceID:  dev.ID,
		CommandID: uuid.NewString(),
		Type:      database.ProbeCommandTypeIPSecStatus,
		Payload:   string(buf),
	}, nil
}

// ipsecHasLiveCommand reports whether the tunnel's deploy record references any
// apply or rollback command that is still non-terminal (pending/dispatched) — the
// concurrency guard: deploy/rollback both refuse (409) while one is in flight.
func ipsecHasLiveCommand(db database.Store, st *ipsec.DeployState) (bool, error) {
	if st == nil {
		return false, nil
	}
	ids := make([]string, 0, len(st.Ends)+2)
	for _, e := range st.Ends {
		if e.CommandID != "" {
			ids = append(ids, e.CommandID)
		}
	}
	if st.Rollback != nil {
		// The per-end rollback record is authoritative; CommandIDs is the legacy
		// index-aligned form. Empty ids are skipped (an end with no command is
		// either skipped or failed — neither is "in flight").
		for i := range st.Rollback.Ends {
			if st.Rollback.Ends[i].CommandID != "" {
				ids = append(ids, st.Rollback.Ends[i].CommandID)
			}
		}
		for _, cid := range st.Rollback.CommandIDs {
			if cid != "" {
				ids = append(ids, cid)
			}
		}
	}
	for _, id := range ids {
		cmd, err := db.GetProbeCommandByCommandID(id)
		if err != nil {
			return false, err
		}
		if cmd != nil && !ipsecCommandTerminal(cmd.Status) {
			return true, nil
		}
	}
	return false, nil
}

func ipsecCommandTerminal(status string) bool {
	switch status {
	case database.ProbeCommandStatusSucceeded, database.ProbeCommandStatusFailed, database.ProbeCommandStatusExpired:
		return true
	}
	return false
}

// parseDeployState decodes a tunnel's DeployJSON (empty → nil, no error).
func parseDeployState(m *models.IPSecTunnel) (*ipsec.DeployState, error) {
	if strings.TrimSpace(m.DeployJSON) == "" {
		return nil, nil
	}
	var st ipsec.DeployState
	if err := json.Unmarshal([]byte(m.DeployJSON), &st); err != nil {
		return nil, err
	}
	return &st, nil
}

// parsePreflightState decodes a tunnel's PreflightJSON (empty → nil, no error).
func parsePreflightState(m *models.IPSecTunnel) (*ipsec.PreflightState, error) {
	if strings.TrimSpace(m.PreflightJSON) == "" {
		return nil, nil
	}
	var st ipsec.PreflightState
	if err := json.Unmarshal([]byte(m.PreflightJSON), &st); err != nil {
		return nil, err
	}
	return &st, nil
}

type ipsecDeployEnqueued struct {
	End       int    `json:"end"`
	DeviceID  uint   `json:"device_id"`
	Vendor    string `json:"vendor"`
	ProbeID   uint   `json:"probe_id"`
	CommandID string `json:"command_id"`
}

func (h *Handler) DeployIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		httputil.InternalError(c, "Failed to decode tunnel", err)
		return
	}
	if len(intent.Ends) != 2 {
		httputil.InternalError(c, "Malformed tunnel intent", fmt.Errorf("expected 2 ends, got %d", len(intent.Ends)))
		return
	}

	// (a) VALIDATE everything up front — nothing is enqueued until every check
	// passes, so a guard failure can't leave a half-deployed tunnel.
	caps, cerr := resolveCaps(intent)
	if cerr != nil {
		c.JSON(http.StatusBadRequest, response.Error(cerr.Error()))
		return
	}
	// Coerce IKE identity types to ones both ends render identically before the
	// deploy renders each end — this is what fixes a tunnel stored with keyid
	// (which OPNsense can't encode) on redeploy, with no manual field edit.
	ipsec.NormalizeIdentities(intent, caps)
	if findings := ipsec.Validate(intent, caps); ipsec.HasBlock(findings) {
		// The refusal carries the findings it was decided on. A client reading
		// GET /tunnels/:id instead sees them BEFORE the identity coercion above,
		// so it could name a finding this deploy fixes itself, or miss one the
		// coercion creates; only this list matches what was refused. Same element
		// shape as the preview's `validation`.
		c.JSON(http.StatusConflict, response.ErrorWithData(
			"tunnel has blocking validation findings — resolve them before deploying",
			gin.H{"validation": findings}))
		return
	}

	// Deploy is blocked while a deploy record exists (F4): a re-deploy would
	// overwrite deploy_json and, for OPNsense, destroy the captured-UUID map that
	// rollback needs → orphaned device objects. Roll back (which clears the record)
	// before re-deploying. This also subsumes the in-flight guard (deploying/
	// rolling_back always carry a record).
	if ipsecHasDeployRecord(m) {
		c.JSON(http.StatusConflict, response.Error(fmt.Sprintf("tunnel is %s with an active deploy record — roll back before re-deploying", m.Status)))
		return
	}

	deviceIDs := [2]uint{m.ADeviceID, m.BDeviceID}
	type prepared struct {
		cmd   *models.ProbeCommand
		state ipsec.DeployEndState
		probe uint
	}
	var preps []prepared
	// Lockout blockers from every end are collected and reported together, and
	// checked before (b), so a refused deploy enqueues nothing.
	var blockers []ipsecDeployBlocker
	now := time.Now()
	for i := range intent.Ends {
		vendor := intent.Ends[i].Vendor
		if !ipsecApplyRunnerSupported(vendor) {
			continue // no apply runner for this vendor (neither fortigate nor opnsense)
		}
		dev, derr := db.GetDevice(deviceIDs[i])
		if derr != nil {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c device (id %d) not found", 'A'+i, deviceIDs[i])))
			return
		}
		if dev.ProbeID == nil || *dev.ProbeID == 0 {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): device has no collector assigned", 'A'+i, dev.Name)))
			return
		}
		if dev.APIToken == "" {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): no API token set", 'A'+i, dev.Name)))
			return
		}
		drv, ok := ipsec.Driver(vendor)
		if !ok {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%q): no IPSec driver", 'A'+i, vendor)))
			return
		}
		view := ipsec.ViewFor(intent, i)
		// IKE-TCP lockout gate: a deploy whose phase1 would hand the API port to
		// IKE cuts the API off — and the rollback with it — the moment it is
		// written, and its verify still passes. Judged from this end's latest
		// preflight, against the CURRENT intent and device address; fails closed.
		if g, ok := drv.(ipsec.Guarder); ok {
			gr, _, gerr := preflightGuard(db, m, intent, i, dev, drv, g, now)
			if gerr != nil {
				httputil.InternalError(c, "Failed to read the preflight", gerr)
				return
			}
			for _, b := range gr.Blockers {
				blockers = append(blockers, ipsecDeployBlocker{End: i, DeviceID: dev.ID, DeviceName: dev.Name, Blocker: b})
			}
		}
		applyArt, rerr := drv.Render(view)
		if rerr != nil {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): render failed: %v", 'A'+i, vendor, rerr)))
			return
		}
		// Pre-dispatch conformance guard: refuse to send a render whose field VALUES
		// this vendor's device would reject (the fwm-t3 class). A non-conformant
		// render never reaches a device — the operator gets the offending fields up
		// front instead of a silent rollback.
		if findings := conformance.Validate(vendor, applyArt.Steps); len(findings) > 0 {
			msgs := make([]string, 0, len(findings))
			for _, f := range findings {
				msgs = append(msgs, f.String())
			}
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf(
				"end %c (%s): render failed conformance (%d issue(s)): %s",
				'A'+i, vendor, len(findings), strings.Join(msgs, "; "))))
			return
		}
		removeArt, rrerr := drv.RenderRemove(view)
		if rrerr != nil {
			c.JSON(http.StatusBadRequest, response.Error(fmt.Sprintf("end %c (%s): render-remove failed: %v", 'A'+i, vendor, rrerr)))
			return
		}
		port := ipsecAPIPort(dev)
		commandID := uuid.NewString() // pre-generated so it's recorded before enqueue (atomic persist)
		payload := ipsecApplyPayload{
			TunnelID:       m.ID,
			TunnelName:     intent.Name,
			End:            i,
			Vendor:         vendor,
			DeviceID:       dev.ID,
			BaseURL:        fmt.Sprintf("https://%s:%d", dev.IPAddress, port),
			Op:             "apply",
			OwnerTag:       intent.Name,
			APIToken:       dev.APIToken,
			InsecureTLS:    dev.APIInsecureTLS,
			Steps:          applyArt.Steps,
			Checksum:       applyArt.Checksum,
			CollisionSteps: drv.PreflightProbe(view),
		}
		if spec, ok := conformance.MarshalSpec(vendor); ok {
			payload.ValidationSpec = spec
		}
		// api_token marshaled intentionally (see payload doc; gosec G117 CI-excluded).
		buf, merr := json.Marshal(payload)
		if merr != nil {
			httputil.InternalError(c, "Failed to build apply payload", merr)
			return
		}
		preps = append(preps, prepared{
			cmd: &models.ProbeCommand{
				ProbeID:   *dev.ProbeID,
				DeviceID:  dev.ID,
				CommandID: commandID,
				Type:      database.ProbeCommandTypeIPSecApply,
				Payload:   string(buf),
			},
			state: ipsec.DeployEndState{
				End: i, DeviceID: dev.ID, Vendor: vendor, CommandID: commandID,
				RemoveSteps: removeArt.Steps, RemoveChecksum: removeArt.Checksum,
			},
			probe: *dev.ProbeID,
		})
	}
	if len(blockers) > 0 {
		c.JSON(http.StatusConflict, response.ErrorWithData(ipsecBlockedMessage(blockers), gin.H{"blockers": blockers}))
		return
	}
	if len(preps) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("no deployable end — the tunnel has no FortiGate or OPNsense end with an apply runner"))
		return
	}

	// (b) PERSIST the deploy record + ENQUEUE the commands atomically, guarded on
	// the current status (optimistic lock → 409 on a concurrent deploy).
	st := ipsec.DeployState{DeployedAt: time.Now().UTC().Format(time.RFC3339)}
	cmds := make([]*models.ProbeCommand, 0, len(preps))
	enqueued := make([]ipsecDeployEnqueued, 0, len(preps))
	for _, p := range preps {
		st.Ends = append(st.Ends, p.state)
		cmds = append(cmds, p.cmd)
	}
	blob, merr := json.Marshal(&st)
	if merr != nil {
		httputil.InternalError(c, "Failed to encode deploy state", merr)
		return
	}
	// fromStatuses excludes error (deploy is now blocked whenever a record exists —
	// F4 — so a re-deploy only ever starts from a clean draft/rolled_back).
	fromStatuses := []string{ipsecStatusDraft, ipsecStatusRolledBack}
	if terr := db.TransitionIPSecDeploy(id, fromStatuses, ipsecStatusDeploying, "", string(blob), false, cmds); terr != nil {
		if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
			c.JSON(http.StatusConflict, response.Error("tunnel is not in a deployable state (already deploying, deployed, or rolling back) — refresh and roll back first if needed"))
			return
		}
		httputil.InternalError(c, "Failed to start deploy", terr)
		return
	}
	for i, p := range preps {
		enqueued = append(enqueued, ipsecDeployEnqueued{
			End: p.state.End, DeviceID: p.state.DeviceID, Vendor: p.state.Vendor, ProbeID: p.probe, CommandID: cmds[i].CommandID,
		})
	}
	c.JSON(http.StatusOK, response.Success(gin.H{"tunnel_id": m.ID, "status": ipsecStatusDeploying, "commands": enqueued}))
}

// GetIPSecDeployResult polls the deploy (or rollback) in progress. The work —
// reading each end's command by the EXACT command IDs recorded in DeployJSON
// and driving the tunnel's terminal status — lives in advanceIPSecDeploy, so
// the background advancer (AdvanceIPSecDeploys) applies the SAME rules when
// nobody is polling. This handler only loads the row and sends the frame.
func (h *Handler) GetIPSecDeployResult(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	frame, _, aerr := advanceIPSecDeploy(db, m, advanceOpts{})
	if aerr != nil {
		msg := "Failed to advance the deploy"
		var ae *ipsecAdvanceError
		if errors.As(aerr, &ae) {
			msg = ae.msg
		}
		httputil.InternalError(c, msg, aerr)
		return
	}
	// Hand-cleanup CLI for an end whose rollback reached its API on no step.
	// Computed from the row as it stands AFTER the advance (which may have just
	// written rollback_failed); always a list.
	frame["manual_cleanup"] = []ipsecManualCleanup{}
	if s, _ := frame["status"].(string); s == ipsecStatusRollbackFailed {
		if cur, gerr := db.GetIPSecTunnel(id); gerr == nil {
			frame["manual_cleanup"] = ipsecManualCleanupFor(db, cur)
		}
	}
	c.JSON(http.StatusOK, response.Success(frame))
}

// advanceOpts tunes one advanceIPSecDeploy call.
type advanceOpts struct {
	// depth counts the re-reads after a lost race. The rebuild at depth 1
	// never writes from the classify switch, so the recursion ends there.
	// (The SA evaluation a rebuild may reach is a separate, fresh outcome on
	// a row that is still degraded; its write is guarded like any other.)
	depth int
}

// ipsecAutoRollbackMaxAge bounds the automatic (compensating) rollback.
//
// WHY: the deploy saga used to advance only while someone polled. A tunnel
// deployed and then left unwatched could sit at `deploying` for weeks — and
// it may be carrying traffic. A failure that is minutes old is the designed
// case for a compensating rollback (an apply command lives at most 15 min);
// a failure that is hours old was never reviewed, and removing config from
// two firewalls is then the operator's decision, not ours.
//
// It applies to the poll too, not only to the background advancer: a GET is
// not a decision. Opening "View progress" on an old failure must not be what
// removes the tunnel — the panel offers Rollback for that.
const ipsecAutoRollbackMaxAge = time.Hour

// ipsecPrunedApplyReason is the last_error of a deploy whose apply result is
// gone (terminal command rows are deleted after 30 days) before anything
// evaluated it, on an end whose device still exists.
const ipsecPrunedApplyReason = "an end's apply result is no longer available (command results are kept 30 days), so the deploy cannot be evaluated — the device may hold the tunnel; check it (Find on device), then Roll back or Reset"

// ipsecAdvanceError carries the operator-facing message the HTTP handler
// reports for a failed read, so the extraction keeps the messages the poll
// always sent.
type ipsecAdvanceError struct {
	msg string
	err error
}

func (e *ipsecAdvanceError) Error() string { return e.msg + ": " + e.err.Error() }
func (e *ipsecAdvanceError) Unwrap() error { return e.err }

func advErr(msg string, err error) error { return &ipsecAdvanceError{msg: msg, err: err} }

// ipsecDeployEndReport is one end of a deploy frame. Status is the apply
// command's status (or "none"/"missing"); Report is the collector's own
// ApplyReport, which carries no secrets and no request bodies.
type ipsecDeployEndReport struct {
	End       int                 `json:"end"`
	DeviceID  uint                `json:"device_id"`
	Status    string              `json:"status"`
	Report    json.RawMessage     `json:"report,omitempty"`
	RawResult string              `json:"raw_result,omitempty"`
	SA        *ipsec.TunnelStatus `json:"sa,omitempty"`
}

// ipsecRollbackEndReport is one end of a rollback: its remove command and
// what came of it. Status is the remove command's status, or "skipped" (the
// device is gone), "failed" (the remove could not be built — FailReason
// says why), "none" (no command was recorded) or "missing" (pruned).
type ipsecRollbackEndReport struct {
	End        int             `json:"end"`
	DeviceID   uint            `json:"device_id"`
	Status     string          `json:"status"`
	Report     json.RawMessage `json:"report,omitempty"`
	RawResult  string          `json:"raw_result,omitempty"`
	Skipped    bool            `json:"skipped"`
	SkipReason string          `json:"skip_reason,omitempty"`
	FailReason string          `json:"fail_reason,omitempty"`
}

// ipsecCommandReport fills a report from a command row: the structured
// result when it is JSON, the raw text otherwise.
func ipsecCommandReport(cmd *models.ProbeCommand) (json.RawMessage, string) {
	if json.Valid([]byte(cmd.Result)) {
		return json.RawMessage(cmd.Result), ""
	}
	return nil, cmd.Result
}

// ipsecReadApplyEnds reads each end's APPLY command, read-only.
//
// The rollback frames carry it so the operator still sees WHICH write failed
// after the deploy moved on to its automatic rollback — whoever made that
// transition (this poll or the background advancer). It never merges captured
// UUIDs: that is the classify loop's job.
func ipsecReadApplyEnds(db database.Store, st *ipsec.DeployState) ([]ipsecDeployEndReport, error) {
	out := make([]ipsecDeployEndReport, 0, len(st.Ends))
	for _, e := range st.Ends {
		er := ipsecDeployEndReport{End: e.End, DeviceID: e.DeviceID, Status: "none"}
		if e.CommandID != "" {
			cmd, err := db.GetProbeCommandByCommandID(e.CommandID)
			if err != nil {
				return nil, err
			}
			if cmd == nil {
				er.Status = "missing"
			} else {
				er.Status = cmd.Status
				er.Report, er.RawResult = ipsecCommandReport(cmd)
			}
		}
		out = append(out, er)
	}
	return out, nil
}

// ipsecReadRollbackEnds reads each end's REMOVE command, read-only.
//
// It follows the same per-end record ResolveIPSecRollback evaluates —
// including the legacy form that carries only index-aligned CommandIDs — so
// the cards and the terminal status can never disagree about an end.
func ipsecReadRollbackEnds(db database.Store, st *ipsec.DeployState) ([]ipsecRollbackEndReport, error) {
	out := make([]ipsecRollbackEndReport, 0, len(st.Ends))
	if st.Rollback == nil {
		return out, nil
	}
	for i, e := range st.Ends {
		rr := ipsecRollbackEndReport{End: e.End, DeviceID: e.DeviceID, Status: "none"}
		cid := ""
		if i < len(st.Rollback.Ends) {
			re := st.Rollback.Ends[i]
			cid = re.CommandID
			rr.Skipped, rr.SkipReason, rr.FailReason = re.Skipped, re.SkipReason, re.FailReason
		} else if i < len(st.Rollback.CommandIDs) {
			cid = st.Rollback.CommandIDs[i]
		}
		switch {
		case rr.Skipped:
			rr.Status = "skipped"
		case rr.FailReason != "" && cid == "":
			rr.Status = ipsecEndStatusFailed
		case cid == "":
			// ResolveIPSecRollback counts this end as a FAILURE; the card says
			// the same thing.
			rr.Status = ipsecEndStatusFailed
			rr.FailReason = fmt.Sprintf("end %c: a rollback command was not recorded — verify the device", 'A'+e.End)
		case cid != "":
			cmd, err := db.GetProbeCommandByCommandID(cid)
			if err != nil {
				return nil, err
			}
			if cmd == nil {
				rr.Status = "missing"
			} else {
				rr.Status = cmd.Status
				rr.Report, rr.RawResult = ipsecCommandReport(cmd)
			}
		}
		out = append(out, rr)
	}
	return out, nil
}

// ipsecEndStatusFailed is the rollback END status for a remove that could not
// be built or was never recorded (no command was ever sent). It is an end
// status, not a tunnel status.
const ipsecEndStatusFailed = "failed"

// The frame kinds GET …/deploy sends as `frame`, so a client never has to
// infer the kind from which keys happen to be present.
const (
	ipsecFrameClassify = "classify" // a deploy's per-end apply results
	ipsecFrameSA       = "sa"       // the SA-liveness evaluation of a degraded tunnel
	ipsecFrameRollback = "rollback" // a rollback in progress or kept after failing
	ipsecFrameCleared  = "cleared"  // no deploy record (after a clean rollback / reset)
)

// ipsecAttachRollbackContext puts the rollback on the frame whenever the
// record still holds one: the op, whether it was automatic, and each end's
// remove result.
//
// WHY every such frame, not just rolling_back: a rollback_failed record is
// kept, and once the background worker has written that terminal the next
// poll takes the classify path. Without this the panel would get the
// original apply reports instead of the remove results, and would have to
// guess whether the rollback was automatic.
func ipsecAttachRollbackContext(db database.Store, st *ipsec.DeployState, frame gin.H) error {
	if st == nil || st.Rollback == nil {
		return nil
	}
	rb, err := ipsecReadRollbackEnds(db, st)
	if err != nil {
		return err
	}
	frame["op"] = "rollback"
	frame["frame"] = ipsecFrameRollback
	frame["auto"] = st.Rollback.Auto
	frame["rollback_ends"] = rb
	// The collision is the EVIDENCE of why the deploy failed — kept, not
	// erased, and derived from the same apply reports on every frame of the
	// rollback (in flight or kept after failing), so the card cannot appear
	// and vanish between frames. A classify frame already parsed those reports
	// (its own conflict/collisions); only a frame without them reads them here.
	// (The client turns the "Rollback, then Deploy" advice into "the rollback
	// leaves these objects in place": the collector never removes an object it
	// did not create.)
	_, hasConflict := frame["conflict"]
	if st.Rollback.Auto || !hasConflict {
		ae, aerr := ipsecReadApplyEnds(db, st)
		if aerr != nil {
			return aerr
		}
		if st.Rollback.Auto {
			frame["apply_ends"] = ae
		}
		if !hasConflict {
			frame["conflict"], frame["collisions"] = ipsecApplyCollisions(ae)
		}
	}
	return nil
}

// ipsecApplyCollisions collects the collision evidence from apply reports.
func ipsecApplyCollisions(ends []ipsecDeployEndReport) (bool, []string) {
	found, list := false, []string{}
	for _, e := range ends {
		// Same rule as the classify loop: only a SUCCEEDED command's report is
		// a verdict (a failed command's result is not read for collisions).
		var rv ipsecApplyReportView
		if e.Status != database.ProbeCommandStatusSucceeded || len(e.Report) == 0 || json.Unmarshal(e.Report, &rv) != nil || !rv.Conflict {
			continue
		}
		found = true
		list = append(list, rv.Collisions...)
	}
	return found, list
}

// ipsecDeployAge returns how old the deploy record is. ok is false when the
// record carries no readable deploy time — the age guard then treats it as
// old: it exists to withhold an automatic rollback, so an unknown age must
// not license one.
func ipsecDeployAge(st *ipsec.DeployState) (age time.Duration, ok bool) {
	t, err := time.Parse(time.RFC3339, strings.TrimSpace(st.DeployedAt))
	if err != nil {
		return 0, false
	}
	return time.Since(t), true
}

// ipsecWithheldRollbackReason explains a withheld automatic rollback.
func ipsecWithheldRollbackReason(st *ipsec.DeployState, failMsg string) string {
	when := "the deploy record carries no deploy time"
	if age, ok := ipsecDeployAge(st); ok {
		when = "the deploy started " + age.Round(time.Minute).String() + " ago"
	}
	return "a deploy end failed and nobody reviewed it in time (" + when + ") — automatic rollback withheld; review, then Roll back or Reset (" + firstNonEmpty(failMsg, "deploy failed") + ")"
}

// ipsecTransition performs one guarded deploy write, guarded on the status AND
// on the deploy record's revision this evaluation read (prevRev): a writer that kept the
// status but changed the record (banking, discovery, a recheck) must not be
// overwritten by a transition computed from the record before it. A lost race
// (ErrIPSecConcurrentDeploy — another writer moved the row first) is reported
// as transitioned=false with no error; any other failure is returned.
func ipsecTransition(db database.Store, id uint, from []string, prevRev uint64, to, lastErr, blob string, setDeployedAt bool, cmds []*models.ProbeCommand) (bool, error) {
	terr := db.TransitionIPSecDeployIfUnchanged(id, from, prevRev, to, lastErr, blob, setDeployedAt, cmds)
	if terr == nil {
		return true, nil
	}
	if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
		return false, nil
	}
	return false, terr
}

// ipsecRebuildAfterLostRace re-reads a tunnel whose guarded write lost, and
// builds the frame from the STORED row. The frame must describe what is
// stored, never what this caller computed: the two writers can reach
// different outcomes (the unattended age guard), and a loser's degraded frame
// would otherwise advertise SA probes whose transaction rolled back.
func ipsecRebuildAfterLostRace(db database.Store, id uint, opts advanceOpts) (gin.H, bool, error) {
	fresh, err := db.GetIPSecTunnel(id)
	if err != nil {
		return nil, false, advErr("Failed to re-read the tunnel", err)
	}
	if opts.depth > 0 {
		// Lost twice in a row: report the stored row as it stands. While a
		// record exists this is NOT a cleared frame, and a degraded row with
		// SA probes recorded must keep the panel polling (sa_pending) rather
		// than read as a settled "inconclusive".
		frame := gin.H{"tunnel_id": fresh.ID, "status": fresh.Status, "ends": []ipsecDeployEndReport{}, "note": fresh.LastError, "frame": ipsecFrameCleared}
		if fst, perr := parseDeployState(fresh); perr == nil && fst != nil && len(fst.Ends) > 0 {
			// No conflict/collisions: this frame read no apply report, and a
			// client keeps the evidence it already has when the keys are absent.
			frame["frame"] = ipsecFrameClassify
			frame["sa_pending"] = fresh.Status == ipsecStatusDegraded && ipsecHasStatusChecks(fst)
		}
		return frame, false, nil
	}
	frame, _, ferr := advanceIPSecDeploy(db, fresh, advanceOpts{depth: opts.depth + 1})
	return frame, false, ferr
}

// advanceIPSecDeploy evaluates one tunnel's deploy (or rollback) and drives
// it towards its terminal status. It reads each end's command by the EXACT
// command IDs recorded in DeployJSON (tunnel-scoped, so two tunnels on one
// device never cross-contaminate).
//
// It is called by the deploy poll and by the background advancer. Every
// transition is ONE guarded write (F2), so the two can race harmlessly:
// exactly one wins, and the loser rebuilds its frame from the stored row.
//
// transitioned is true only when THIS call's write moved the row.
//
// A pruned/missing apply command on a still-`deploying` tunnel moves it to
// error with the record kept. It never starts an automatic rollback: the
// outcome cannot be proven, and the tunnel may be carrying traffic.
func advanceIPSecDeploy(db database.Store, m *models.IPSecTunnel, opts advanceOpts) (gin.H, bool, error) {
	id := m.ID
	st, perr := parseDeployState(m)
	if perr != nil {
		return nil, false, advErr("Failed to read deploy state", perr)
	}

	if m.Status == ipsecStatusRollingBack && st != nil && st.Rollback != nil {
		// The terminal evaluation lives in the DATABASE layer so the poll, the
		// bulk orphaned-rollback endpoint and the background reconciler all apply
		// the SAME rules: a SKIPPED end (its device was retired or purged, so
		// there is nothing to clean) counts as done, not as a failure — while an
		// end marked RollbackUnproven still forces rollback_failed even on a
		// clean-looking report (a skipped OPNsense remove proves nothing).
		//
		// ResolveIPSecRollback performs EXACTLY ONE guarded write when it reaches
		// a terminal — the F2 invariant (no chained status/deploy_json setter).
		rstatus, reason, _, rerr := db.ResolveIPSecRollback(id)
		if rerr != nil {
			return nil, false, advErr("Failed to resolve rollback", rerr)
		}
		frame := gin.H{"tunnel_id": m.ID, "status": rstatus, "note": reason}
		// The remove results are read AFTER the resolve: a command that finished
		// between the two reads must not leave a terminal frame with a pending
		// card. `st` was parsed before the resolve cleared the record, so the
		// command ids are still known.
		if aerr := ipsecAttachRollbackContext(db, st, frame); aerr != nil {
			return nil, false, advErr("Failed to read command", aerr)
		}
		// The rollback reconciler owns (and logs) this transition.
		return frame, false, nil
	}

	// SA-liveness evaluation (C2b-2b): a deployed, object-verified tunnel sits at
	// degraded while its per-end ipsec_status probes are in flight; once they
	// all resolve, drive it to up (all ends' IKE+Child up) or down (any end
	// definitively not up). Inconclusive NEVER transitions — a guessed up/down
	// is worse than an honest degraded.
	if m.Status == ipsecStatusDegraded && st != nil && ipsecHasStatusChecks(st) {
		return advanceIPSecStatusChecks(db, m, st, opts)
	}

	if st == nil || len(st.Ends) == 0 {
		// Reopen / fresh-load after a terminal transition: the deploy record was
		// cleared, so there are no ends — surface the persisted last_error as the
		// reason so the banner isn't blank.
		return gin.H{"tunnel_id": m.ID, "status": m.Status, "ends": []ipsecDeployEndReport{}, "note": m.LastError, "frame": ipsecFrameCleared}, false, nil
	}

	out := make([]ipsecDeployEndReport, 0, 2)
	status := m.Status
	note := ""

	// Classify each end from the COLLECTOR REPORT (a collision-abort or mid-write
	// failure is a *succeeded command* carrying aborted/conflict — command status
	// alone is not enough). Merge CapturedUUIDs from EVERY parseable report — a
	// FAILED end's partial captures are exactly what a compensating rollback needs.
	pending, anyGood, anyBad, allAbortedPreWrite, anyMissing := false, false, false, true, false
	failMsg := ""
	collisions := []string{}
	anyConflict := false
	unknown := make([]bool, len(st.Ends)) // outcome not provable (missing/expired/failed-cmd/unparseable)
	for i := range st.Ends {
		e := &st.Ends[i] // pointer: merge captured UUIDs into st for persistence
		er := ipsecDeployEndReport{End: e.End, DeviceID: e.DeviceID, Status: "none"}
		cmd, cerr := db.GetProbeCommandByCommandID(e.CommandID)
		if cerr != nil {
			return nil, false, advErr("Failed to read command", cerr)
		}
		if cmd == nil { // pruned/missing → unknown (may have written)
			er.Status = "missing"
			anyBad, allAbortedPreWrite, unknown[i] = true, false, true
			// A device purge deletes the device's command rows too. Its end has
			// nothing left to remove (the rollback planner skips it), so it is
			// not lost EVIDENCE: the compensating rollback can still clean the
			// live end, as it always has. Only an end whose device still exists
			// — or could not be read — makes the outcome unprovable.
			// One light query (no associations, no secret decryption): an
			// absent row is a purged device; a read error stays conservative.
			if states, derr := db.GetDeviceLifecycleStates([]uint{e.DeviceID}); derr != nil {
				anyMissing = true
			} else if _, exists := states[e.DeviceID]; exists {
				anyMissing = true
			}
			out = append(out, er)
			continue
		}
		er.Status = cmd.Status
		er.Report, er.RawResult = ipsecCommandReport(cmd)
		switch cmd.Status {
		case database.ProbeCommandStatusPending, database.ProbeCommandStatusDispatched:
			pending, allAbortedPreWrite = true, false
		case database.ProbeCommandStatusExpired:
			anyBad, allAbortedPreWrite, unknown[i] = true, false, true
		case database.ProbeCommandStatusFailed:
			anyBad, allAbortedPreWrite, unknown[i] = true, false, true
			failMsg = firstNonEmpty(failMsg, cmd.Result, "apply command failed")
			// AUDIT IP4: a Failed apply may still have created device objects
			// before it failed. Best-effort parse the result and merge any
			// captured UUIDs so auto-rollback can delete them — otherwise they
			// leak as orphans and the end is forced to RollbackUnproven.
			var frv ipsecApplyReportView
			if json.Unmarshal([]byte(cmd.Result), &frv) == nil && len(frv.CapturedUUIDs) > 0 {
				if e.CapturedUUIDs == nil {
					e.CapturedUUIDs = map[string]string{}
				}
				for k, v := range frv.CapturedUUIDs {
					e.CapturedUUIDs[k] = v
				}
			}
		case database.ProbeCommandStatusSucceeded:
			var rv ipsecApplyReportView
			if json.Unmarshal([]byte(cmd.Result), &rv) != nil {
				anyBad, allAbortedPreWrite, unknown[i] = true, false, true
				failMsg = firstNonEmpty(failMsg, "apply report unparseable")
				break
			}
			if len(rv.CapturedUUIDs) > 0 {
				if e.CapturedUUIDs == nil {
					e.CapturedUUIDs = map[string]string{}
				}
				for k, v := range rv.CapturedUUIDs {
					e.CapturedUUIDs[k] = v
				}
			}
			if rv.Conflict {
				anyConflict = true
				collisions = append(collisions, rv.Collisions...)
			}
			if rv.Applied && rv.Verified && !rv.Aborted && !rv.Conflict {
				anyGood, allAbortedPreWrite = true, false
			} else {
				anyBad = true
				failMsg = firstNonEmpty(failMsg, applyFailReason(rv), "apply did not complete")
				// applied-but-unverified / partial write ⇒ something was written.
				// A COLLISION is a pre-write abort too: the collector checks for
				// existing objects before its first write, and the server owns
				// that rule rather than trusting the report's aborted flag —
				// otherwise a collision would roll back, and the removal would
				// be aimed at objects that were there before the deploy.
				if !rv.Aborted && !rv.Conflict {
					allAbortedPreWrite = false
				}
			}
		}
		out = append(out, er)
	}

	// Only transition a non-terminal tunnel; never regress an already-terminal one.
	// Exactly ONE guarded write per outcome (F2). A rebuild after a lost race
	// (depth > 0) never writes from here: it only reports the stored row.
	transitioned := false
	if m.Status == ipsecStatusDeploying && opts.depth == 0 {
		from := []string{ipsecStatusDeploying}
		var won bool
		var werr error
		switch {
		case pending:
			// still deploying — no change. Checked BEFORE the missing rule: a
			// live command on the other end must not be abandoned in `error`.
		case anyMissing:
			// An apply result was pruned before anything evaluated it. The end
			// may well have written — the tunnel may be up and carrying traffic —
			// but nothing can prove it, so nothing is removed: the record is kept
			// and the operator decides (Find on device, then Roll back or Reset).
			status, note = ipsecStatusError, ipsecPrunedApplyReason
			blob, _ := json.Marshal(st)
			won, werr = ipsecTransition(db, id, from, m.DeployRev, status, note, string(blob), false, nil)
		case !anyBad && anyGood:
			// every deployable end applied + object-verified → SA-liveness
			// verification (C2b-2b): enqueue a read-only ipsec_status probe per
			// end IN THE SAME guarded write and keep polling degraded until they
			// resolve to up / down / inconclusive. A probe-build failure is not
			// fatal: that end gets no StatusCommandID and the degraded-eval
			// branch treats it as inconclusive, never a guessed transition.
			status = ipsecStatusDegraded
			note = "both ends deployed and object-verified; verifying SA liveness…"
			intent, ierr := database.IPSecModelToIntent(m)
			var sCmds []*models.ProbeCommand
			if ierr != nil {
				note = "both ends deployed and object-verified; SA liveness check unavailable (malformed intent)"
				log.Printf("ipsec-deploy: tunnel %d: cannot decode intent for SA probes: %v", id, ierr)
			} else {
				for i := range st.Ends {
					cmd, berr := ipsecBuildStatusCmd(db, m, intent, st.Ends[i])
					if berr != nil {
						note = "both ends deployed and object-verified; SA liveness check partially unavailable"
						log.Printf("ipsec-deploy: tunnel %d: SA probe build failed: %v", id, berr)
						continue
					}
					st.Ends[i].StatusCommandID = cmd.CommandID
					sCmds = append(sCmds, cmd)
				}
			}
			blob, _ := json.Marshal(st)
			won, werr = ipsecTransition(db, id, from, m.DeployRev, status, "", string(blob), true, sCmds)
		case allAbortedPreWrite:
			// nothing was written on any end → keep the record; NO auto-rollback
			// (there is nothing to reverse). Escape = operator rollback (clears it).
			status = ipsecStatusError
			note = firstNonEmpty(failMsg, "deploy aborted before any write")
			blob, _ := json.Marshal(st)
			won, werr = ipsecTransition(db, id, from, m.DeployRev, status, note, string(blob), false, nil)
		case func() bool { age, ok := ipsecDeployAge(st); return !ok || age > ipsecAutoRollbackMaxAge }():
			// A deploy end failed long ago and nobody reviewed it. Removing
			// config from two firewalls is then not ours to do — whoever is
			// asking (the background advancer or a poll): the record is kept
			// and the operator decides.
			status = ipsecStatusError
			note = ipsecWithheldRollbackReason(st, failMsg)
			blob, _ := json.Marshal(st)
			won, werr = ipsecTransition(db, id, from, m.DeployRev, status, note, string(blob), false, nil)
		default:
			// partial / some end wrote but not all-good → AUTO-ROLLBACK (compensate).
			// Mark unproven ends FIRST, to completion — the marker loop must not be
			// cut short by a build failure below, or a later unknown OPNsense end
			// would be left unmarked and a subsequent manual rollback would clear the
			// record over possible orphans. Only OPNsense removes rely on captured
			// UUIDs: an unknown-outcome OPNsense end with no captured UUIDs skips
			// every delete and reports a false-clean. FortiGate's remove is
			// self-proving (GET-before-DELETE by deterministic mkey), so an unknown
			// FortiGate end is NOT unproven.
			for i := range st.Ends {
				if unknown[i] && st.Ends[i].Vendor == "opnsense" && len(st.Ends[i].CapturedUUIDs) == 0 {
					st.Ends[i].RollbackUnproven = true
				}
			}
			// PER-END classification (same rules as the manual path): an end whose
			// device is gone is SKIPPED, not a reason to abort the whole
			// compensating rollback — the live end still has to be cleaned.
			rbEnds, rbCmds, rbFails := ipsecPlanRollbackEnds(db, m, st)
			rbIDs := make([]string, 0, len(rbEnds))
			for _, e := range rbEnds {
				rbIDs = append(rbIDs, e.CommandID) // index-aligned with st.Ends
			}
			if len(rbCmds) == 0 && len(rbFails) > 0 {
				status = ipsecStatusError
				note = "deploy failed and the automatic rollback could not be built (" + strings.Join(rbFails, "; ") + ") — roll back manually"
				blob, _ := json.Marshal(st)
				won, werr = ipsecTransition(db, id, from, m.DeployRev, status, note, string(blob), false, nil)
			} else {
				st.Rollback = &ipsec.RollbackState{CommandIDs: rbIDs, StartedAt: time.Now().UTC().Format(time.RFC3339), Auto: true, Ends: rbEnds}
				status = ipsecStatusRollingBack
				note = "automatic rollback: a deploy end failed — reversing the tunnel"
				blob, _ := json.Marshal(st)
				won, werr = ipsecTransition(db, id, from, m.DeployRev, status, firstNonEmpty(failMsg, "deploy failed"), string(blob), false, rbCmds)
				if won && len(rbCmds) == 0 {
					// Every end was skipped — there is nothing to clean anywhere.
					// Resolve it now instead of waiting for the next poll.
					if rstatus, rreason, _, rerr := db.ResolveIPSecRollback(id); rerr == nil {
						status, note = rstatus, rreason
					}
				}
			}
		}
		if werr != nil {
			return nil, false, advErr("Failed to record the deploy outcome", werr)
		}
		if !pending && !won {
			// Another writer (the UI poll or the background advancer) moved the
			// row first. Describe what is STORED, not what this call computed.
			return ipsecRebuildAfterLostRace(db, id, opts)
		}
		transitioned = won
	}

	// A terminal keeps its reason in last_error; surface it on re-polls (the
	// classify path only sets note on live transitions). When the background
	// advancer or reconciler wrote the terminal before this poll ran, last_error
	// is the ONLY place the reason exists.
	if note == "" && (status == ipsecStatusDown || status == ipsecStatusError || status == ipsecStatusRollbackFailed) {
		note = m.LastError
	}

	// A settled up/down frame shows the per-end SA it was decided from. When
	// the background advancer made that transition, this is the only frame
	// the panel sees, and it would otherwise carry no SA at all.
	if (status == ipsecStatusUp || status == ipsecStatusDown) && ipsecHasStatusChecks(st) {
		ev, eerr := ipsecEvalSA(db, m, st)
		if eerr != nil {
			return nil, false, advErr("Failed to read command", eerr)
		}
		for i := range out {
			if i < len(ev.ends) {
				out[i].SA = ev.ends[i].SA
			}
		}
	}

	// On the deploying→degraded transition frame the SA probes were JUST
	// enqueued — flag them in flight so the deploy modal keeps polling for the
	// up/down resolution instead of stopping at the bare degraded frame.
	saPending := status == ipsecStatusDegraded && ipsecHasStatusChecks(st)

	frame := gin.H{
		"tunnel_id": m.ID, "status": status, "note": note, "ends": out,
		"conflict": anyConflict, "collisions": collisions, "sa_pending": saPending,
		"frame": ipsecFrameClassify,
	}
	if aerr := ipsecAttachRollbackContext(db, st, frame); aerr != nil {
		return nil, false, advErr("Failed to read command", aerr)
	}
	return frame, transitioned, nil
}

// ipsecHasStatusChecks reports whether any deployed end carries an SA-liveness
// probe to evaluate (C2b-2b).
func ipsecHasStatusChecks(st *ipsec.DeployState) bool {
	if st == nil {
		return false
	}
	for i := range st.Ends {
		if st.Ends[i].StatusCommandID != "" {
			return true
		}
	}
	return false
}

// ipsecSAEndView is one end of an SA-liveness evaluation: the probe's command
// status and, once parsed, the SA state.
type ipsecSAEndView struct {
	End      int                 `json:"end"`
	DeviceID uint                `json:"device_id"`
	Status   string              `json:"status"`
	SA       *ipsec.TunnelStatus `json:"sa,omitempty"`
}

// ipsecSAEval is the read-only outcome of a tunnel's SA probes.
type ipsecSAEval struct {
	ends                    []ipsecSAEndView
	pending, allUp, anyDown bool
	downReasons, incReasons []string
}

// ipsecEvalSA reads and parses each end's SA-liveness probe. It writes
// nothing: the degraded evaluation decides the transition from it, and a
// settled up/down frame shows the same per-end SA it was decided from.
func ipsecEvalSA(db database.Store, m *models.IPSecTunnel, st *ipsec.DeployState) (ipsecSAEval, error) {
	out := make([]ipsecSAEndView, 0, len(st.Ends))
	pending := false
	allUp, anyDown := true, false
	var downReasons, incReasons []string

	var intent *ipsec.TunnelIntent
	var ierr error
	intentDecoded := false

	for i := range st.Ends {
		e := &st.Ends[i]
		sv := ipsecSAEndView{End: e.End, DeviceID: e.DeviceID, Status: "none"}
		lbl := fmt.Sprintf("end %c", 'A'+e.End)
		inconclusive := func(reason string) {
			allUp = false
			incReasons = append(incReasons, lbl+": "+reason)
		}
		if e.StatusCommandID == "" {
			inconclusive("no SA probe was enqueued")
			out = append(out, sv)
			continue
		}
		cmd, cerr := db.GetProbeCommandByCommandID(e.StatusCommandID)
		if cerr != nil {
			return ipsecSAEval{}, cerr
		}
		if cmd == nil {
			inconclusive("SA probe result was lost")
			out = append(out, sv)
			continue
		}
		sv.Status = cmd.Status
		switch cmd.Status {
		case database.ProbeCommandStatusPending, database.ProbeCommandStatusDispatched:
			pending = true
		case database.ProbeCommandStatusSucceeded:
			var rv ipsecStatusReportView
			switch {
			case json.Unmarshal([]byte(cmd.Result), &rv) != nil:
				inconclusive("SA probe report unparseable")
			case rv.Error != "":
				inconclusive(rv.Error)
			case len(rv.Steps) == 0 || rv.Steps[0].Body == "":
				inconclusive("SA probe returned no device document")
			case rv.Steps[0].Status < 200 || rv.Steps[0].Status >= 300:
				inconclusive(fmt.Sprintf("SA probe got HTTP %d", rv.Steps[0].Status))
			default:
				if !intentDecoded {
					intent, ierr = database.IPSecModelToIntent(m)
					intentDecoded = true
				}
				drv, dok := ipsec.Driver(e.Vendor)
				switch {
				case ierr != nil:
					inconclusive("malformed intent")
				case !dok:
					inconclusive("no IPSec driver for " + e.Vendor)
				default:
					// Drivers emit exactly one probe step today; the definitive
					// document is steps[0] (FG monitor/vpn/ipsec, OPN
					// sessions/searchPhase1).
					ts, perr := drv.ParseStatus(rv.Steps[0].Body, ipsec.ViewFor(intent, e.End))
					switch {
					case perr != nil:
						inconclusive(perr.Error())
					default:
						sv.SA = &ts
						rs := fmt.Sprintf("%s ike=%s child=%s", lbl, ts.IKE, ts.Child)
						if ts.RawError != "" {
							rs += " (" + ts.RawError + ")"
						}
						switch {
						case ts.IKE == ipsec.SAUp && ts.Child == ipsec.SAUp:
							// end fully up
						case ts.IKE == ipsec.SADown || ts.Child == ipsec.SADown:
							anyDown, allUp = true, false
							downReasons = append(downReasons, rs)
						default:
							allUp = false
							incReasons = append(incReasons, rs)
						}
					}
				}
			}
		default: // failed / expired — incl. an old collector's "unknown command type"
			allUp = false
			msg := lbl + ": SA probe " + cmd.Status
			if cmd.Result != "" {
				msg += " — " + cmd.Result
			}
			incReasons = append(incReasons, msg)
		}
		out = append(out, sv)
	}

	return ipsecSAEval{ends: out, pending: pending, allUp: allUp, anyDown: anyDown, downReasons: downReasons, incReasons: incReasons}, nil
}

// advanceIPSecStatusChecks drives a degraded tunnel to up / down / (stays)
// degraded from its per-end ipsec_status probes (C2b-2b). While any probe is
// still in flight it answers sa_pending so the deploy modal keeps polling. The
// RAW device document is parsed by the vendor driver's ParseStatus (server-side,
// tunnel-aware). Transition rules: EVERY end's IKE+Child up ⇒ up; ANY end
// definitively down ⇒ down; anything else (probe failed/lost/unparseable,
// collector too old to know ipsec_status, parser inconclusive) ⇒ STAY degraded —
// a guessed up/down is worse than an honest degraded. All transitions are ONE
// guarded write (F2); a lost race rebuilds the frame from the stored row.
func advanceIPSecStatusChecks(db database.Store, m *models.IPSecTunnel, st *ipsec.DeployState, opts advanceOpts) (gin.H, bool, error) {
	id := m.ID
	ev, eerr := ipsecEvalSA(db, m, st)
	if eerr != nil {
		return nil, false, advErr("Failed to read command", eerr)
	}
	out, pending, allUp, anyDown := ev.ends, ev.pending, ev.allUp, ev.anyDown
	downReasons, incReasons := ev.downReasons, ev.incReasons

	if pending {
		return gin.H{
			"tunnel_id": id, "status": m.Status, "sa_pending": true,
			"note": "deployed and object-verified — verifying SA liveness…", "ends": out,
			"frame": ipsecFrameSA,
		}, false, nil
	}

	status := m.Status
	note := ""
	won := false
	var werr error
	attempted := false
	switch {
	case allUp && len(st.Ends) > 0:
		status = ipsecStatusUp
		note = "both ends deployed, object-verified, and SA up"
		blob, _ := json.Marshal(st)
		attempted = true
		won, werr = ipsecTransition(db, id, []string{ipsecStatusDegraded}, m.DeployRev, status, "", string(blob), false, nil)
	case anyDown:
		status = ipsecStatusDown
		note = "SA did not come up — " + strings.Join(append(downReasons, incReasons...), "; ")
		blob, _ := json.Marshal(st)
		attempted = true
		won, werr = ipsecTransition(db, id, []string{ipsecStatusDegraded}, m.DeployRev, status, note, string(blob), false, nil)
	default:
		note = "SA liveness inconclusive — " + strings.Join(incReasons, "; ")
	}
	if werr != nil {
		return nil, false, advErr("Failed to record the SA outcome", werr)
	}
	if attempted && !won {
		return ipsecRebuildAfterLostRace(db, id, opts)
	}
	return gin.H{
		"tunnel_id": id, "status": status, "note": note, "ends": out, "sa_pending": false,
		"frame": ipsecFrameSA,
	}, won, nil
}

// ipsecApplyReportView is the minimal shape of the collector's ApplyReport the
// server needs to decide per-end success. It carries no secrets.
type ipsecApplyReportView struct {
	Applied       bool                 `json:"applied"`
	Verified      bool                 `json:"verified"`
	Aborted       bool                 `json:"aborted"`
	Conflict      bool                 `json:"conflict"`
	Collisions    []string             `json:"collisions"`
	Error         string               `json:"error"`
	CapturedUUIDs map[string]string    `json:"captured_uuids"`
	Steps         []ipsecApplyStepView `json:"steps"`
}

type ipsecApplyStepView struct {
	Op   string `json:"op"`
	Path string `json:"path"`
	Note string `json:"note"`
	OK   bool   `json:"ok"`
}

// applyFailReason builds the deploy-failure reason from a report: the top-level
// error plus the FIRST failing step's endpoint (e.g. addGateway), so the
// persisted last_error names WHICH write the device rejected instead of only a
// generic message. Older collectors that omit `steps` degrade to just the error.
func applyFailReason(rv ipsecApplyReportView) string {
	var step string
	for _, s := range rv.Steps {
		if !s.OK {
			step = strings.TrimSpace(s.Op + " " + s.Path)
			if s.Note != "" {
				step = strings.TrimSpace(step + " — " + s.Note)
			}
			break
		}
	}
	switch {
	case rv.Error != "" && step != "":
		return rv.Error + " [" + step + "]"
	case step != "":
		return step
	default:
		return rv.Error
	}
}

// RollbackIPSecTunnel reverses a deploy from the stored per-end remove-steps
// snapshot (NOT a re-render — so a later intent edit can't change what gets
// removed). It enqueues remove_ipsec per DEPLOYABLE end and moves the tunnel to
// rolling_back; the terminal rolled_back/rollback_failed is poll-driven.
//
// PER-END OUTCOMES: an end whose device no longer exists (retired or purged)
// is SKIPPED and reported, not attempted — nothing can clean a device that is
// not there, and treating that as a failure used to abort the whole rollback,
// leaving the LIVE end dirty and the tunnel stuck "provisioned" forever. A
// live end that genuinely cannot be cleaned fails ON ITS OWN while the other
// end is still enqueued and cleaned.
func (h *Handler) RollbackIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	st, perr := parseDeployState(m)
	if perr != nil {
		httputil.InternalError(c, "Failed to read deploy state", perr)
		return
	}
	if st == nil || len(st.Ends) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("nothing to roll back — no deploy record for this tunnel"))
		return
	}
	if live, lerr := ipsecHasLiveCommand(db, st); lerr != nil {
		httputil.InternalError(c, "Failed to check in-flight commands", lerr)
		return
	} else if live {
		c.JSON(http.StatusConflict, response.Error("a deploy or rollback is already in progress for this tunnel"))
		return
	}

	// Classify EVERY end first: a skipped end must not abort the rollback, and
	// a hard failure must not stop the other end's cleanup.
	ends, cmds, failReasons := ipsecPlanRollbackEnds(db, m, st)

	if len(cmds) == 0 && len(failReasons) > 0 {
		// Nothing could be attempted at all — every end either failed or was
		// skipped, and there is at least one genuine failure to report.
		c.JSON(http.StatusBadRequest, response.Error(strings.Join(failReasons, "; ")))
		return
	}

	rbIDs := make([]string, 0, len(ends))
	for _, e := range ends {
		rbIDs = append(rbIDs, e.CommandID) // index-aligned with st.Ends ("" = no command)
	}
	st.Rollback = &ipsec.RollbackState{
		CommandIDs: rbIDs,
		StartedAt:  time.Now().UTC().Format(time.RFC3339),
		Ends:       ends,
	}
	blob, merr := json.Marshal(st)
	if merr != nil {
		httputil.InternalError(c, "Failed to encode deploy state", merr)
		return
	}
	// fromStatuses adds `deploying`: a tunnel wedged in deploying (its apply
	// command dead) could otherwise never be rolled back. The concurrency guard
	// above still refuses while any apply/rollback command is live.
	fromStatuses := []string{ipsecStatusDegraded, ipsecStatusUp, ipsecStatusDown, ipsecStatusError, ipsecStatusRollbackFailed, ipsecStatusDeploying}
	// AUDIT IP3: carry an operator-initiated reason (not empty) so the terminal
	// banner reads "rolled back — operator-initiated rollback" instead of
	// synthesizing the misleading "deploy failed" when LastError is empty. The
	// auto-rollback path still carries the real deploy failure.
	if terr := db.TransitionIPSecDeployIfUnchanged(id, fromStatuses, m.DeployRev, ipsecStatusRollingBack, "operator-initiated rollback", string(blob), false, cmds); terr != nil {
		if errors.Is(terr, database.ErrIPSecDeployRecordChanged) {
			c.JSON(http.StatusConflict, response.Error("the tunnel changed while the rollback was starting (its record was updated in the background) — nothing was sent; try again"))
			return
		}
		if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
			c.JSON(http.StatusConflict, response.Error("tunnel is not in a rollback-able state (nothing deployed, or a deploy/rollback is in progress)"))
			return
		}
		httputil.InternalError(c, "Failed to start rollback", terr)
		return
	}
	// Every end was skipped → there is nothing to clean anywhere. Resolve it now
	// instead of leaving it rolling_back until the next poll.
	if len(cmds) == 0 {
		if status, reason, _, rerr := db.ResolveIPSecRollback(id); rerr == nil {
			c.JSON(http.StatusOK, response.Success(gin.H{
				"tunnel_id": id, "status": status, "commands": []string{},
				"ends": ends, "skipped_ends": ends, "note": reason,
			}))
			return
		}
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"tunnel_id": id, "status": ipsecStatusRollingBack, "commands": rbIDs,
		"ends": ends, "skipped_ends": skippedEndStates(ends),
	}))
}

// ipsecPlanRollbackEnds classifies every end of a tunnel's deploy record and
// builds the remove commands for the ends that CAN be cleaned.
//
// It is the ONE implementation of the per-end rules, shared by the manual
// rollback, the bulk orphaned-rollback endpoint and the poll's auto-rollback.
// It MUTATES st: an end whose remove would be a false clean (a live OPNsense
// end with no captured UUIDs) is marked RollbackUnproven on the deploy record,
// which is what forces the terminal to rollback_failed instead of a clean
// rolled_back.
func ipsecPlanRollbackEnds(db database.Store, m *models.IPSecTunnel, st *ipsec.DeployState) (ends []ipsec.RollbackEndState, cmds []*models.ProbeCommand, failReasons []string) {
	// RECOVER the captured UUIDs from the apply command's stored result FIRST.
	//
	// The deploy poll is the only other place they are merged, so a tunnel that
	// never reached a terminal poll (the one wedged in `deploying` when its peer
	// was decommissioned mid-deploy) has NONE — even though the collector
	// captured them and the apply command's result still holds them. Without
	// this the rollback had nothing to delete by and correctly refused to claim
	// a clean rollback. The recovered map is used for the remove commands AND
	// persisted by the caller's guarded transition, so it survives the command
	// row's 30-day pruning for good.
	db.MergeIPSecCapturedUUIDs(st)
	ends = make([]ipsec.RollbackEndState, 0, len(st.Ends))
	cmds = make([]*models.ProbeCommand, 0, len(st.Ends))
	for i := range st.Ends {
		p := ipsecPlanRollbackEnd(db, m, st.Ends[i])
		re := ipsec.RollbackEndState{End: st.Ends[i].End, DeviceID: st.Ends[i].DeviceID}
		switch {
		case p.Skipped:
			re.Skipped = true
			re.SkipReason = p.SkipReason
		case p.FailReason != "":
			re.FailReason = p.FailReason
			failReasons = append(failReasons, p.FailReason)
		default:
			if p.Unproven {
				// The remove would skip every <uuid:NAME> step and report a
				// false clean — mark the end so the terminal forces
				// rollback_failed with a "verify manually" reason.
				st.Ends[i].RollbackUnproven = true
			}
			re.CommandID = p.Cmd.CommandID
			cmds = append(cmds, p.Cmd)
		}
		ends = append(ends, re)
	}
	return ends, cmds, failReasons
}

// skippedEndStates returns the skipped ends of a rollback plan (the ends whose
// device no longer exists), for the API response.
func skippedEndStates(ends []ipsec.RollbackEndState) []ipsec.RollbackEndState {
	out := make([]ipsec.RollbackEndState, 0, len(ends))
	for _, e := range ends {
		if e.Skipped {
			out = append(out, e)
		}
	}
	return out
}

// ipsecOrphanReport is one tunnel's outcome in the bulk orphaned-rollback
// report.
type ipsecOrphanReport struct {
	TunnelID uint   `json:"tunnel_id"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	// Action is what the server did: rolled_back | rolling_back |
	// rollback_failed | needs_manual_cleanup | already_clean | error.
	Action string `json:"action"`
	// SkippedEnds are the ends whose device no longer exists (retired/purged) —
	// they were NOT cleaned and their objects may still be there.
	SkippedEnds []ipsec.RollbackEndState `json:"skipped_ends"`
	// Discovered are the objects the device reported as this tunnel's, when a
	// discovery probe ran (the operator's review of what the removal addresses).
	Discovered []ipsecDiscoveredObject `json:"discovered,omitempty"`
	// Commands are the remove commands enqueued for this tunnel.
	Commands []string `json:"commands"`
	// Error explains a failure, a manual-cleanup requirement or the terminal
	// reason.
	Error string `json:"error,omitempty"`
}

// RollbackOrphanedIPSecTunnels rolls back every IPSec tunnel whose far end is
// a DECOMMISSIONED device (retired or purged).
//
// This is the operator's cleanup path for the orphaned set: a tunnel to a
// retired peer can never come up, so its config on the LIVE end is pure debt
// — and while the tunnel stays "provisioned" the telemetry layer keeps
// manufacturing a synthetic "down" child for it on every cycle, which the
// topology map then draws as a phantom peer.
//
// Per tunnel:
//   - a deploy record exists → the live end is rolled back and the dead end is
//     SKIPPED with its reason;
//   - every end is dead → the tunnel resolves straight to rolled_back (there is
//     nothing to clean anywhere);
//   - the tunnel is already rolling_back → it is advanced to its terminal (it
//     could otherwise never be re-driven, and it blocks the retired device's
//     purge);
//   - there is NO deploy record → the removal snapshot is gone, so the server
//     CANNOT clean the device: the tunnel is REPORTED under needs_manual_cleanup
//     rather than silently omitted.
func (h *Handler) RollbackOrphanedIPSecTunnels(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	tunnels, err := db.ListIPSecTunnels()
	if err != nil {
		httputil.InternalError(c, "Failed to list tunnels", err)
		return
	}
	// Resolve every endpoint's lifecycle in ONE query: active / retired /
	// purged (absent from the map).
	deviceIDs := make([]uint, 0, len(tunnels)*2)
	for i := range tunnels {
		if tunnels[i].ADeviceID != 0 {
			deviceIDs = append(deviceIDs, tunnels[i].ADeviceID)
		}
		if tunnels[i].BDeviceID != 0 {
			deviceIDs = append(deviceIDs, tunnels[i].BDeviceID)
		}
	}
	states, serr := db.GetDeviceLifecycleStates(deviceIDs)
	if serr != nil {
		httputil.InternalError(c, "Failed to resolve device lifecycles", serr)
		return
	}

	report := make([]ipsecOrphanReport, 0, len(tunnels))
	rollingBack, manual, discovering := 0, 0, 0
	for i := range tunnels {
		m := tunnels[i]
		if !ipsecTunnelHasDeadEnd(m, states) {
			continue
		}
		rep := ipsecOrphanReport{TunnelID: m.ID, Name: m.Name, Status: m.Status, SkippedEnds: []ipsec.RollbackEndState{}, Commands: []string{}}
		st, perr := parseDeployState(&m)
		if perr != nil {
			rep.Action = "error"
			rep.Error = "the deploy record could not be read: " + perr.Error()
			report = append(report, rep)
			continue
		}
		if m.Status == ipsecStatusRolledBack {
			// Already cleanly rolled back — the live end is clean, and the deploy
			// record was cleared BY that rollback. Checked BEFORE the no-record
			// branch below: a rolled_back tunnel has no record, and it must not
			// be reported as needing manual cleanup.
			rep.Action = "already_clean"
			report = append(report, rep)
			continue
		}
		if st == nil || len(st.Ends) == 0 {
			// No deploy record: the removal snapshot is gone forever (a
			// ForceResetIPSecDeploy-cleared record, or a tunnel that was never
			// deployed). The server cannot remove anything, so the operator is
			// told to clean the live end by hand.
			rep.Action = "needs_manual_cleanup"
			rep.Error = "no deploy record — the removal snapshot is gone, so the objects on the live end must be removed manually"
			if m.LastDeployedAt == nil {
				rep.Error += " (this tunnel was never deployed, so nothing may be on the device)"
			}
			manual++
			report = append(report, rep)
			continue
		}
		if m.Status == ipsecStatusRollingBack {
			// Already rolling back: advance it to its terminal. Without this an
			// orphan left mid-rollback could never be re-driven (the rollback's
			// fromStatuses exclude rolling_back) and it blocked the retired
			// device's purge.
			rstatus, reason, _, rerr := db.ResolveIPSecRollback(m.ID)
			rep.Status, rep.Action, rep.Error = rstatus, rstatus, reason
			if rerr != nil {
				rep.Action = "error"
				rep.Error = "the in-flight rollback could not be resolved: " + rerr.Error()
			}
			report = append(report, rep)
			continue
		}
		// A command still in flight means the device may be mid-write: never
		// reverse a deploy that is still running.
		if live, lerr := ipsecHasLiveCommand(db, st); lerr != nil {
			rep.Action = "error"
			rep.Error = "the in-flight commands could not be checked: " + lerr.Error()
			report = append(report, rep)
			continue
		} else if live {
			rep.Action = "in_flight"
			rep.Error = "a deploy or rollback command is still in flight for this tunnel — retry once it settles"
			report = append(report, rep)
			continue
		}
		// Fold in a completed discovery probe: its findings ARE the uuids the
		// removal needs to address the objects on the device.
		intent, ierr := database.IPSecModelToIntent(&m)
		if ierr != nil {
			rep.Action = "error"
			rep.Error = "the tunnel intent is malformed: " + ierr.Error()
			report = append(report, rep)
			continue
		}
		if st.DiscoveryCommandID != "" {
			drep, derr := ipsecDiscoveryReportFor(db, &m, st, intent)
			if derr != nil {
				rep.Action = "error"
				rep.Error = "the discovery result could not be read: " + derr.Error()
				report = append(report, rep)
				continue
			}
			if drep.Status == "pending" || drep.MergeRaced {
				// Pending — or answered, but its findings were not saved (another
				// writer changed the record first): the removal must not run on
				// an unsaved merge. The next bulk call saves and proceeds.
				rep.Action = "discovering"
				rep.Error = "the device is being asked where this tunnel's objects are — run the bulk cleanup again once it has answered"
				report = append(report, rep)
				continue
			}
			if drep.Status == "failed" {
				// The probe FAILED (the device is unreachable, most likely).
				// Re-enqueueing it on every bulk call would mint a new probe
				// each time, so the failure is reported instead — the operator
				// re-runs the per-tunnel discovery when the device is back.
				rep.Action = "discovery_failed"
				rep.Error = drep.Note
				report = append(report, rep)
				continue
			}
			if len(drep.Unsearched) > 0 {
				// The device did not answer for some of the searches, so those
				// objects were never looked for. Re-enqueueing a probe on
				// every bulk call would mint one each time, so the partial
				// result is reported and the probe is only repeated after a
				// cooldown.
				if !ipsecDiscoveryCooldownElapsed(db, st) {
					rep.Action = "discovery_partial"
					rep.Error = "the device did not answer for: " + strings.Join(drep.Unsearched, ", ") +
						" — those objects were NOT looked for; the search repeats after a cooldown"
					report = append(report, rep)
					continue
				}
			}
			rep.Discovered = drep.Found
		}
		// The objects on the device still have no known uuid: ask the device
		// where they are BEFORE removing anything. The probe is read-only; the
		// removal runs once the operator has seen the report.
		if target, terr := ipsecDiscoveryTarget(st); terr == nil {
			steps, serr := ipsecDiscoverySteps(intent, target)
			if serr != nil {
				rep.Action = "error"
				rep.Error = serr.Error()
				report = append(report, rep)
				continue
			}
			cmd, cerr := ipsecBuildDiscoveryCmd(db, &m, intent, target, steps)
			if cerr != nil {
				rep.Action = "error"
				rep.Error = cerr.Error()
				report = append(report, rep)
				continue
			}
			st.DiscoveryCommandID = cmd.CommandID
			st.DiscoveryEnd = target
			blob, merr := json.Marshal(st)
			if merr != nil {
				rep.Action = "error"
				rep.Error = "the discovery state could not be encoded: " + merr.Error()
				report = append(report, rep)
				continue
			}
			if werr := db.TransitionIPSecDeployIfUnchanged(m.ID, []string{m.Status}, m.DeployRev, m.Status, m.LastError, string(blob), false, []*models.ProbeCommand{cmd}); werr != nil {
				rep.Action = "error"
				rep.Error = "the discovery probe could not be started: " + werr.Error()
				if errors.Is(werr, database.ErrIPSecDeployRecordChanged) {
					rep.Error = "the tunnel changed while its discovery was starting (its record was updated in the background) — nothing was sent; run the bulk cleanup again"
				}
				report = append(report, rep)
				continue
			}
			rep.Action = "discovering"
			rep.Error = "the device is being asked where this tunnel's objects are — run the bulk cleanup again once it has answered"
			discovering++
			report = append(report, rep)
			continue
		}
		// Attempt a rollback: the live end is cleaned, the dead end is skipped.
		ends, cmds, failReasons := ipsecPlanRollbackEnds(db, &m, st)
		rep.SkippedEnds = skippedEndStates(ends)
		if len(cmds) == 0 && len(failReasons) > 0 {
			rep.Action = "needs_manual_cleanup"
			rep.Error = strings.Join(failReasons, "; ")
			manual++
			report = append(report, rep)
			continue
		}
		rbIDs := make([]string, 0, len(ends))
		for _, e := range ends {
			rbIDs = append(rbIDs, e.CommandID)
		}
		st.Rollback = &ipsec.RollbackState{
			CommandIDs: rbIDs,
			StartedAt:  time.Now().UTC().Format(time.RFC3339),
			Ends:       ends,
		}
		blob, merr := json.Marshal(st)
		if merr != nil {
			rep.Action = "error"
			rep.Error = "the rollback state could not be encoded: " + merr.Error()
			report = append(report, rep)
			continue
		}
		fromStatuses := []string{ipsecStatusDegraded, ipsecStatusUp, ipsecStatusDown, ipsecStatusError, ipsecStatusRollbackFailed, ipsecStatusDeploying}
		terr := db.TransitionIPSecDeployIfUnchanged(m.ID, fromStatuses, m.DeployRev, ipsecStatusRollingBack, "bulk orphaned rollback", string(blob), false, cmds)
		if terr != nil {
			rep.Action = "error"
			rep.Error = "the rollback could not be started: " + terr.Error()
			if errors.Is(terr, database.ErrIPSecDeployRecordChanged) {
				rep.Error = "the tunnel changed while its rollback was starting (its record was updated in the background) — nothing was sent; run the bulk cleanup again"
			}
			report = append(report, rep)
			continue
		}
		rep.Commands = rbIDs
		rep.Status = ipsecStatusRollingBack
		rep.Action = ipsecStatusRollingBack
		if len(cmds) == 0 {
			// Every end was dead → nothing to clean anywhere → resolved now.
			rstatus, reason, _, rerr := db.ResolveIPSecRollback(m.ID)
			rep.Status, rep.Action, rep.Error = rstatus, rstatus, reason
			if rerr != nil {
				rep.Action = "error"
				rep.Error = "the rollback could not be resolved: " + rerr.Error()
			}
		}
		if rep.Action == ipsecStatusRollingBack {
			rollingBack++
		}
		report = append(report, rep)
	}

	// Forensic record: WHO rolled back WHICH orphaned set. Best-effort — a log
	// failure never blocks the operator.
	usernameVal, _ := c.Get("username")
	userIDVal, _ := c.Get("user_id")
	usernameStr, _ := usernameVal.(string)
	userID, _ := userIDVal.(uint)
	if err := db.SaveAuditLog(&models.AuditLog{
		CreatedAt: time.Now(),
		Actor:     usernameStr,
		ActorID:   userID,
		Method:    http.MethodPost,
		Action:    "ipsec_bulk_rollback_orphaned",
		Target:    fmt.Sprintf("tunnels=%d rolling_back=%d needs_manual_cleanup=%d discovering=%d", len(report), rollingBack, manual, discovering),
		Status:    http.StatusOK,
		IPAddress: c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}); err != nil {
		log.Printf("ipsec-bulk-rollback: audit log write failed by %s: %v", usernameStr, err)
	}

	c.JSON(http.StatusOK, response.Success(gin.H{
		"tunnels": report,
		"summary": gin.H{
			"orphans":              len(report),
			"rolling_back":         rollingBack,
			"needs_manual_cleanup": manual,
			"discovering":          discovering,
		},
	}))
}

// ipsecDiscoveryCooldown is how long the bulk cleanup waits before it repeats
// a discovery whose searches did not all answer.
//
// Without it, an endpoint that always fails makes every bulk call mint a fresh
// probe — the operator's own retry loop becomes a probe queue.
const ipsecDiscoveryCooldown = 10 * time.Minute

// ipsecDiscoveryCooldownElapsed reports whether enough time has passed since
// the last discovery probe to repeat it. A probe whose row is gone counts as
// stale (it cannot be re-read), so it repeats.
func ipsecDiscoveryCooldownElapsed(db database.Store, st *ipsec.DeployState) bool {
	if st.DiscoveryCommandID == "" {
		return true
	}
	cmd, err := db.GetProbeCommandByCommandID(st.DiscoveryCommandID)
	if err != nil || cmd == nil {
		return true
	}
	return time.Since(cmd.UpdatedAt) >= ipsecDiscoveryCooldown
}

// ipsecTunnelHasDeadEnd reports whether either end of a tunnel points at a
// decommissioned device — retired (the row is kept) or purged (the row is
// gone). Such a peer can never come up, so the tunnel is an orphan.
func ipsecTunnelHasDeadEnd(m models.IPSecTunnel, states map[uint]database.DeviceLifecycle) bool {
	for _, id := range []uint{m.ADeviceID, m.BDeviceID} {
		if id == 0 {
			continue
		}
		st, ok := states[id]
		if !ok {
			// Absent from the lifecycle map: the device row is gone (purged).
			return true
		}
		if st == database.DeviceRetired {
			return true
		}
	}
	return false
}

// RecheckIPSecTunnel re-runs SA-liveness verification on an already-deployed
// tunnel (C2b-2b): it re-enqueues the read-only ipsec_status probe per end and
// moves the tunnel back to degraded, so the existing deploy-poll eval drives it
// to up / down from the FRESH device state. This is the operator's recovery path
// for a tunnel that came up AFTER the one-shot post-deploy check (e.g. a slow
// dialup peer) and so is stuck reading down — no redeploy, no device mutation.
// Allowed only from a settled state (up/down/degraded) with no command in flight.
func (h *Handler) RecheckIPSecTunnel(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	st, perr := parseDeployState(m)
	if perr != nil {
		httputil.InternalError(c, "Failed to read deploy state", perr)
		return
	}
	if st == nil || len(st.Ends) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("nothing to recheck — no deploy record for this tunnel"))
		return
	}
	switch m.Status {
	case ipsecStatusUp, ipsecStatusDown, ipsecStatusDegraded:
		// settled — a recheck is meaningful
	default:
		c.JSON(http.StatusConflict, response.Error("tunnel is not in a re-checkable state (deploy or rollback in progress)"))
		return
	}
	if live, lerr := ipsecHasLiveCommand(db, st); lerr != nil {
		httputil.InternalError(c, "Failed to check in-flight commands", lerr)
		return
	} else if live {
		c.JSON(http.StatusConflict, response.Error("a deploy or rollback is already in progress for this tunnel"))
		return
	}

	intent, ierr := database.IPSecModelToIntent(m)
	if ierr != nil {
		c.JSON(http.StatusBadRequest, response.Error("cannot recheck — tunnel intent is malformed: "+ierr.Error()))
		return
	}
	// Build a fresh status probe per end. Best-effort per end (a device with no
	// collector yields no probe → that end evaluates inconclusive), but at least
	// one probe must build or there is nothing to recheck.
	var sCmds []*models.ProbeCommand
	var buildErrs []string
	for i := range st.Ends {
		st.Ends[i].StatusCommandID = "" // drop the stale probe id; re-set on success
		cmd, berr := ipsecBuildStatusCmd(db, m, intent, st.Ends[i])
		if berr != nil {
			buildErrs = append(buildErrs, berr.Error())
			continue
		}
		st.Ends[i].StatusCommandID = cmd.CommandID
		sCmds = append(sCmds, cmd)
	}
	if len(sCmds) == 0 {
		c.JSON(http.StatusBadRequest, response.Error("cannot recheck — no SA probe could be built: "+strings.Join(buildErrs, "; ")))
		return
	}

	blob, merr := json.Marshal(st)
	if merr != nil {
		httputil.InternalError(c, "Failed to encode deploy state", merr)
		return
	}
	fromStatuses := []string{ipsecStatusUp, ipsecStatusDown, ipsecStatusDegraded}
	if terr := db.TransitionIPSecDeployIfUnchanged(id, fromStatuses, m.DeployRev, ipsecStatusDegraded, "", string(blob), false, sCmds); terr != nil {
		if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
			c.JSON(http.StatusConflict, response.Error("tunnel state changed — refresh and retry"))
			return
		}
		httputil.InternalError(c, "Failed to start recheck", terr)
		return
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"tunnel_id": m.ID, "status": ipsecStatusDegraded, "sa_pending": true,
		"note": "re-verifying SA liveness…",
	}))
}

// ipsecBuildRemoveCmd builds the remove_ipsec command for one deployed end from
// its stored RemoveSteps snapshot + captured-UUID substitutions (empty for
// FortiGate). Shared by manual RollbackIPSecTunnel and the poll's auto-rollback.
//
// It takes the DEVICE (not the store): the caller has already resolved it and
// classified it, so the lookup is not repeated — and the caller must be able to
// tell "the device is gone" (skip) from "the device has no collector" (fail).
func ipsecBuildRemoveCmd(dev *models.Device, tunnelID uint, tunnelName string, e ipsec.DeployEndState) (*models.ProbeCommand, error) {
	if dev.ProbeID == nil || *dev.ProbeID == 0 {
		return nil, fmt.Errorf("end %c (%s): device has no collector assigned", 'A'+e.End, dev.Name)
	}
	port := dev.APIPort
	if port == 0 {
		port = 443
	}
	payload := ipsecApplyPayload{
		TunnelID:      tunnelID,
		TunnelName:    tunnelName,
		End:           e.End,
		Vendor:        e.Vendor,
		DeviceID:      dev.ID,
		BaseURL:       fmt.Sprintf("https://%s:%d", dev.IPAddress, port),
		Op:            "remove",
		OwnerTag:      tunnelName,
		APIToken:      dev.APIToken,
		InsecureTLS:   dev.APIInsecureTLS,
		Steps:         e.RemoveSteps,
		Checksum:      e.RemoveChecksum,
		Substitutions: e.CapturedUUIDs, // resolve <uuid:NAME> deletes (OPNsense); nil for FortiGate
	}
	// api_token marshaled intentionally (gosec G117 CI-excluded).
	buf, merr := json.Marshal(payload)
	if merr != nil {
		return nil, merr
	}
	return &models.ProbeCommand{
		ProbeID:   *dev.ProbeID,
		DeviceID:  dev.ID,
		CommandID: uuid.NewString(),
		Type:      database.ProbeCommandTypeIPSecRemove,
		Payload:   string(buf),
	}, nil
}

// ipsecRollbackEndPlan is the classified outcome of ONE end's rollback.
type ipsecRollbackEndPlan struct {
	End      int
	DeviceID uint
	// Skipped marks an end whose device no longer exists (retired or purged).
	// Nothing can clean a device that is not there, so this is NOT a failure.
	Skipped    bool
	SkipReason string
	// FailReason marks an end that WAS attempted but could not be — a live
	// device that genuinely cannot be cleaned. A real failure.
	FailReason string
	// Unproven marks a live OPNsense end whose apply outcome was never proven:
	// its remove addresses the objects by the UUIDs the apply captured, so with
	// no stored UUID every step is skipped and the report reads "applied: true"
	// — a FALSE CLEAN. The device may still hold every object.
	Unproven bool
	Cmd      *models.ProbeCommand
}

// ipsecPlanRollbackEnd classifies what can be done for one deployed end.
//
// The IPSec subsystem has NO notion of a "retired" peer: a decommissioned
// FortiGate is still a device row (soft-retired) or is gone entirely (purged),
// and neither can be cleaned. Before this classification existed, the remove
// command could not even be BUILT for such an end, and one unbuildable end
// aborted the WHOLE rollback — so the live end (the OPNsense) never got
// cleaned either, the tunnel stayed "provisioned" forever, and the phantom
// peer was re-manufactured on every 5-minute telemetry cycle.
//
// The classification:
//
//   - the device row is GONE (purged) → SKIPPED: nothing can clean it;
//   - the device is RETIRED → SKIPPED: it may still hold objects, and the
//     reason says so explicitly;
//   - the device is live but has no collector → HARD FAILURE for that end
//     only (the other end is still cleaned);
//   - a live OPNsense end with NO captured UUIDs → UNPROVEN;
//   - otherwise → the remove command is built.
func ipsecPlanRollbackEnd(db database.Store, m *models.IPSecTunnel, e ipsec.DeployEndState) ipsecRollbackEndPlan {
	p := ipsecRollbackEndPlan{End: e.End, DeviceID: e.DeviceID}
	dev, derr := db.GetDevice(e.DeviceID)
	if derr != nil {
		if !errors.Is(derr, gorm.ErrRecordNotFound) {
			// A read that FAILED proves nothing about the device. Skipping it
			// would count a live end as clean — and the background advancer
			// can now start this rollback with nobody watching — so the end
			// fails honestly instead, and the operator can retry the rollback.
			p.FailReason = fmt.Sprintf("end %c (id %d): the device could not be read (%v) — roll back again", 'A'+e.End, e.DeviceID, derr)
			return p
		}
		p.Skipped = true
		p.SkipReason = fmt.Sprintf("end %c (id %d) no longer exists — nothing to clean", 'A'+e.End, e.DeviceID)
		return p
	}
	if dev.RetiredAt != nil {
		p.Skipped = true
		p.SkipReason = fmt.Sprintf("end %c (%s) was retired on %s — its objects were NOT removed", 'A'+e.End, dev.Name, dev.RetiredAt.Format("2006-01-02"))
		return p
	}
	if dev.ProbeID == nil || *dev.ProbeID == 0 {
		p.FailReason = fmt.Sprintf("end %c (%s): device has no collector assigned — clean it manually", 'A'+e.End, dev.Name)
		return p
	}
	// A live OPNsense end whose removal addresses objects the server cannot
	// account for: every such <uuid:NAME> delete step is skipped by the
	// collector and the report reads "applied: true". That is a false clean, so
	// the end is marked unproven and the terminal forces rollback_failed with an
	// explicit "verify manually" reason.
	//
	// "Cannot account for" is PER TOKEN: an end whose captures cover three of
	// its four objects is NOT fully accounted for. An end is fully accounted
	// for when every object is addressable (its uuid is known) or proven absent
	// (a complete discovery did not report it).
	tokens := ipsecRemoveStepTokens(e)
	p.Unproven = e.Vendor == "opnsense" && len(tokens) > 0 && !ipsecEndFullyAccounted(e, tokens)
	cmd, berr := ipsecBuildRemoveCmd(dev, m.ID, m.Name, e)
	if berr != nil {
		p.FailReason = fmt.Sprintf("end %c (%s): %v — clean it manually", 'A'+e.End, dev.Name, berr)
		return p
	}
	p.Cmd = cmd
	return p
}

// ipsecRemoveTokenRe matches the <uuid:NAME> tokens in a remove step. It
// mirrors the collector's own token pattern (Firewall-Collector
// internal/fwapi/apply.go).
var ipsecRemoveTokenRe = regexp.MustCompile(`<uuid:([a-zA-Z0-9_]+)>`)

// ipsecRemoveStepTokens lists the capture names a remove snapshot addresses —
// the objects the removal would delete by uuid.
func ipsecRemoveStepTokens(e ipsec.DeployEndState) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range e.RemoveSteps {
		for _, field := range []string{s.Path, s.Body} {
			for _, m := range ipsecRemoveTokenRe.FindAllStringSubmatch(field, -1) {
				if !seen[m[1]] {
					seen[m[1]] = true
					out = append(out, m[1])
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// ipsecEndFullyAccounted reports whether every object the removal addresses is
// either ADDRESSABLE (its uuid is known) or PROVEN ABSENT.
//
// An object is proven absent when a COMPLETE discovery ran and did not report
// it: the device was asked and does not hold it. Without a complete discovery,
// a missing uuid means the SERVER does not know — the object may still be
// there, and the removal would skip its delete step and report a false clean.
//
// THE CASCADE: the discovery does not search for every object the removal
// addresses. For OPNsense it searches the connection, the pre-shared key and
// the firewall rules; the connection's local/remote auths and child SAs are
// NOT searched for — they are removed WITH the connection, because OPNsense's
// delConnection cascades to them. So those tokens are accounted for through
// the CONNECTION: if the connection is addressable the cascade removes them,
// and if the connection is proven absent they do not exist. That coupling is
// pinned by TestOPNsenseDiscovery_CascadeCoveredTokensArePinned, so a future
// remove token that is neither searched nor cascade-covered fails loudly
// instead of silently counting as absent.
//
// This is the rule that decides whether an end is unproven, so it must be
// PER TOKEN: an end whose captures cover three of its four objects is not
// fully accounted for.
func ipsecEndFullyAccounted(e ipsec.DeployEndState, tokens []string) bool {
	complete := e.DiscoveryState == ipsec.DiscoveryStateClean || e.DiscoveryState == ipsec.DiscoveryStateFound
	for _, t := range tokens {
		if _, ok := e.CapturedUUIDs[t]; ok {
			continue // addressable
		}
		if complete {
			continue // proven absent by the device's own answer
		}
		return false
	}
	return true
}

// ForceResetIPSecDeploy is the operator escape from a wedged deploy record: it
// clears the record (→ draft) so the tunnel is deploy/edit/delete-able again.
// Needed because a RollbackUnproven-forced rollback_failed can NEVER self-clear
// (a retry re-skips and re-fails). It touches NO device — the operator explicitly
// acknowledges the device may still hold objects and must verify manually. Allowed
// ONLY from error/rollback_failed AND only when no command is in flight; audited.
func (h *Handler) ForceResetIPSecDeploy(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Tunnel not found"))
		return
	}
	if m.Status != ipsecStatusError && m.Status != ipsecStatusRollbackFailed {
		c.JSON(http.StatusConflict, response.Error("reset is only allowed from error or rollback_failed — roll back a deployed tunnel instead of resetting it"))
		return
	}
	st, perr := parseDeployState(m)
	if perr != nil {
		httputil.InternalError(c, "Failed to read deploy state", perr)
		return
	}
	if live, lerr := ipsecHasLiveCommand(db, st); lerr != nil {
		httputil.InternalError(c, "Failed to check in-flight commands", lerr)
		return
	} else if live {
		c.JSON(http.StatusConflict, response.Error("a command is still in flight for this tunnel — wait for it to finish before resetting"))
		return
	}
	// One guarded clear (deploy_json → "") from the record-bearing terminal states.
	if terr := db.TransitionIPSecDeploy(id, []string{ipsecStatusError, ipsecStatusRollbackFailed}, ipsecStatusDraft, "", "", false, nil); terr != nil {
		if errors.Is(terr, database.ErrIPSecConcurrentDeploy) {
			c.JSON(http.StatusConflict, response.Error("tunnel state changed — refresh and retry"))
			return
		}
		httputil.InternalError(c, "Failed to reset deploy record", terr)
		return
	}
	// Forensic record: WHO force-cleared WHICH tunnel's deploy record (device state
	// unverified). Best-effort — a log failure must not block the recovery.
	usernameVal, _ := c.Get("username")
	userIDVal, _ := c.Get("user_id")
	usernameStr, _ := usernameVal.(string)
	userID, _ := userIDVal.(uint)
	if err := db.SaveAuditLog(&models.AuditLog{
		CreatedAt: time.Now(),
		Actor:     usernameStr,
		ActorID:   userID,
		Method:    "POST",
		Action:    "ipsec_deploy_reset",
		Target:    fmt.Sprintf("tunnel_id=%d prev_status=%s", m.ID, m.Status),
		Status:    http.StatusOK,
		IPAddress: c.ClientIP(),
		UserAgent: c.Request.UserAgent(),
	}); err != nil {
		log.Printf("ipsec-deploy-reset: audit log write failed for tunnel %d by %s: %v", m.ID, usernameStr, err)
	}
	c.JSON(http.StatusOK, response.Success(gin.H{
		"tunnel_id": m.ID, "status": ipsecStatusDraft,
		"warning": "Firewall-Mon's deploy record was cleared. The device MAY still hold objects for this tunnel — verify and remove them manually.",
	}))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// --- IPSec wizard "endpoint hints" (read-only) --------------------------------
//
// GetIPSecEndpointHints feeds the wizard the picked device's REAL interfaces +
// addresses (from the latest poll) so the operator selects egress/LAN interfaces
// from live values and gets WAN IP + LAN subnets auto-filled instead of typing
// them. Read-only; returns interface names/addresses only (no secrets). Admin-only.

type ipsecHintAddr struct {
	IP     string `json:"ip"`
	CIDR   string `json:"cidr,omitempty"` // network CIDR, absent for /30-/32 or unparseable
	Public bool   `json:"public"`         // globally-routable (a WAN/public endpoint candidate)
}

type ipsecHintIface struct {
	Name      string          `json:"name"`
	TypeName  string          `json:"type_name"`
	Status    string          `json:"status"`
	IsLAN     bool            `json:"is_lan"`
	Addresses []ipsecHintAddr `json:"addresses"`
}

type ipsecHintsResponse struct {
	WANIP           string           `json:"wan_ip"`
	Interfaces      []ipsecHintIface `json:"interfaces"`
	SuggestedEgress string           `json:"suggested_egress"`
	SuggestedLAN    string           `json:"suggested_lan"`
	SuggestedPeerIP string           `json:"suggested_peer_ip"` // best-guess public endpoint (egress iface's public addr)
	LANSubnets      []string         `json:"lan_subnets"`
}

func (h *Handler) GetIPSecEndpointHints(c *gin.Context) {
	db := h.reqDB(c)
	if !httputil.RequireDB(c, db) {
		return
	}
	id, ok := httputil.ParseID(c)
	if !ok {
		return
	}
	device, err := db.GetDevice(id)
	if err != nil {
		c.JSON(http.StatusNotFound, response.Error("Device not found"))
		return
	}

	// Latest interface + address snapshot for THIS device (same latest-timestamp
	// pattern as GetDeviceDetail). A never-polled device yields empty slices — the
	// wizard falls back to its editable fields, so this must not error.
	gdb := db.Gorm()
	latest := func(table string) *gorm.DB {
		return gdb.Where("device_id = ? AND timestamp = (SELECT MAX(timestamp) FROM "+table+" WHERE device_id = ?)", id, id)
	}
	var ifaces []models.InterfaceStats
	if err := latest("interface_stats").Find(&ifaces).Error; err != nil {
		log.Printf("ipsec-hints: device %d interface stats: %v", id, err)
	}
	var addrs []models.InterfaceAddress
	if err := latest("interface_addresses").Find(&addrs).Error; err != nil {
		log.Printf("ipsec-hints: device %d interface addresses: %v", id, err)
	}

	addrsByIdx := make(map[int][]models.InterfaceAddress, len(addrs))
	for _, a := range addrs {
		addrsByIdx[a.IfIndex] = append(addrsByIdx[a.IfIndex], a)
	}

	resp := ipsecHintsResponse{
		WANIP:      device.IPAddress,
		Interfaces: []ipsecHintIface{},
		LANSubnets: []string{},
	}
	// Pass 1: build the interface list with per-address CIDR + public flags. (No
	// protected-subnet selection yet — that needs the WAN endpoint decided first.)
	sort.Slice(ifaces, func(i, j int) bool { return ifaces[i].Name < ifaces[j].Name })
	for _, iface := range ifaces {
		// A VPN/tunnel carrier (tun0, wg0, …) is never a LAN segment even when its
		// ifType reports propVirtual — exclude it from LAN classification + subnets.
		isLAN := netclass.IsLANType(iface.TypeName) && !netclass.IsVPNInterfaceName(iface.Name)
		hi := ipsecHintIface{
			Name:      iface.Name,
			TypeName:  iface.TypeName,
			Status:    iface.Status,
			IsLAN:     isLAN,
			Addresses: []ipsecHintAddr{},
		}
		for _, a := range addrsByIdx[iface.Index] {
			ha := ipsecHintAddr{IP: a.IPAddress, Public: netclass.IsPublicIP(a.IPAddress)}
			if cidr, ok := netclass.SubnetCIDR(a.IPAddress, a.NetMask); ok {
				ha.CIDR = cidr
			}
			hi.Addresses = append(hi.Addresses, ha)
		}
		resp.Interfaces = append(resp.Interfaces, hi)
	}

	upNonVPN := func(hi ipsecHintIface) bool {
		return strings.EqualFold(hi.Status, "up") && !netclass.IsVPNInterfaceName(hi.Name)
	}
	hasPublic := func(hi ipsecHintIface) bool {
		for _, a := range hi.Addresses {
			if a.Public {
				return true
			}
		}
		return false
	}
	bearsPolledIP := func(hi ipsecHintIface) bool {
		for _, a := range hi.Addresses {
			if a.IP == device.IPAddress {
				return true
			}
		}
		return false
	}
	pick := func(want func(ipsecHintIface) bool) {
		if resp.SuggestedEgress != "" {
			return
		}
		for _, hi := range resp.Interfaces {
			if want(hi) {
				resp.SuggestedEgress = hi.Name
				return
			}
		}
	}
	// Egress = the WAN uplink. Prefer an up, non-VPN interface that carries a PUBLIC
	// address (the real internet uplink) — NOT the interface that merely bears the
	// polling IP, so a device monitored over its LAN mgmt address doesn't pick the
	// LAN as its "egress". Order: public+polled → any public → bears-polled-IP
	// (all-private/lab box) → first up non-LAN non-VPN.
	pick(func(hi ipsecHintIface) bool { return upNonVPN(hi) && hasPublic(hi) && bearsPolledIP(hi) })
	pick(func(hi ipsecHintIface) bool { return upNonVPN(hi) && hasPublic(hi) })
	pick(func(hi ipsecHintIface) bool { return bearsPolledIP(hi) })
	pick(func(hi ipsecHintIface) bool { return !hi.IsLAN && upNonVPN(hi) })

	var egressIface *ipsecHintIface
	for i := range resp.Interfaces {
		if resp.Interfaces[i].Name == resp.SuggestedEgress {
			egressIface = &resp.Interfaces[i]
			break
		}
	}

	// Suggested peer IP = this end's own public endpoint: egress public → any public
	// → egress first addr → polled mgmt IP (behind NAT — operator overrides via
	// Custom…; the preview's peer_private warning nudges them).
	if egressIface != nil {
		for _, a := range egressIface.Addresses {
			if a.Public {
				resp.SuggestedPeerIP = a.IP
				break
			}
		}
	}
	if resp.SuggestedPeerIP == "" {
		for _, hi := range resp.Interfaces {
			for _, a := range hi.Addresses {
				if a.Public {
					resp.SuggestedPeerIP = a.IP
					break
				}
			}
			if resp.SuggestedPeerIP != "" {
				break
			}
		}
	}
	if resp.SuggestedPeerIP == "" && egressIface != nil && len(egressIface.Addresses) > 0 {
		resp.SuggestedPeerIP = egressIface.Addresses[0].IP
	}
	if resp.SuggestedPeerIP == "" {
		resp.SuggestedPeerIP = device.IPAddress
	}

	// Protected-subnet candidates = LAN-segment networks, EXCLUDING the egress (WAN)
	// interface's own subnets AND any subnet that contains this end's WAN endpoint
	// (suggested_peer_ip). The "contains the peer IP" rule is the bulletproof guard:
	// a protected subnet can never include the WAN endpoint, so the tunnel never
	// self-locks-out on the wizard's own suggestions — regardless of which address
	// the device is polled over. Fabric/link-local + /30–/32 are already filtered.
	peerIP := net.ParseIP(resp.SuggestedPeerIP)
	seenSubnet := map[string]bool{}
	for _, hi := range resp.Interfaces {
		if !hi.IsLAN || hi.Name == resp.SuggestedEgress {
			continue
		}
		for _, a := range hi.Addresses {
			if a.CIDR == "" || seenSubnet[a.CIDR] || netclass.IsFabricInterface(hi.Name, a.IP) {
				continue
			}
			// A protected LAN is a private network; a public address is a WAN/transit
			// or DMZ uplink, never an auto-suggested protected subnet (defends against
			// a mis-picked egress leaving another public interface's subnet in).
			if a.Public {
				continue
			}
			if _, n, err := net.ParseCIDR(a.CIDR); err == nil && peerIP != nil && n.Contains(peerIP) {
				continue // never protect a subnet that contains the WAN endpoint
			}
			seenSubnet[a.CIDR] = true
			resp.LANSubnets = append(resp.LANSubnets, a.CIDR)
		}
	}

	// LAN = first up LAN-type interface carrying an address, excluding the egress
	// (WAN) interface itself (fall back to any such interface if none report "up").
	for _, hi := range resp.Interfaces {
		if hi.Name != resp.SuggestedEgress && hi.IsLAN && strings.EqualFold(hi.Status, "up") && len(hi.Addresses) > 0 {
			resp.SuggestedLAN = hi.Name
			break
		}
	}
	if resp.SuggestedLAN == "" {
		for _, hi := range resp.Interfaces {
			if hi.Name != resp.SuggestedEgress && hi.IsLAN && len(hi.Addresses) > 0 {
				resp.SuggestedLAN = hi.Name
				break
			}
		}
	}

	c.JSON(http.StatusOK, response.Success(resp))
}

// --- LAN interface ⇄ protected subnet coherence (device facts) ---------------

// deviceIfaceNets is one interface and the networks its addresses sit on.
type deviceIfaceNets struct {
	Name  string
	IsLAN bool
	Nets  []*net.IPNet
}

// deviceInterfaceNets returns each interface with EVERY network its addresses
// carry — a port can hold several, and a subnet on a secondary address counts
// just as much as one on the primary.
//
// Same latest-snapshot join GetIPSecEndpointHints uses; a never-polled device
// yields nothing, which callers must treat as "cannot say", never as "wrong".
func (h *Handler) deviceInterfaceNets(db database.Store, deviceID uint) []deviceIfaceNets {
	if db == nil || deviceID == 0 {
		return nil
	}
	gdb := db.Gorm()
	latest := func(table string) *gorm.DB {
		return gdb.Where("device_id = ? AND timestamp = (SELECT MAX(timestamp) FROM "+table+" WHERE device_id = ?)", deviceID, deviceID)
	}
	var ifaces []models.InterfaceStats
	if err := latest("interface_stats").Find(&ifaces).Error; err != nil {
		log.Printf("lan coherence: device %d interface stats: %v", deviceID, err)
		return nil
	}
	var addrs []models.InterfaceAddress
	if err := latest("interface_addresses").Find(&addrs).Error; err != nil {
		log.Printf("lan coherence: device %d interface addresses: %v", deviceID, err)
		return nil
	}
	byIdx := make(map[int][]models.InterfaceAddress, len(addrs))
	for _, a := range addrs {
		byIdx[a.IfIndex] = append(byIdx[a.IfIndex], a)
	}
	out := make([]deviceIfaceNets, 0, len(ifaces))
	for _, iface := range ifaces {
		e := deviceIfaceNets{
			Name:  iface.Name,
			IsLAN: netclass.IsLANType(iface.TypeName) && !netclass.IsVPNInterfaceName(iface.Name),
		}
		for _, a := range byIdx[iface.Index] {
			// SubnetCIDR declines /30-/32 and IPv6; such an address simply does not
			// participate. Safe here because the finding requires a POSITIVE match on
			// another interface, so a blind spot loses sensitivity, never precision.
			cidr, ok := netclass.SubnetCIDR(a.IPAddress, a.NetMask)
			if !ok {
				continue
			}
			if _, n, err := net.ParseCIDR(cidr); err == nil {
				e.Nets = append(e.Nets, n)
			}
		}
		out = append(out, e)
	}
	return out
}

// lanCoherenceFindings warns when a protected subnet is disjoint from every
// SELECTED LAN interface yet sits on some OTHER local interface — i.e. the
// policies will name a port the traffic never touches, so it is dropped while
// the tunnel reports healthy.
//
// Deliberately narrow. It stays silent when the subnet is on no local interface
// at all (routed via a downstream L3 device — legitimate and common), when it
// merely contains or is contained by a selected interface's network
// (containment counts as a match in either direction, so supernets are fine),
// and when the device has no interface data. A check that fired on those would
// be noise, and an advisory operators learn to ignore is worse than none.
func (h *Handler) lanCoherenceFindings(db database.Store, intent *ipsec.TunnelIntent) []ipsec.Finding {
	if intent == nil {
		return nil
	}
	var out []ipsec.Finding
	for i := range intent.Ends {
		end := &intent.Ends[i]
		drv, ok := ipsec.Driver(end.Vendor)
		if !ok || !drv.Capabilities().UsesLANIface {
			continue // this vendor's rules never name an interface
		}
		ifaces := h.deviceInterfaceNets(db, end.DeviceID)
		if len(ifaces) == 0 {
			continue // never polled — cannot say
		}
		selected := make(map[string]bool)
		for _, n := range end.EffectiveLANIfaces() {
			selected[n] = true
		}
		for _, s := range end.ProtectedSubnets {
			_, subnet, err := net.ParseCIDR(strings.TrimSpace(s))
			if err != nil {
				continue // subnet_invalid already covers this
			}
			onSelected, carrier := false, ""
			for _, ifc := range ifaces {
				for _, n := range ifc.Nets {
					if !n.Contains(subnet.IP) && !subnet.Contains(n.IP) {
						continue
					}
					if selected[ifc.Name] {
						onSelected = true
					} else if carrier == "" && ifc.IsLAN {
						carrier = ifc.Name
					}
				}
			}
			if onSelected || carrier == "" {
				continue
			}
			out = append(out, ipsec.Finding{
				Severity: ipsec.SeverityWarn,
				Code:     "lan_subnet_mismatch",
				End:      &i,
				// The subnet, so the UI can highlight the ONE lane this is about.
				// A code+end pair cannot distinguish two mismatches on the same end,
				// and digging it back out of Message would weld the client to prose.
				Subject: s,
				Message: fmt.Sprintf("%s: protected subnet %s is not on any selected LAN interface — it is on %s. "+
					"The firewall policies will name the selected interface(s), so traffic for %s is dropped even though the tunnel comes up.",
					endLabelForVendor(intent, i), s, carrier, s),
			})
		}
	}
	return out
}

// endLabelForVendor mirrors the validation package's end labelling so a finding
// from here reads identically to one from Validate.
func endLabelForVendor(intent *ipsec.TunnelIntent, i int) string {
	return fmt.Sprintf("end %c (%s)", 'A'+i, intent.Ends[i].Vendor)
}
