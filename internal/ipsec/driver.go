package ipsec

import (
	"fmt"
	"sort"
	"sync"
)

// SelectorModel captures how a vendor expresses phase-2 traffic selectors for a
// route-based tunnel. Almost every vendor uses 0.0.0.0/0; pfSense VTI is the
// exception (it uses the tunnel-endpoint /30 host addresses).
type SelectorModel string

const (
	SelectorZero     SelectorModel = "zero"     // 0.0.0.0/0 both ends (FortiGate/OPNsense/Cisco/PAN)
	SelectorEndpoint SelectorModel = "endpoint" // VTI endpoint /32s (pfSense)
)

// PushTransport is how the collector applies this vendor's config.
type PushTransport string

const (
	PushSSHCLI PushTransport = "ssh_cli"
	PushREST   PushTransport = "rest"
)

// CapabilityDescriptor is the declarative, per-vendor feature/constraint sheet.
// It drives BOTH pre-flight validation AND the wizard UI (options offered =
// intersection of both ends' descriptors), so there is no vendor-specific UI or
// validation branching. Adding a vendor = adding a descriptor + templates.
type CapabilityDescriptor struct {
	Vendor      string       `json:"vendor"`
	IKEVersions []IKEVersion `json:"ike_versions"`
	Modes       []Mode       `json:"modes"`

	Encryption []Encryption `json:"encryption"`
	Integrity  []Integrity  `json:"integrity"`
	PRF        []PRF        `json:"prf"`
	DHGroups   []DHGroup    `json:"dh_groups"`

	PFS      bool `json:"pfs"`
	MSSClamp bool `json:"mss_clamp"`

	// MaxTunnelNameLen bounds the generated object name (FortiGate phase1-iface
	// is 15 chars). 0 = unbounded.
	MaxTunnelNameLen int `json:"max_tunnel_name_len"`
	// RequiresFirewallPolicy: the driver must emit a pass rule/policy or traffic
	// is dropped (OPNsense Connections, Palo Alto).
	RequiresFirewallPolicy bool `json:"requires_firewall_policy"`
	// UsesLANIface: the driver names the inside interface(s) in the rules it
	// emits, so the operator must choose them. False for a vendor whose rules are
	// interface-agnostic — OPNsense's are floating (interface: "") and scoped by
	// subnet, so asking for a LAN interface there requests a value nothing reads.
	UsesLANIface bool `json:"uses_lan_iface"`
	// AutoObjects the driver injects that the operator would otherwise forget
	// (e.g. "blackhole_route", "firewall_policy") — surfaced in preview.
	AutoObjects []string `json:"auto_objects"`

	SelectorModel   SelectorModel `json:"selector_model"`
	IDTypes         []IDType      `json:"id_types"`
	PushTransport   PushTransport `json:"push_transport"`
	RendererName    string        `json:"renderer_name"`
	TemplateVersion string        `json:"template_version"`
}

func (d CapabilityDescriptor) supportsEnc(e Encryption) bool { return containsEnc(d.Encryption, e) }
func (d CapabilityDescriptor) supportsDH(g DHGroup) bool     { return containsDH(d.DHGroups, g) }
func (d CapabilityDescriptor) supportsMode(m Mode) bool      { return containsMode(d.Modes, m) }
func (d CapabilityDescriptor) supportsIKE(v IKEVersion) bool { return containsIKE(d.IKEVersions, v) }
func (d CapabilityDescriptor) supportsInteg(i Integrity) bool {
	return i == IntegrityNone || containsInteg(d.Integrity, i)
}
func (d CapabilityDescriptor) supportsPRF(p PRF) bool { return containsPRF(d.PRF, p) }

func containsInteg(s []Integrity, i Integrity) bool {
	for _, x := range s {
		if x == i {
			return true
		}
	}
	return false
}
func containsPRF(s []PRF, p PRF) bool {
	for _, x := range s {
		if x == p {
			return true
		}
	}
	return false
}

// Intersect returns the capabilities BOTH vendors support — the exact option set
// the wizard may offer for a tunnel between them (so it never presents a choice
// one end can't honor). Vendor/renderer-specific scalar fields are left zero;
// only the negotiable sets + booleans are meaningful on the result.
func Intersect(a, b CapabilityDescriptor) CapabilityDescriptor {
	out := CapabilityDescriptor{
		Vendor:           a.Vendor + "+" + b.Vendor,
		PFS:              a.PFS && b.PFS,
		MSSClamp:         a.MSSClamp && b.MSSClamp,
		SelectorModel:    a.SelectorModel, // informational; render uses each end's own
		MaxTunnelNameLen: minNonZero(a.MaxTunnelNameLen, b.MaxTunnelNameLen),
	}
	for _, v := range a.IKEVersions {
		if containsIKE(b.IKEVersions, v) {
			out.IKEVersions = append(out.IKEVersions, v)
		}
	}
	for _, m := range a.Modes {
		if containsMode(b.Modes, m) {
			out.Modes = append(out.Modes, m)
		}
	}
	for _, e := range a.Encryption {
		if containsEnc(b.Encryption, e) {
			out.Encryption = append(out.Encryption, e)
		}
	}
	for _, in := range a.Integrity {
		if containsInteg(b.Integrity, in) {
			out.Integrity = append(out.Integrity, in)
		}
	}
	for _, p := range a.PRF {
		if containsPRF(b.PRF, p) {
			out.PRF = append(out.PRF, p)
		}
	}
	for _, g := range a.DHGroups {
		if containsDH(b.DHGroups, g) {
			out.DHGroups = append(out.DHGroups, g)
		}
	}
	for _, t := range a.IDTypes {
		if containsIDType(b.IDTypes, t) {
			out.IDTypes = append(out.IDTypes, t)
		}
	}
	return out
}

func minNonZero(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

func containsIDType(s []IDType, t IDType) bool {
	for _, x := range s {
		if x == t {
			return true
		}
	}
	return false
}

// ApplyStepKind distinguishes a CLI text block from a structured HTTP API call —
// so a FortiGate CLI script and an OPNsense REST batch are the SAME abstraction.
type ApplyStepKind string

const (
	StepSSHCLI  ApplyStepKind = "ssh_cli"
	StepHTTPAPI ApplyStepKind = "http_api"
)

// ApplyStep is one unit of config the collector applies. Exactly one of the CLI
// or HTTP fields is populated per Kind. Description is human-facing (shown in
// preview); it must never contain the PSK.
//
// CaptureAs and the <uuid:NAME> token convention support UUID-chained vendors
// (OPNsense): a create step with CaptureAs="conn" means "after this returns 2xx,
// read the device-assigned uuid from the response and register it under token
// `conn`"; a later step referencing "<uuid:conn>" in its Path/Body has that token
// substituted with the captured value BEFORE the request is sent. Both CaptureAs
// and the substitution happen on the collector AFTER checksum-verify; neither is
// part of ChecksumSteps (Description/CaptureAs are excluded), so the operator-
// approved template is what is checksummed and only opaque device IDs fill the
// documented placeholder slots. FortiGate uses neither (no tokens, no CaptureAs)
// so its steps are byte-identical to before.
type ApplyStep struct {
	Kind        ApplyStepKind `json:"kind"`
	Description string        `json:"description"`

	// SSH_CLI
	CLI string `json:"cli,omitempty"`

	// HTTP_API
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Body   string `json:"body,omitempty"`

	// CaptureAs names the token to bind to this create's returned device uuid
	// (empty = capture nothing). NOT part of ChecksumSteps.
	CaptureAs string `json:"capture_as,omitempty"`
}

// ArtifactKind labels what an Artifact does, for ordering + rollback.
type ArtifactKind string

const (
	ArtifactApply  ArtifactKind = "apply"
	ArtifactRemove ArtifactKind = "remove"
	ArtifactStatus ArtifactKind = "status"
)

// Artifact is the rendered, ready-to-apply config for ONE end. The collector
// checksum-verifies before applying exactly these bytes — so the preview the
// operator approved is provably what runs.
type Artifact struct {
	Vendor          string       `json:"vendor"`
	Kind            ArtifactKind `json:"kind"`
	Steps           []ApplyStep  `json:"steps"`
	Checksum        string       `json:"checksum"`
	TemplateVersion string       `json:"template_version"`
	// PreviewText is a human-readable rendering (native syntax) for the wizard
	// preview pane; it has the PSK REDACTED and is not what gets applied.
	PreviewText string `json:"preview_text"`
	// AutoObjects lists the auto-injected objects (routes/policies/MSS) surfaced
	// in preview so the operator sees what changes forwarding.
	AutoObjects []string `json:"auto_objects,omitempty"`
}

// ProbeStep is a read-only command the collector runs to read SA state.
type ProbeStep struct {
	Kind   ApplyStepKind `json:"kind"`
	CLI    string        `json:"cli,omitempty"`
	Method string        `json:"method,omitempty"`
	Path   string        `json:"path,omitempty"`
}

// SAState is the normalized liveness of one SA layer.
type SAState string

const (
	SAUp      SAState = "up"
	SADown    SAState = "down"
	SAUnknown SAState = "unknown"
)

// TunnelStatus is the vendor-normalized result of a StatusProbe.
type TunnelStatus struct {
	IKE      SAState `json:"ike"`
	Child    SAState `json:"child"`
	RawError string  `json:"raw_error,omitempty"`
}

// VendorDriver renders and reads an intent for one vendor. All methods are pure
// (no I/O): Render/RenderRemove build Artifacts; StatusProbe returns the
// commands to run; ParseStatus interprets their raw output. The collector does
// the I/O.
type VendorDriver interface {
	Capabilities() CapabilityDescriptor
	Render(v RenderView) (Artifact, error)
	RenderRemove(v RenderView) (Artifact, error)
	StatusProbe(v RenderView) []ProbeStep
	// ParseStatus interprets the raw device document the collector fetched with
	// StatusProbe's steps. It MUST be tunnel-aware (v carries the intent): a
	// device hosts many tunnels, so a bare "any tunnel is up" check would
	// false-up. When the document can't be matched to THIS tunnel with
	// confidence, return SAUnknown — never a guessed up/down (C2b-2b).
	ParseStatus(raw string, v RenderView) (TunnelStatus, error)
	// PreflightProbe returns the READ-ONLY REST GETs the collector runs before a
	// deploy: an auth/version check plus reads of the exact objects a deploy
	// would create, so name/VTI/reqid collisions surface without any write. Each
	// step's Path is checked against the collision-detection contract in the
	// collector; steps are HTTP GETs only and MUST never mutate device state.
	PreflightProbe(v RenderView) []PreflightStep
	// AdvisoryProbe returns READ-ONLY GETs whose bodies feed Advisories. It is
	// DELIBERATELY separate from PreflightProbe: PreflightProbe's steps are also
	// the deploy saga's collision-precheck (an ExpectAbsent hit ABORTS the write),
	// so advisory reads live on their own method and the deploy path never sees
	// them. That makes "an advisory can never block a deploy" structural rather
	// than a property of how the collector happens to interpret a flag.
	AdvisoryProbe(v RenderView) []PreflightStep
	// Advisories turns the AdvisoryProbe bodies (keyed by the step's Check) into
	// NON-BLOCKING findings. Vendor parsing lives here, server-side, mirroring
	// StatusProbe/ParseStatus — the collector stays a dumb transport. A body that
	// is missing (older collector), empty, or unparseable yields NO advisory: this
	// must never invent a warning it cannot substantiate.
	Advisories(v RenderView, bodies map[string]string) []Advisory
}

// Discoverer is implemented by the vendors whose objects can be LOCATED on the
// device by owner tag.
//
// It exists for the vendors whose remove addresses objects by their
// device-assigned UUID (OPNsense). When the server has lost those UUIDs — the
// apply command's result was pruned, or the apply never reported — the only
// way to clean the device is to ASK the device what it holds.
//
// FortiGate deliberately does NOT implement it: its remove is self-proving
// (GET-before-DELETE by the deterministic mkey), so it never needed a UUID in
// the first place and there is nothing to discover.
type Discoverer interface {
	// Discovery returns the READ-ONLY searches that find this tunnel's objects
	// on the device, with the fields that identify them.
	Discovery(v RenderView) []DiscoverStep
}

// DiscoverStep is one read-only search that locates a tunnel's objects on the
// device.
//
// The device is the source of truth here: the server may have lost the UUIDs
// the apply captured, while the objects are still on the box. Every object the
// deploy created carries the tunnel's NAME as its description (the owner tag
// the apply wrote), so a search by owner tag finds them.
//
// Match are the ADDITIONAL fields that must equal the tunnel's expected
// values — the exact description PLUS the selectors. A foreign object that
// happens to share the name is not ours.
type DiscoverStep struct {
	// Token is the capture name this search resolves ("conn", "psk",
	// "rule_out_0"). It matches the <uuid:NAME> tokens in the remove steps, so
	// a discovered uuid drops straight into the removal.
	Token string `json:"token"`
	// ObjectType labels the object kind in the operator's report.
	ObjectType string `json:"object_type"`
	// Path is the read-only GET endpoint to search.
	Path string `json:"path"`
	// Match are the row fields that must equal these values, beyond the
	// description (which always matches the tunnel's name).
	Match map[string]string `json:"match,omitempty"`
}

// PreflightStep is one read-only check the collector performs before a deploy.
// Check names the semantic (auth / phase1 / phase2 / vti / connection) so the
// collector can turn the raw GET result into a structured finding; ExpectAbsent
// = a non-empty/200 result is a COLLISION (an object we intended to create
// already exists), whereas the auth/version checks expect success.
//
// ReturnBody asks the collector to echo the (size-capped) response body back in
// the report so the SERVER can parse it; it is only set on AdvisoryProbe steps.
// A collector predating the field simply omits the body and the advisory is
// skipped — additive, so no wire-version bump is needed.
type PreflightStep struct {
	Check        string `json:"check"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	ExpectAbsent bool   `json:"expect_absent"`
	ReturnBody   bool   `json:"return_body,omitempty"`
}

// Advisory is a NON-BLOCKING preflight finding: something already on the device
// that will degrade or defeat the tunnel, but that is the operator's call to
// resolve — never grounds to refuse a deploy. Distinct from a Finding (which can
// be blocking) and from a collision (which aborts the apply saga).
type Advisory struct {
	Check   string `json:"check"`             // the AdvisoryProbe step that produced it
	Title   string `json:"title"`             // one-line summary
	Detail  string `json:"detail,omitempty"`  // the concrete device state observed
	Remedy  string `json:"remedy,omitempty"`  // what the operator can do about it
	Subject string `json:"subject,omitempty"` // the object/prefix concerned
}

// Guarder is implemented by the vendors whose deploy can lock the collector
// out of the device's own management API.
//
// WHY: on FortiOS 7.6.1+ `ike-tcp-port` defaults to 443, and TCP 443 arriving
// at an interface that is an IPsec local gateway is handed to the IKE daemon,
// not the HTTPS admin. A phase1 on the interface that carries the management
// address therefore kills the REST API the moment it is written — and with it
// the rollback, which needs that same API (fwm-t13/fwm-t14, 2026-11-29). The
// deploy cannot detect it afterwards (its verify GETs still pass); it has to be
// refused BEFORE the write.
//
// It is a separate interface — not AdvisoryProbe — so "an advisory can never
// block a deploy" stays structural: GuardProbe's steps ride the preflight
// command beside the advisory reads, are never ExpectAbsent and never reach
// the collector's collision precheck, and only Guards' Blockers can refuse a
// deploy (DeployIPSecTunnel evaluates them server-side).
type Guarder interface {
	// GuardProbe returns READ-ONLY ReturnBody GETs whose results feed Guards.
	// Their Check names must be unique and disjoint from PreflightProbe's.
	GuardProbe(v RenderView) []PreflightStep
	// Guards evaluates the GuardProbe reads against the CURRENT intent. It must
	// fail closed: a read it cannot use yields a Blocker unless the lockout is
	// excluded by another read.
	Guards(v RenderView, in GuardInput) GuardResult
}

// GuardInput is what Guards decides from.
type GuardInput struct {
	// Reads holds each GuardProbe step's outcome keyed by its Check. A step
	// with no row in the collector report is absent from the map.
	Reads map[string]GuardRead
	// Mgmt is the address and port the collector dials for this device.
	Mgmt MgmtAccess
	// OSVersion is the firmware version the preflight auth step reported
	// (e.g. "v7.6.8"); empty when unknown.
	OSVersion string
	// OldCollector is true when the report carries no body on ANY ReturnBody
	// row while at least one of them answered 2xx — a collector that predates
	// ReturnBody (1.3.29) and echoes nothing.
	OldCollector bool
}

// GuardRead is one GuardProbe step's outcome as the collector reported it.
type GuardRead struct {
	StatusCode int
	Body       string
	Note       string
}

// MgmtAccess is the host and port the collector uses to reach the device API.
type MgmtAccess struct {
	Host string
	Port int
}

// Blocker codes. A blocker refuses a deploy (HTTP 409).
const (
	// BlockerIKETCPLockout: the deploy WOULD lock the API out.
	BlockerIKETCPLockout = "ike_tcp_lockout"
	// BlockerLockoutUndecidable: the reads cannot rule the lockout out.
	BlockerLockoutUndecidable = "lockout_undecidable"
	// BlockerPreflightRequired: no usable, fresh preflight for this end.
	BlockerPreflightRequired = "preflight_required"
)

// Blocker is a BLOCKING pre-deploy finding. Same shape as Advisory plus a
// machine-readable Code the UIs act on (e.g. offering "Run preflight").
type Blocker struct {
	Code    string `json:"code"`
	Check   string `json:"check,omitempty"`
	Title   string `json:"title"`
	Detail  string `json:"detail,omitempty"`
	Remedy  string `json:"remedy,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// GuardResult is what Guards returns: blockers refuse the deploy; advisories
// are shown beside the preflight's other advisories and never block.
type GuardResult struct {
	Blockers   []Blocker
	Advisories []Advisory
}

// ManualCleanup is implemented by the vendors that can render a stored remove
// snapshot as device CLI, for the operator to paste when the API is
// unreachable (the IKE-TCP lockout above leaves SSH working).
type ManualCleanup interface {
	// RemoveCLI renders steps (the deploy's stored remove snapshot) as CLI.
	// confirmed holds only objects this deploy created and prechecked absent;
	// verifyFirst holds every other key the remove sweeps, which the operator
	// must confirm belongs to this tunnel before deleting.
	RemoveCLI(v RenderView, steps []ApplyStep) (confirmed, verifyFirst string)
	// RemoveCLIAll renders every step as verify-first (an apply whose outcome
	// is partial or unknown cannot vouch for any key).
	RemoveCLIAll(steps []ApplyStep) string
}

var (
	registryMu sync.RWMutex
	registry   = map[string]VendorDriver{}
)

// Register adds a vendor driver. Called from each vendor package's init().
func Register(d VendorDriver) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[d.Capabilities().Vendor] = d
}

// Driver returns the registered driver for a vendor, or (nil,false).
func Driver(vendor string) (VendorDriver, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	d, ok := registry[vendor]
	return d, ok
}

// Vendors returns the sorted list of vendors with a provisioning driver.
func Vendors() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registry))
	for v := range registry {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Capabilities returns a vendor's descriptor, or an error if unregistered.
func Capabilities(vendor string) (CapabilityDescriptor, error) {
	d, ok := Driver(vendor)
	if !ok {
		return CapabilityDescriptor{}, fmt.Errorf("no IPSec provisioning driver for vendor %q", vendor)
	}
	return d.Capabilities(), nil
}

func containsEnc(s []Encryption, e Encryption) bool {
	for _, x := range s {
		if x == e {
			return true
		}
	}
	return false
}
func containsDH(s []DHGroup, g DHGroup) bool {
	for _, x := range s {
		if x == g {
			return true
		}
	}
	return false
}
func containsMode(s []Mode, m Mode) bool {
	for _, x := range s {
		if x == m {
			return true
		}
	}
	return false
}
func containsIKE(s []IKEVersion, v IKEVersion) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
