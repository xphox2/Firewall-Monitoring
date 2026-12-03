package ipsec

// ProfileName is a named best-practice crypto preset. v1 hardcodes these; a
// user-defined crypto_profile table is post-v1.
type ProfileName string

const (
	ProfileModern     ProfileName = "modern"
	ProfileCompatible ProfileName = "compatible"
	ProfileCustom     ProfileName = "custom"
)

// Profile is a full crypto preset (IKE + ESP proposals + lifetimes). Research
// sources: RFC 8221/8247, NSA CNSA/RFC 9206, NIST SP 800-57, BSI TR-02102-3.
type Profile struct {
	Name              ProfileName `json:"name"`
	Label             string      `json:"label"`
	IKEVersion        IKEVersion  `json:"ike_version"`
	IKE               IKEProposal `json:"ike"`
	ESP               ESPProposal `json:"esp"`
	IKELifetimeSecs   int         `json:"ike_lifetime_secs"`
	ChildLifetimeSecs int         `json:"child_lifetime_secs"`
}

// Modern is the default: AES-256-GCM / SHA-384 PRF / DH-20 (ECP-384), PFS on.
// AEAD ⇒ no separate integrity. IKE 24h / child 1h.
var modernProfile = Profile{
	Name:              ProfileModern,
	Label:             "Modern",
	IKEVersion:        IKEv2,
	IKE:               IKEProposal{Enc: EncAES256GCM16, Integ: IntegrityNone, PRF: PRFSHA384, DH: DHGroup20},
	ESP:               ESPProposal{Enc: EncAES256GCM16, Integ: IntegrityNone, PFS: DHGroup20},
	IKELifetimeSecs:   86400,
	ChildLifetimeSecs: 3600,
}

// Compatible is the interop floor: AES-256-CBC / SHA-256 / DH-14 (MODP-2048).
var compatibleProfile = Profile{
	Name:              ProfileCompatible,
	Label:             "Compatible",
	IKEVersion:        IKEv2,
	IKE:               IKEProposal{Enc: EncAES256CBC, Integ: IntegritySHA256, PRF: PRFSHA256, DH: DHGroup14},
	ESP:               ESPProposal{Enc: EncAES256CBC, Integ: IntegritySHA256, PFS: DHGroup14},
	IKELifetimeSecs:   86400,
	ChildLifetimeSecs: 3600,
}

// Presets returns the built-in profiles, Modern first then Compatible (Custom
// is caller-supplied).
func Presets() []Profile { return []Profile{modernProfile, compatibleProfile} }
