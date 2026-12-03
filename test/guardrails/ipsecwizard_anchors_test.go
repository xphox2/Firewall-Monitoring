package guardrails

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The IPSec wizard anchors each server finding next to the control that caused
// it, instead of dumping everything into one list at the bottom. That contract
// lives across two sides — validation.go emits the code and its end, and
// ui-v2/src/lib/ipsec-wizard.ts maps code to field — and every way it can
// break is SILENT: the finding quietly falls back to the end's or the tunnel's
// own list, which is invisible to a browser walkthrough.
//
// These tests pin the failure modes that produce no error anywhere. The
// client's reading of the end pointer is pinned by
// TestV2IpsecWizardReadsTheFindingEndCorrectly.

// A mapped code that the server never emits is dead weight; the reverse — a real
// per-field code with no mapping — silently falls back to the summary, which is
// the behaviour this whole feature replaced. Codes drift as validation grows, so
// pin the direction that actually hurts: every code in the map must be real.
func TestIPSecWizard_EveryMappedCodeIsEmittedByTheServer(t *testing.T) {
	ts := readRepoFile(t, "ui-v2/src/lib/ipsec-wizard.ts")
	v, err := os.ReadFile("../../internal/ipsec/validation.go")
	if err != nil {
		t.Fatalf("read validation.go: %v", err)
	}
	h, err := os.ReadFile("../../internal/api/handlers/handlers_ipsec.go")
	if err != nil {
		t.Fatalf("read handlers_ipsec.go: %v", err)
	}
	server := string(v) + string(h)

	body := section(t, "ipsec-wizard.ts FINDING_SLOT", ts, "const FINDING_SLOT: Record<string, EndSlot | 'psk'> = {", "};")

	// Every `code: 'slot'` pair, not just the first on each line, so a map
	// that packs several entries per line is still checked in full.
	codeRe := regexp.MustCompile(`([a-z_]+)\s*:\s*'`)
	var dead []string
	for _, m := range codeRe.FindAllStringSubmatch(body, -1) {
		if !strings.Contains(server, `"`+m[1]+`"`) {
			dead = append(dead, m[1])
		}
	}
	sort.Strings(dead)
	if len(dead) > 0 {
		t.Errorf("FINDING_SLOT maps codes the server never emits: %v\n"+
			"These entries are dead — and their presence disguises the fact that the real "+
			"code for that field is unmapped and falling through to the summary.", dead)
	}
}

// The server must actually send what the client anchors on. If Finding loses
// either field the whole mapping degrades to summary-only with nothing failing.
func TestIPSecWizard_FindingCarriesEndAndSubject(t *testing.T) {
	b, err := os.ReadFile("../../internal/ipsec/validation.go")
	if err != nil {
		t.Fatalf("read validation.go: %v", err)
	}
	src := string(b)

	// End must be a POINTER: a plain int makes "end A" (0) and "not set"
	// identical on the wire, which is the same falsy-zero trap one layer down.
	// Matched by regex because gofmt aligns struct fields, so the gap between the
	// name and the type is whatever the widest field in the block dictates.
	if !regexp.MustCompile(`\bEnd\s+\*int\b`).MatchString(src) {
		t.Error("Finding.End must be *int — a value int cannot distinguish end A (0) from unset")
	}
	if !strings.Contains(src, `json:"end,omitempty"`) {
		t.Error(`Finding.End must be tagged json:"end,omitempty"`)
	}
	if !strings.Contains(src, `json:"subject,omitempty"`) {
		t.Error("Finding.Subject must be on the wire: (code, end) alone cannot distinguish " +
			"two mismatches on the same end, so the UI could not tell which lane to paint")
	}
}
