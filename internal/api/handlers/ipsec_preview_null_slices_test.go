package handlers

import (
	"encoding/json"
	"testing"

	"firewall-mon/internal/ipsec"
)

// The v2 wizard reads `ends.length`, `validation.length` and
// `auto_objects.length` straight off the preview response. A nil Go slice
// marshals to JSON null, so a blocked intent (no ends) crashed the workspace
// with "Cannot read properties of null (reading 'length')". These tests read the
// RAW JSON: decoding into []any hides the difference between null and [].

func previewRawFields(t *testing.T, body string) map[string]json.RawMessage {
	t.Helper()
	var resp struct {
		Data map[string]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode: %v; body: %s", err, body)
	}
	return resp.Data
}

func assertJSONArray(t *testing.T, field string, raw json.RawMessage) {
	t.Helper()
	if len(raw) == 0 || raw[0] != '[' {
		t.Fatalf("%s = %s, want a JSON array (null crashes the v2 wizard)", field, raw)
	}
}

func TestPreviewIPSecIntent_BlockedIntentSendsEmptyEndsNotNull(t *testing.T) {
	h, _ := setupTestHandler(t)

	in := validPreviewIntent("")
	in.Ends[0].LocalID.Value = "site-a<uuid:evil>" // reserved_token blocks

	code, _, body := postPreview(t, h, in)
	if code != 200 {
		t.Fatalf("status = %d, want 200; body: %s", code, body)
	}
	data := previewRawFields(t, body)
	assertJSONArray(t, "ends", data["ends"])
	assertJSONArray(t, "validation", data["validation"])
	if string(data["ends"]) != "[]" {
		t.Fatalf("ends = %s, want [] behind a blocking finding", data["ends"])
	}
}

func TestPreviewIPSecIntent_RenderedEndsSendArrays(t *testing.T) {
	h, _ := setupTestHandler(t)

	code, _, body := postPreview(t, h, validPreviewIntent(""))
	if code != 200 {
		t.Fatalf("status = %d, want 200; body: %s", code, body)
	}
	data := previewRawFields(t, body)
	assertJSONArray(t, "ends", data["ends"])
	assertJSONArray(t, "validation", data["validation"])
	var ends []map[string]json.RawMessage
	if err := json.Unmarshal(data["ends"], &ends); err != nil || len(ends) != 2 {
		t.Fatalf("precondition: want 2 rendered ends, got %s (err %v)", data["ends"], err)
	}
	for i, e := range ends {
		assertJSONArray(t, "ends["+string(rune('0'+i))+"].auto_objects", e["auto_objects"])
	}
}

// The clean case at the unit level: no findings in, no findings out, and the
// list must still be [] so `validation.length` reads 0 instead of throwing.
func TestRenderPreviewEnds_NoFindingsMarshalsToEmptyArrays(t *testing.T) {
	in := validPreviewIntent(ipsecPreviewPlaceholderPSK)
	caps, err := resolveCaps(&in)
	if err != nil {
		t.Fatal(err)
	}
	ipsec.NormalizeIdentities(&in, caps)
	hydrateDerived(&in)

	for name, findings := range map[string][]ipsec.Finding{
		"clean":   nil,
		"blocked": {{Severity: ipsec.SeverityBlock, Code: "lan_missing", Message: "x"}},
	} {
		previews, out := renderPreviewEnds(&in, findings)
		b, _ := json.Marshal(map[string]any{"ends": previews, "validation": out})
		var got map[string]json.RawMessage
		_ = json.Unmarshal(b, &got)
		assertJSONArray(t, name+" ends", got["ends"])
		assertJSONArray(t, name+" validation", got["validation"])
	}
}
