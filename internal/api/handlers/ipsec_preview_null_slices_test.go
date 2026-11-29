package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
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
		t.Fatalf("%s = %s, want a JSON array (null crashes the v2 console)", field, raw)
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

// The stored-tunnel preview (GET /ipsec/tunnels/:id/preview) shares
// renderPreviewEnds, but builds its own response: pin its raw JSON too.
func TestPreviewIPSecTunnel_SendsArrays(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	fw := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	opn := makeOpnsenseDevice(t, db, probe.ID, "198.51.100.7")
	id := createTunnelRow(t, db, "fortigate", "opnsense", fw.ID, opn.ID, 1)

	c, rec := jsonReq(http.MethodGet, "/x", "")
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.PreviewIPSecTunnel(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d, want 200; body: %s", rec.Code, rec.Body.String())
	}
	data := previewRawFields(t, rec.Body.String())
	assertJSONArray(t, "ends", data["ends"])
	assertJSONArray(t, "validation", data["validation"])
}

// The discovery report has the same trap in the same workspace: the v2
// Topology page reads `found.length` and `unresolved.length`, and Found /
// Unresolved were nil for a "none", "failed" or clean report.
func TestIPSecDiscoveryReport_ListsAreNeverNull(t *testing.T) {
	assertLists := func(t *testing.T, name string, rep ipsecDiscoveryReport) {
		t.Helper()
		b, _ := json.Marshal(rep)
		var got map[string]json.RawMessage
		_ = json.Unmarshal(b, &got)
		assertJSONArray(t, name+" found", got["found"])
		assertJSONArray(t, name+" unresolved", got["unresolved"])
	}

	t.Run("none", func(t *testing.T) {
		// No probe was ever run: the report returns before touching the DB.
		rep, err := ipsecDiscoveryReportFor(nil, &models.IPSecTunnel{}, &ipsec.DeployState{}, nil)
		if err != nil || rep.Status != "none" {
			t.Fatalf("precondition: status %q err %v, want none", rep.Status, err)
		}
		assertLists(t, "none", rep)
	})

	t.Run("failed and clean", func(t *testing.T) {
		h, db := setupTestHandler(t)
		probe, _ := setupProbeAndDevice(t, db)
		fw := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
		opn := makeOpnsenseDevice(t, db, probe.ID, "198.51.100.7")
		id := createTunnelRow(t, db, "fortigate", "opnsense", fw.ID, opn.ID, 1)
		deployAndSettle(t, h, db, id, "up")
		if resp := discoverReq(t, h, id); resp.code != http.StatusOK {
			t.Fatalf("discover = %d, want 200; body: %s", resp.code, resp.body)
		}
		st := deployStateOf(t, db, id)
		m, err := db.GetIPSecTunnel(id)
		if err != nil {
			t.Fatal(err)
		}
		intent, err := database.IPSecModelToIntent(m)
		if err != nil {
			t.Fatal(err)
		}

		// The probe's result is gone: "failed" without any outcome.
		missing := st
		missing.DiscoveryCommandID = "no-such-command"
		rep, err := ipsecDiscoveryReportFor(db, m, &missing, intent)
		if err != nil || rep.Status != "failed" {
			t.Fatalf("precondition: status %q err %v, want failed", rep.Status, err)
		}
		assertLists(t, "failed", rep)

		// The device holds nothing of ours: "complete" with nothing found.
		name := id2name(t, db, id)
		result, _ := json.Marshal(map[string]any{
			"steps": []map[string]any{
				{"path": "/api/ipsec/connections/searchConnection", "status": 200, "body": `{"total":0,"rows":[]}`},
				{"path": "/api/ipsec/pre_shared_keys/searchItem", "status": 200, "body": `{"total":0,"rows":[]}`},
				{"path": "/api/firewall/filter/searchRule?searchPhrase=" + name, "status": 200, "body": `{"total":0,"rows":[]}`},
			},
		})
		if _, _, err := db.CompleteProbeCommand(probe.ID, st.DiscoveryCommandID, "succeeded", string(result)); err != nil {
			t.Fatalf("complete the discovery: %v", err)
		}
		c, rec := jsonReq(http.MethodGet, "/x", "")
		c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
		h.GetIPSecDiscovery(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET discover = %d, want 200; body: %s", rec.Code, rec.Body.String())
		}
		data := previewRawFields(t, rec.Body.String())
		if string(data["status"]) != `"complete"` {
			t.Fatalf("precondition: status %s, want complete", data["status"])
		}
		assertJSONArray(t, "clean found", data["found"])
		assertJSONArray(t, "clean unresolved", data["unresolved"])
	})
}
