package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"

	"github.com/gin-gonic/gin"
)

// refusedFindingsBody is the 409 a deploy answers when validation blocks it.
type refusedFindingsBody struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
	Data    struct {
		Validation []ipsec.Finding `json:"validation"`
	} `json:"data"`
}

func decodeRefusedFindings(t *testing.T, body []byte) refusedFindingsBody {
	t.Helper()
	var out refusedFindingsBody
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode 409 body: %v (%s)", err, body)
	}
	return out
}

func hasFinding(fs []ipsec.Finding, code string, sev ipsec.Severity) bool {
	for _, f := range fs {
		if f.Code == code && f.Severity == sev {
			return true
		}
	}
	return false
}

// A validation refusal lists the findings it was decided on, in the preview's
// finding shape, and still writes nothing.
func TestDeploy_ValidationRefusal_CarriesFindings(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	devB := makeFortiDevice(t, db, probe.ID, "203.0.113.10")
	id := createTunnelRow(t, db, "fortigate", "fortigate", devA.ID, devB.ID, 60)
	seedClearPreflight(t, db, id)

	rec := deployRec(t, h, id)
	if rec.Code != http.StatusConflict {
		t.Fatalf("deploy with a blocking finding = %d, want 409", rec.Code)
	}
	body := decodeRefusedFindings(t, rec.Body.Bytes())
	if body.Success || body.Error == "" {
		t.Fatalf("409 must stay an error response with its message: %+v", body)
	}
	if !hasFinding(body.Data.Validation, "too_many_subnets", ipsec.SeverityBlock) {
		t.Fatalf("409 findings = %+v, want the too_many_subnets block", body.Data.Validation)
	}
	for _, f := range body.Data.Validation {
		if f.Code == "too_many_subnets" && (f.End == nil || *f.End != 0) {
			t.Errorf("too_many_subnets must stay anchored to end A, got end %v", f.End)
		}
	}
	noApplyEnqueued(t, db, probe.ID)
}

// The findings are the ones the deploy itself computed — AFTER its identity
// coercion — not the stored tunnel's. A keyid identity on a FortiGate⇄OPNsense
// pair is coerced to an FQDN, and an FQDN must not contain ':'; the stored
// tunnel (what GET /tunnels/:id validates) shows no such finding.
func TestDeploy_ValidationRefusal_FindingsFollowIdentityCoercion(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	devB := makeFortiDevice(t, db, probe.ID, "203.0.113.10")
	id := createTunnelRow(t, db, "fortigate", "opnsense", devA.ID, devB.ID, 1)

	row, err := db.GetIPSecTunnel(id)
	if err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	in, err := database.IPSecModelToIntent(row)
	if err != nil {
		t.Fatalf("to intent: %v", err)
	}
	in.Ends[0].LocalID = ipsec.IKEIdentity{Type: ipsec.IDTypeKeyID, Value: "site:a"}
	upd, err := database.IPSecIntentToModel(in)
	if err != nil {
		t.Fatalf("to model: %v", err)
	}
	upd.ID, upd.Name, upd.Status = row.ID, row.Name, row.Status
	if err := db.UpdateIPSecTunnel(upd); err != nil {
		t.Fatalf("store legacy keyid identity: %v", err)
	}
	seedClearPreflight(t, db, id)

	// The stored tunnel, as GET validates it: no identity finding.
	cg, recG := jsonReq(http.MethodGet, "/x", "")
	cg.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.GetIPSecTunnel(cg)
	if recG.Code != http.StatusOK {
		t.Fatalf("get tunnel = %d", recG.Code)
	}
	var got struct {
		Data struct {
			Validation []ipsec.Finding `json:"validation"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recG.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode get: %v", err)
	}
	if hasFinding(got.Data.Validation, "id_fqdn_charset", ipsec.SeverityBlock) {
		t.Fatalf("precondition: the stored keyid tunnel must not already carry id_fqdn_charset: %+v", got.Data.Validation)
	}

	rec := deployRec(t, h, id)
	if rec.Code != http.StatusConflict {
		t.Fatalf("deploy of a keyid identity with ':' on a FortiGate⇄OPNsense pair = %d, want 409", rec.Code)
	}
	body := decodeRefusedFindings(t, rec.Body.Bytes())
	if !hasFinding(body.Data.Validation, "id_fqdn_charset", ipsec.SeverityBlock) {
		t.Fatalf("409 findings = %+v, want the id_fqdn_charset block the coerced identity raises", body.Data.Validation)
	}
	noApplyEnqueued(t, db, probe.ID)
}
