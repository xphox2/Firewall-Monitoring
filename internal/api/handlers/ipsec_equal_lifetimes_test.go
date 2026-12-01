package handlers

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// 2026-11-30: a wizard-built FortiGate⇄FortiGate tunnel (one end a dial-up
// server, the other behind NAT and the sole initiator) lost its phase 2 exactly
// 3600 s after coming up and stayed down. Its two ends had been saved with
// staggered child lifetimes (3600 / 7200) and its phase 2 had no
// auto-negotiate. Both ends now always get the same lifetime, and an end that
// can initiate keeps its phase 2 up by itself. These pin the handler paths.

// storedLifetimes reads the two child lifetimes straight out of the stored
// intent_json — NOT through the decoder, which equalises them itself and would
// hide a save path that stored a stagger.
func storedLifetimes(t *testing.T, db *database.Database, id uint) [2]int {
	t.Helper()
	var row models.IPSecTunnel
	if err := db.Gorm().First(&row, id).Error; err != nil {
		t.Fatalf("load tunnel %d: %v", id, err)
	}
	var raw struct {
		Ends [2]struct {
			ChildLifetimeSecs int `json:"child_lifetime_secs"`
		} `json:"ends"`
	}
	if err := json.Unmarshal([]byte(row.IntentJSON), &raw); err != nil {
		t.Fatalf("decode stored intent: %v", err)
	}
	return [2]int{raw.Ends[0].ChildLifetimeSecs, raw.Ends[1].ChildLifetimeSecs}
}

// staggeredBody is the create/update body an older wizard build would send.
func staggeredBody(t *testing.T, a, b int) string {
	t.Helper()
	var in ipsec.TunnelIntent
	if err := json.Unmarshal([]byte(ipsecCreateBody()), &in); err != nil {
		t.Fatal(err)
	}
	in.Ends[0].ChildLifetimeSecs, in.Ends[1].ChildLifetimeSecs = a, b
	out, _ := json.Marshal(&in)
	return string(out)
}

func TestIPSecSave_StoresEqualChildLifetimes(t *testing.T) {
	h, db := setupTestHandler(t)

	c, rec := jsonReq(http.MethodPost, "/admin/api/ipsec/tunnels", staggeredBody(t, 7200, 3600))
	h.CreateIPSecTunnel(c)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d (%s)", rec.Code, rec.Body.String())
	}
	id := decodeTunnel(t, rec.Body.Bytes()).Intent.ID
	if got := storedLifetimes(t, db, id); got != [2]int{3600, 3600} {
		t.Fatalf("create stored child lifetimes %v, want [3600 3600]", got)
	}

	cu, recU := jsonReq(http.MethodPut, "/x", staggeredBody(t, 1800, 3600))
	cu.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.UpdateIPSecTunnel(cu)
	if recU.Code != http.StatusOK {
		t.Fatalf("update = %d (%s)", recU.Code, recU.Body.String())
	}
	if got := storedLifetimes(t, db, id); got != [2]int{1800, 1800} {
		t.Fatalf("update stored child lifetimes %v, want [1800 1800]", got)
	}
}

// The stateless preview binds its intent from the request, so it does not pass
// through the stored-intent decoder: it must equalise by itself, or the wizard
// would preview a config the deploy never pushes.
func TestIPSecStatelessPreview_RendersEqualChildLifetimes(t *testing.T) {
	h, _ := setupTestHandler(t)
	in := validPreviewIntent("") // FG end 7200, OPNsense end 3600
	code, _, raw := postPreview(t, h, in)
	if code != http.StatusOK {
		t.Fatalf("preview = %d: %s", code, raw)
	}
	if strings.Contains(raw, "7200") {
		t.Fatalf("the preview still renders the 7200 s stagger:\n%s", raw)
	}
	if !strings.Contains(raw, `keylifeseconds\":3600`) && !strings.Contains(raw, `"keylifeseconds":3600`) {
		t.Fatalf("FortiGate end must render keylifeseconds 3600:\n%s", raw)
	}
}

// THE TEST THAT CARRIES THE FIX. A tunnel STORED with the stagger (the row is
// written directly, as fwm-t15's was by an older build) is deployed: the apply
// payload enqueued for BOTH firewalls must carry keylifeseconds 3600, and
// auto-negotiate only on the end that can initiate.
func TestDeploy_StoredStaggeredTunnel_ShipsEqualLifetimesAndAutoNegotiate(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	devB := makeFortiDevice(t, db, probe.ID, "203.0.113.10")
	id := createTunnelRow(t, db, "fortigate", "fortigate", devA.ID, devB.ID, 1)

	// Rewrite the stored intent to the live shape: policy-based (route-based
	// with a dynamic FortiGate peer is blocked), end A the dial-up server with
	// the SHORT lifetime, end B behind NAT (dynamic) with the long one.
	var row models.IPSecTunnel
	if err := db.Gorm().First(&row, id).Error; err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(row.IntentJSON), &raw); err != nil {
		t.Fatal(err)
	}
	raw["mode"] = string(ipsec.ModePolicyBased)
	ends := raw["ends"].([]any)
	ends[0].(map[string]any)["child_lifetime_secs"] = 3600
	ends[1].(map[string]any)["child_lifetime_secs"] = 7200
	ends[1].(map[string]any)["dynamic"] = true
	blob, _ := json.Marshal(raw)
	if err := db.Gorm().Model(&models.IPSecTunnel{}).Where("id = ?", id).Update("intent_json", string(blob)).Error; err != nil {
		t.Fatal(err)
	}
	if got := storedLifetimes(t, db, id); got != [2]int{3600, 7200} {
		t.Fatalf("fixture: stored lifetimes %v, want the stagger [3600 7200]", got)
	}

	if _, code := deployReq(t, h, id); code != http.StatusOK {
		t.Fatalf("deploy = %d, want 200", code)
	}
	deployed, _ := db.GetIPSecTunnel(id)
	var st ipsec.DeployState
	if err := json.Unmarshal([]byte(deployed.DeployJSON), &st); err != nil {
		t.Fatalf("deploy state: %v", err)
	}
	if len(st.Ends) != 2 {
		t.Fatalf("want 2 deployable ends, got %d", len(st.Ends))
	}
	phase2 := func(end int) string {
		t.Helper()
		cmd, _ := db.GetProbeCommandByCommandID(st.Ends[end].CommandID)
		if cmd == nil {
			t.Fatalf("end %d apply command not enqueued", end)
		}
		var payload ipsecApplyPayload
		if err := json.Unmarshal([]byte(cmd.Payload), &payload); err != nil {
			t.Fatalf("payload: %v", err)
		}
		var bodies []string
		for _, s := range payload.Steps {
			if strings.Contains(s.Path, "phase2-interface") {
				bodies = append(bodies, s.Body)
			}
		}
		if len(bodies) == 0 {
			t.Fatalf("end %d shipped no phase2-interface step", end)
		}
		return strings.Join(bodies, "\n")
	}
	a, b := phase2(0), phase2(1)
	for end, body := range map[string]string{"A (dial-up server)": a, "B (initiator)": b} {
		if !strings.Contains(body, `"keylifeseconds":3600`) || strings.Contains(body, "7200") {
			t.Errorf("end %s must ship keylifeseconds 3600 — the stored 3600/7200 stagger is what "+
				"dropped the tunnel every hour: %s", end, body)
		}
	}
	if strings.Contains(a, "auto-negotiate") {
		t.Errorf("the dial-up server end cannot initiate and must not carry auto-negotiate: %s", a)
	}
	if !strings.Contains(b, `"auto-negotiate":"enable"`) {
		t.Errorf("the initiating end must ship auto-negotiate=enable, or an idle tunnel stays down "+
			"after its first lifetime expiry: %s", b)
	}
}
