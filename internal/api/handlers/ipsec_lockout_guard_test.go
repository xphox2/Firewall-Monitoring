package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// The IKE-TCP lockout gate (preflightGuard / DeployIPSecTunnel) and the
// rollback's "unreachable" message + manual-cleanup CLI.

// clearGuardChecks is a preflight report's guard rows that rule the lockout
// out on B alone: ike-tcp-port 4500 differs from both the API port the test
// devices use (4433, makeFortiDevice) and the readable admin-sport 443.
const clearGuardChecks = `{"check":"gd_settings","status_code":200,"ok":true,"body":"{\"results\":{\"ike-tcp-port\":4500}}"},` +
	`{"check":"gd_global","status_code":200,"ok":true,"body":"{\"results\":{\"admin-sport\":443}}"}`

// lockoutGuardChecks is the fwm-t14 shape on 10.0.5.254 (FortiOS v7.6.8,
// confirmed over SSH): port1 holds the management address, ike-tcp-port and
// admin-sport are both the default 443 — so with the API on 443 the guard
// must block.
func lockoutGuardChecks(host, egress string) string {
	iface := `{"results":[{"name":"` + egress + `","type":"physical","mode":"static","ip":"` + host + ` 255.255.255.0","secondaryip":[],"vrrp":[],"management-ip":"0.0.0.0 0.0.0.0","allowaccess":"ping https ssh"}]}`
	return `{"check":"gd_settings","status_code":200,"ok":true,"body":"{\"results\":{\"ike-tcp-port\":443}}"},` +
		`{"check":"gd_global","status_code":200,"ok":true,"body":"{\"results\":{\"admin-sport\":443}}"},` +
		`{"check":"gd_egress","status_code":200,"ok":true,"body":` + strconv.Quote(iface) + `}`
}

func preflightResult(checks string) string {
	return `{"vendor":"fortigate","reachable":true,"auth_ok":true,"os_version":"v7.6.8","conflict":false,"indeterminate":false,"checks":[` +
		`{"check":"auth","path":"/api/v2/monitor/system/status","status_code":200,"ok":true}` +
		func() string {
			if checks == "" {
				return ""
			}
			return "," + checks
		}() + `]}`
}

// seedOpts tunes one seeded preflight.
type seedOpts struct {
	status     string    // command status; default succeeded
	checks     string    // guard rows; default clearGuardChecks
	checksB    string    // end B guard rows when they differ from end A's
	enqueuedAt time.Time // default now
	host       string    // recorded host; default the device's address
	port       int       // recorded port; default the device's API port
	result     string    // full result override
}

// seedPreflight records a preflight for every FortiGate end of the tunnel, as
// PreflightIPSecTunnel would, with the given outcome.
func seedPreflight(t *testing.T, db database.Store, id uint, o seedOpts) {
	t.Helper()
	m, err := db.GetIPSecTunnel(id)
	if err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	if o.status == "" {
		o.status = database.ProbeCommandStatusSucceeded
	}
	if o.checks == "" {
		o.checks = clearGuardChecks
	}
	if o.enqueuedAt.IsZero() {
		o.enqueuedAt = time.Now()
	}
	st := ipsec.PreflightState{EnqueuedAt: o.enqueuedAt.UTC().Format(time.RFC3339)}
	for i, devID := range [2]uint{m.ADeviceID, m.BDeviceID} {
		if devID == 0 {
			continue
		}
		dev, derr := db.GetDevice(devID)
		if derr != nil || dev == nil || dev.Vendor != "fortigate" || dev.ProbeID == nil {
			continue
		}
		cmd := &models.ProbeCommand{ProbeID: *dev.ProbeID, DeviceID: dev.ID, Type: database.ProbeCommandTypeIPSecPreflight, Payload: "{}"}
		if err := db.EnqueueProbeCommand(cmd); err != nil {
			t.Fatalf("enqueue preflight: %v", err)
		}
		if o.status != database.ProbeCommandStatusPending {
			res := o.result
			if res == "" {
				checks := o.checks
				if i == 1 && o.checksB != "" {
					checks = o.checksB
				}
				res = preflightResult(checks)
			}
			if _, _, err := db.CompleteProbeCommand(*dev.ProbeID, cmd.CommandID, o.status, res); err != nil {
				t.Fatalf("complete preflight: %v", err)
			}
		}
		host, port := o.host, o.port
		if host == "" {
			host = dev.IPAddress
		}
		if port == 0 {
			port = ipsecAPIPort(dev)
		}
		st.Ends = append(st.Ends, ipsec.PreflightEndState{End: i, DeviceID: dev.ID, CommandID: cmd.CommandID, Host: host, Port: port, ProbeID: *dev.ProbeID, TokenFP: ipsecTokenFingerprint(dev.APIToken)})
	}
	blob, _ := json.Marshal(st)
	if err := db.SetIPSecPreflightState(id, string(blob)); err != nil {
		t.Fatalf("set preflight state: %v", err)
	}
}

// seedClearPreflight records a fresh preflight that clears the lockout gate.
func seedClearPreflight(t *testing.T, db database.Store, id uint) {
	t.Helper()
	seedPreflight(t, db, id, seedOpts{})
}

func deployRec(t *testing.T, h *Handler, id uint) *httptest.ResponseRecorder {
	t.Helper()
	c, rec := jsonReq(http.MethodPost, "/x", "")
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.DeployIPSecTunnel(c)
	return rec
}

type blockedBody struct {
	Success bool   `json:"success"`
	Error   string `json:"error"`
	Data    struct {
		Blockers []ipsecDeployBlocker `json:"blockers"`
	} `json:"data"`
}

func noApplyEnqueued(t *testing.T, db *database.Database, probeID uint) {
	t.Helper()
	cmds, _ := db.GetProbeCommands(probeID, 200)
	for _, cmd := range cmds {
		if cmd.Type == database.ProbeCommandTypeIPSecApply {
			t.Fatalf("a refused deploy must enqueue nothing; found apply %s", cmd.CommandID)
		}
	}
}

// guardFixture is a FortiGate⇄FortiGate draft tunnel. End A egresses port1
// (createTunnelRow) and its device address is 10.0.5.254.
func guardFixture(t *testing.T) (*Handler, *database.Database, *models.Probe, uint, *models.Device) {
	t.Helper()
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "10.0.5.254")
	devB := makeFortiDevice(t, db, probe.ID, "203.0.113.10")
	id := createTunnelRow(t, db, "fortigate", "fortigate", devA.ID, devB.ID, 1)
	return h, db, probe, id, devA
}

func wantRefused(t *testing.T, h *Handler, db *database.Database, probe *models.Probe, id uint, code string) blockedBody {
	t.Helper()
	rec := deployRec(t, h, id)
	if rec.Code != http.StatusConflict {
		t.Fatalf("deploy = %d, want 409 (%s)", rec.Code, rec.Body.String())
	}
	var b blockedBody
	if err := json.Unmarshal(rec.Body.Bytes(), &b); err != nil {
		t.Fatalf("decode: %v", err)
	}
	found := false
	for _, bl := range b.Data.Blockers {
		if bl.Code == code {
			found = true
		}
	}
	if !found {
		t.Fatalf("want a %q blocker, got %+v", code, b.Data.Blockers)
	}
	if b.Error == "" || !strings.Contains(b.Error, "deploy refused") {
		t.Errorf("the 409 error must spell the refusal out, got %q", b.Error)
	}
	noApplyEnqueued(t, db, probe.ID)
	return b
}

func TestDeployGate_Lockout_409(t *testing.T) {
	h, db, probe, id, devA := guardFixture(t)
	if err := db.Gorm().Model(devA).Update("api_port", 443).Error; err != nil {
		t.Fatal(err)
	}
	seedPreflight(t, db, id, seedOpts{checks: lockoutGuardChecks("10.0.5.254", "port1"), checksB: clearGuardChecks})
	b := wantRefused(t, h, db, probe, id, ipsec.BlockerIKETCPLockout)
	if b.Data.Blockers[0].End != 0 {
		t.Errorf("the lockout is end A's, got end %d", b.Data.Blockers[0].End)
	}
}

func TestDeployGate_Undecidable_409(t *testing.T) {
	h, db, probe, id, devA := guardFixture(t)
	if err := db.Gorm().Model(devA).Update("api_port", 443).Error; err != nil {
		t.Fatal(err)
	}
	// ike-tcp-port 443 == API port, but the interface reads are missing.
	seedPreflight(t, db, id, seedOpts{checks: `{"check":"gd_settings","status_code":200,"ok":true,"body":"{\"results\":{\"ike-tcp-port\":443}}"},` +
		`{"check":"gd_egress","status_code":403,"ok":false}`})
	wantRefused(t, h, db, probe, id, ipsec.BlockerLockoutUndecidable)
}

func TestDeployGate_PreflightRequired_409(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, db *database.Database, id uint, dev *models.Device)
	}{
		{"no preflight", func(*testing.T, *database.Database, uint, *models.Device) {}},
		{"pending", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedPreflight(t, db, id, seedOpts{status: database.ProbeCommandStatusPending})
		}},
		{"failed", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedPreflight(t, db, id, seedOpts{status: database.ProbeCommandStatusFailed, result: "boom"})
		}},
		{"older than an hour", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedPreflight(t, db, id, seedOpts{enqueuedAt: time.Now().Add(-61 * time.Minute)})
		}},
		{"start time in the future", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedPreflight(t, db, id, seedOpts{enqueuedAt: time.Now().Add(2 * time.Hour)})
		}},
		{"unparseable enqueued_at", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedClearPreflight(t, db, id)
			row, _ := db.GetIPSecTunnel(id)
			var st ipsec.PreflightState
			_ = json.Unmarshal([]byte(row.PreflightJSON), &st)
			st.EnqueuedAt = "yesterday-ish"
			blob, _ := json.Marshal(st)
			_ = db.SetIPSecPreflightState(id, string(blob))
		}},
		{"old-format report (no guard rows)", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedPreflight(t, db, id, seedOpts{result: preflightResult("")})
		}},
		{"device reassigned", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedClearPreflight(t, db, id)
			row, _ := db.GetIPSecTunnel(id)
			var st ipsec.PreflightState
			_ = json.Unmarshal([]byte(row.PreflightJSON), &st)
			st.Ends[0].DeviceID = 99999
			blob, _ := json.Marshal(st)
			_ = db.SetIPSecPreflightState(id, string(blob))
		}},
		{"device address edited", func(t *testing.T, db *database.Database, id uint, dev *models.Device) {
			seedClearPreflight(t, db, id)
			if err := db.Gorm().Model(dev).Update("ip_address", "10.0.5.253").Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"device API port edited", func(t *testing.T, db *database.Database, id uint, dev *models.Device) {
			seedClearPreflight(t, db, id)
			if err := db.Gorm().Model(dev).Update("api_port", 8443).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"record from before host/port existed", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedClearPreflight(t, db, id)
			row, _ := db.GetIPSecTunnel(id)
			var st ipsec.PreflightState
			_ = json.Unmarshal([]byte(row.PreflightJSON), &st)
			for i := range st.Ends {
				st.Ends[i].Host, st.Ends[i].Port = "", 0
			}
			blob, _ := json.Marshal(st)
			_ = db.SetIPSecPreflightState(id, string(blob))
		}},
		{"device moved to another collector", func(t *testing.T, db *database.Database, id uint, dev *models.Device) {
			seedClearPreflight(t, db, id)
			other := &models.Probe{Name: "other-collector", RegistrationKey: "other-collector-key"}
			if err := db.Gorm().Create(other).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Gorm().Model(dev).Update("probe_id", other.ID).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"device API token changed (maybe another VDOM)", func(t *testing.T, db *database.Database, id uint, dev *models.Device) {
			seedClearPreflight(t, db, id)
			dev.APIToken = "a-different-token"
			if err := db.Gorm().Save(dev).Error; err != nil {
				t.Fatal(err)
			}
		}},
		{"record from before collector/token binding existed", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedClearPreflight(t, db, id)
			row, _ := db.GetIPSecTunnel(id)
			var st ipsec.PreflightState
			_ = json.Unmarshal([]byte(row.PreflightJSON), &st)
			for i := range st.Ends {
				st.Ends[i].TokenFP = ""
			}
			blob, _ := json.Marshal(st)
			_ = db.SetIPSecPreflightState(id, string(blob))
		}},
		{"truncated stored result", func(t *testing.T, db *database.Database, id uint, _ *models.Device) {
			seedClearPreflight(t, db, id)
			row, _ := db.GetIPSecTunnel(id)
			var st ipsec.PreflightState
			_ = json.Unmarshal([]byte(row.PreflightJSON), &st)
			if err := db.Gorm().Model(&models.ProbeCommand{}).Where("command_id = ?", st.Ends[0].CommandID).
				Update("result", `{"checks":[`+"\n[truncated: result exceeded the stored-result cap]").Error; err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, db, probe, id, devA := guardFixture(t)
			tc.setup(t, db, id, devA)
			wantRefused(t, h, db, probe, id, ipsec.BlockerPreflightRequired)
		})
	}
}

// An egress edited after the preflight: the stored egress read names the OLD
// interface, so the driver cannot use it and the gate fails closed.
func TestDeployGate_EgressEditedAfterPreflight_409(t *testing.T) {
	h, db, probe, id, devA := guardFixture(t)
	if err := db.Gorm().Model(devA).Update("api_port", 443).Error; err != nil {
		t.Fatal(err)
	}
	// Preflight read port3 (not carrying the host) with ike 443: A false then.
	other := `{"results":[{"name":"port9","type":"physical","mode":"static","ip":"10.0.5.254 255.255.255.0"}]}`
	egress3 := `{"results":[{"name":"port3","type":"physical","mode":"static","ip":"203.0.113.77 255.255.255.0"}]}`
	seedPreflight(t, db, id, seedOpts{checks: `{"check":"gd_settings","status_code":200,"ok":true,"body":"{\"results\":{\"ike-tcp-port\":443}}"},` +
		`{"check":"gd_global","status_code":200,"ok":true,"body":"{\"results\":{\"admin-sport\":443}}"},` +
		`{"check":"gd_egress","status_code":200,"ok":true,"body":` + strconv.Quote(egress3) + `},` +
		`{"check":"gd_ifaces","status_code":200,"ok":true,"body":` + strconv.Quote(other) + `}`})
	// The tunnel's end A egresses port1 (createTunnelRow), not the port3 read.
	wantRefused(t, h, db, probe, id, ipsec.BlockerLockoutUndecidable)
}

// Settings unreadable (403) but the host proven on another interface: A is
// false, so the deploy proceeds.
func TestDeployGate_SettingsForbidden_HostElsewhere_200(t *testing.T) {
	h, db, _, id, _ := guardFixture(t)
	egress := `{"results":[{"name":"port1","type":"physical","mode":"static","ip":"203.0.113.1 255.255.255.0"}]}`
	table := `{"results":[{"name":"port1","type":"physical","mode":"static","ip":"203.0.113.1 255.255.255.0"},{"name":"port3","type":"physical","mode":"static","ip":"10.0.5.254 255.255.255.0"}]}`
	seedPreflight(t, db, id, seedOpts{checks: `{"check":"gd_settings","status_code":403,"ok":false},` +
		`{"check":"gd_global","status_code":403,"ok":false},` +
		`{"check":"gd_egress","status_code":200,"ok":true,"body":` + strconv.Quote(egress) + `},` +
		`{"check":"gd_ifaces","status_code":200,"ok":true,"body":` + strconv.Quote(table) + `}`, checksB: clearGuardChecks})
	if rec := deployRec(t, h, id); rec.Code != http.StatusOK {
		t.Fatalf("deploy = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

func TestDeployGate_Clear_200(t *testing.T) {
	h, db, _, id, _ := guardFixture(t)
	seedClearPreflight(t, db, id)
	if rec := deployRec(t, h, id); rec.Code != http.StatusOK {
		t.Fatalf("deploy = %d, want 200 (%s)", rec.Code, rec.Body.String())
	}
}

// The OPNsense end has no guard: an OPNsense⇄FortiGate tunnel needs a
// preflight for its FortiGate end only.
func TestDeployGate_OPNsenseEndUnaffected(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	id := createTunnelRow(t, db, "fortigate", "opnsense", devA.ID, 0, 1)
	seedClearPreflight(t, db, id)
	rec := deployRec(t, h, id)
	var b blockedBody
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	for _, bl := range b.Data.Blockers {
		if bl.End == 1 {
			t.Fatalf("the OPNsense end must never carry a lockout blocker: %+v", bl)
		}
	}
}

// The gate runs AFTER the deploy-record check: a tunnel already deploying
// keeps its existing message, whatever its preflight says.
func TestDeployGate_AfterDeployRecordCheck(t *testing.T) {
	h, _, _, id, _ := guardFixture(t)
	if _, code := deployReq(t, h, id); code != http.StatusOK {
		t.Fatalf("first deploy = %d", code)
	}
	rec := deployRec(t, h, id)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "active deploy record") {
		t.Fatalf("second deploy = %d %s, want the deploy-record 409", rec.Code, rec.Body.String())
	}
}

// --- preflight report -----------------------------------------------------

func preflightGET(t *testing.T, h *Handler, id uint) []struct {
	End        int              `json:"end"`
	Status     string           `json:"status"`
	Blockers   []ipsec.Blocker  `json:"blockers"`
	Advisories []ipsec.Advisory `json:"advisories"`
} {
	t.Helper()
	c, rec := jsonReq(http.MethodGet, "/x", "")
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.GetIPSecPreflightResult(c)
	if !strings.Contains(rec.Body.String(), `"blockers":[`) {
		t.Errorf("blockers must always be a JSON list: %s", rec.Body.String())
	}
	var resp struct {
		Data struct {
			Ends []struct {
				End        int              `json:"end"`
				Status     string           `json:"status"`
				Blockers   []ipsec.Blocker  `json:"blockers"`
				Advisories []ipsec.Advisory `json:"advisories"`
			} `json:"ends"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return resp.Data.Ends
}

func TestPreflightReport_ShowsLockoutBlocker(t *testing.T) {
	h, db, _, id, devA := guardFixture(t)
	if err := db.Gorm().Model(devA).Update("api_port", 443).Error; err != nil {
		t.Fatal(err)
	}
	seedPreflight(t, db, id, seedOpts{checks: lockoutGuardChecks("10.0.5.254", "port1"), checksB: clearGuardChecks})
	ends := preflightGET(t, h, id)
	if len(ends[0].Blockers) != 1 || ends[0].Blockers[0].Code != ipsec.BlockerIKETCPLockout {
		t.Fatalf("end A blockers = %+v, want one ike_tcp_lockout", ends[0].Blockers)
	}
}

// A running preflight shows no blocker: the panel must not flash red mid-run.
func TestPreflightReport_PendingShowsNoBlocker(t *testing.T) {
	h, db, _, id, _ := guardFixture(t)
	seedPreflight(t, db, id, seedOpts{status: database.ProbeCommandStatusPending})
	for _, e := range preflightGET(t, h, id) {
		if len(e.Blockers) != 0 {
			t.Fatalf("end %d is still running, yet shows blockers %+v", e.End, e.Blockers)
		}
	}
}

// A preflight that failed must show the same "run preflight" blocker the
// deploy 409 gives, not an empty panel that looks clear.
func TestPreflightReport_FailedShowsPreflightRequired(t *testing.T) {
	h, db, _, id, _ := guardFixture(t)
	seedPreflight(t, db, id, seedOpts{status: database.ProbeCommandStatusFailed, result: "boom"})
	ends := preflightGET(t, h, id)
	if len(ends[0].Blockers) != 1 || ends[0].Blockers[0].Code != ipsec.BlockerPreflightRequired {
		t.Fatalf("end A blockers = %+v, want one preflight_required", ends[0].Blockers)
	}
}

// --- rollback: unreachable message + manual-cleanup CLI ---------------------

// allUnreachableRemove is the fwm-t14 remove report on .254: six steps, none
// reached the API.
func allUnreachableRemove(name string) string {
	paths := []string{
		"/api/v2/cmdb/firewall/policy/42901", "/api/v2/cmdb/firewall/policy/42900",
		"/api/v2/cmdb/router/static/42801", "/api/v2/cmdb/router/static/42800",
		"/api/v2/cmdb/vpn.ipsec/phase2-interface/" + name, "/api/v2/cmdb/vpn.ipsec/phase1-interface/" + name,
	}
	steps := make([]string, 0, len(paths))
	for _, p := range paths {
		steps = append(steps, `{"op":"remove","path":"`+p+`","status":0,"ok":false,"note":"unreachable: Get \"https://10.0.5.254:443`+p+`\": read tcp 10.0.5.25:52508->10.0.5.254:443: read: connection reset by peer"}`)
	}
	return `{"op":"remove","applied":false,"verified":false,"aborted":false,"conflict":false,"steps_ok":0,"steps_total":6,"steps":[` +
		strings.Join(steps, ",") + `],"error":"one or more objects could not be removed — see steps"}`
}

// rollbackToFailed deploys, settles the applies with applyResult, rolls back,
// completes end A's remove with removeA (end B's removes cleanly) and polls
// to the terminal.
func rollbackToFailed(t *testing.T, applyResult, removeA string) (*Handler, *database.Database, uint) {
	t.Helper()
	h, db, probe, id, _ := advFixture(t)
	st := deployStateOf(t, db, id)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", applyResult)
	}
	advRawPoll(t, h, id)
	if s, _ := advStatus(t, db, id); s == "deploying" {
		t.Fatalf("setup: still deploying")
	}
	if rec := rollbackReq(t, h, id); rec.Code != http.StatusOK {
		// An aborted apply auto-rolls back; a failed one may already be rolling back.
		if s, _ := advStatus(t, db, id); s != "rolling_back" {
			t.Fatalf("rollback = %d (%s)", rec.Code, rec.Body.String())
		}
	}
	st = deployStateOf(t, db, id)
	if st.Rollback == nil {
		t.Fatal("setup: no rollback record")
	}
	for i, e := range st.Rollback.Ends {
		res := `{"op":"remove","applied":true,"verified":false,"steps_ok":6,"steps_total":6}`
		if i == 0 {
			res = removeA
		}
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", res)
	}
	advRawPoll(t, h, id)
	if s, _ := advStatus(t, db, id); s != "rollback_failed" {
		t.Fatalf("setup: status = %q, want rollback_failed", s)
	}
	return h, db, id
}

func manualCleanupOf(t *testing.T, h *Handler, id uint) []ipsecManualCleanup {
	t.Helper()
	body := advRawPoll(t, h, id)
	var resp struct {
		Data struct {
			ManualCleanup []ipsecManualCleanup `json:"manual_cleanup"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !strings.Contains(body, `"manual_cleanup":[`) {
		t.Fatalf("manual_cleanup must always be a list: %s", body)
	}
	return resp.Data.ManualCleanup
}

const fullApply = `{"op":"apply","applied":true,"verified":true,"steps_ok":9,"steps_total":9}`

func TestRollback_AllUnreachable_SaysNothingRemoved_AndOffersCLI(t *testing.T) {
	h, db, id := rollbackToFailed(t, fullApply, allUnreachableRemove("fwm-tN"))
	_, lastErr := advStatus(t, db, id)
	if !strings.Contains(lastErr, "could not be reached (connection reset by peer) and no object was removed") {
		t.Fatalf("last_error = %q, want the unreachable wording", lastErr)
	}
	if strings.Contains(lastErr, "see steps") {
		t.Errorf("the unreachable wording replaces 'see steps': %q", lastErr)
	}
	mc := manualCleanupOf(t, h, id)
	if len(mc) != 1 || mc[0].End != 0 {
		t.Fatalf("manual_cleanup = %+v, want one block for end A", mc)
	}
	if !strings.Contains(mc[0].CLI, "config vpn ipsec phase1-interface") || mc[0].Cause != "connection reset by peer" {
		t.Errorf("a fully applied end gets confirmed CLI: %+v", mc[0])
	}
}

// The collector's real cap shape (40 listed + the rest only counted): still
// wholly unreachable, so the new wording and the cleanup CLI must survive.
func TestRollback_CappedAllUnreachable_SaysNoObjectRemoved(t *testing.T) {
	var listed []string
	for i := 0; i < 40; i++ {
		listed = append(listed, `{"path":"/p`+strconv.Itoa(i)+`","status":0,"note":"unreachable: Get \"x\": read: connection reset by peer"}`)
	}
	res := `{"op":"remove","applied":false,"steps_ok":0,"steps_total":43,"steps_omitted":3,"steps":[` + strings.Join(listed, ",") +
		`],"error":"one or more objects could not be removed — see steps"}`
	h, db, id := rollbackToFailed(t, fullApply, res)
	_, lastErr := advStatus(t, db, id)
	if !strings.Contains(lastErr, "no object was removed") {
		t.Fatalf("last_error = %q, want the unreachable wording past the 40-step cap", lastErr)
	}
	if mc := manualCleanupOf(t, h, id); len(mc) != 1 {
		t.Fatalf("manual_cleanup = %+v, want one block past the 40-step cap", mc)
	}
}

func TestRollback_PartialFailure_KeepsOldWording(t *testing.T) {
	cases := map[string]string{
		"a step succeeded":                         `{"op":"remove","applied":false,"steps_ok":1,"steps_total":2,"steps":[{"path":"/x","status":0,"note":"unreachable: Get \"x\": EOF"}],"error":"one or more objects could not be removed — see steps"}`,
		"listed + omitted do not cover every step": `{"op":"remove","applied":false,"steps_ok":0,"steps_total":41,"steps_omitted":1,"steps":[{"path":"/x","status":0,"note":"unreachable: Get \"x\": EOF"}],"error":"one or more objects could not be removed — see steps"}`,
		"opnsense wording":                         `{"op":"remove","applied":false,"steps_ok":0,"steps_total":1,"steps":[{"path":"/x","status":500,"note":"delete failed: HTTP 500"}],"error":"one or more objects could not be removed — see steps"}`,
	}
	for name, res := range cases {
		t.Run(name, func(t *testing.T) {
			h, db, id := rollbackToFailed(t, fullApply, res)
			_, lastErr := advStatus(t, db, id)
			if strings.Contains(lastErr, "no object was removed") || !strings.Contains(lastErr, "see steps") {
				t.Fatalf("last_error = %q, want today's wording", lastErr)
			}
			if mc := manualCleanupOf(t, h, id); len(mc) != 0 {
				t.Fatalf("no CLI unless the end was wholly unreachable, got %+v", mc)
			}
		})
	}
}

func TestRollback_ManualCleanup_ByApplyOutcome(t *testing.T) {
	t.Run("partial apply → verify first", func(t *testing.T) {
		h, _, id := rollbackToFailed(t, `{"op":"apply","applied":false,"verified":false,"steps_ok":3,"steps_total":9,"error":"write failed"}`, allUnreachableRemove("fwm-tN"))
		mc := manualCleanupOf(t, h, id)
		if len(mc) != 1 || mc[0].CLI != "" || !strings.Contains(mc[0].VerifyFirst, "delete") {
			t.Fatalf("a partial apply puts every key in verify_first: %+v", mc)
		}
	})
	t.Run("collision abort → nothing", func(t *testing.T) {
		h, _, id := rollbackToFailed(t, `{"op":"apply","applied":false,"aborted":true,"conflict":true,"collisions":["/x"],"steps_ok":0,"steps_total":0,"error":"collision"}`, allUnreachableRemove("fwm-tN"))
		if mc := manualCleanupOf(t, h, id); len(mc) != 0 {
			t.Fatalf("an apply aborted on a collision created nothing: %+v", mc)
		}
	})
	t.Run("non-collision abort → verify first", func(t *testing.T) {
		h, _, id := rollbackToFailed(t, `{"op":"apply","applied":false,"aborted":true,"conflict":false,"steps_ok":0,"steps_total":0,"error":"precheck unreachable"}`, allUnreachableRemove("fwm-tN"))
		mc := manualCleanupOf(t, h, id)
		if len(mc) != 1 || mc[0].CLI != "" || mc[0].VerifyFirst == "" {
			t.Fatalf("a non-collision abort cannot vouch for any key: %+v", mc)
		}
	})
}

func TestManualCleanup_PrunedApply_VerifyFirst(t *testing.T) {
	h, db, id := rollbackToFailed(t, fullApply, allUnreachableRemove("fwm-tN"))
	st := deployStateOf(t, db, id)
	advPruneCommand(t, db, st.Ends[0].CommandID)
	mc := manualCleanupOf(t, h, id)
	if len(mc) != 1 || mc[0].CLI != "" || mc[0].VerifyFirst == "" {
		t.Fatalf("a pruned apply result cannot vouch for any key: %+v", mc)
	}
}
