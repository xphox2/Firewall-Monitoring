package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"testing"

	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// TestIPSecFramesGolden records the REAL server frames the V2 progress panel
// reads, into ui-v2/src/lib/__fixtures__/ipsec-frames.golden.json.
//
// WHY: the panel's unit tests and Playwright mocks used hand-written copies of
// these frames, so a change to the server's shape could pass both suites
// while breaking the panel. The client tests now read THIS file, and this test
// fails whenever the server's frames stop matching it — a shape change has to
// update the fixture, and the client tests then run against the new shape.
//
// Regenerate with:
//
//	UPDATE_GOLDEN=1 go test ./internal/api/handlers -run TestIPSecFramesGolden
func TestIPSecFramesGolden(t *testing.T) {
	frames := map[string]json.RawMessage{}
	record := func(key, body string) {
		t.Helper()
		frames[key] = goldenNormalise(t, body)
	}

	// deploy_pending → deploy_sa_pending → deploy_up_transition → deploy_up.
	{
		h, db, probe, id, st := advFixture(t)
		record("deploy_pending", advRawPoll(t, h, id))
		for _, e := range st.Ends {
			advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"op":"apply","applied":true,"verified":true,"steps_ok":6,"steps_total":6}`)
		}
		record("deploy_sa_pending", advRawPoll(t, h, id))
		for _, e := range deployStateOf(t, db, id).Ends {
			advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", advUpDoc(id))
		}
		record("deploy_up_transition", advRawPoll(t, h, id))
		record("deploy_up", advRawPoll(t, h, id))
	}

	// deploy_lost_result: an end's apply result was pruned → error, kept.
	{
		h, db, probe, id, st := advFixture(t)
		advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"op":"apply","applied":true,"verified":true,"steps_ok":6,"steps_total":6}`)
		advPruneCommand(t, db, st.Ends[1].CommandID)
		record("deploy_lost_result", advRawPoll(t, h, id))
	}

	// auto_rollback_collision → rollback_failed_kept (the background writers
	// made both transitions; the panel only reads).
	{
		h, db, probe, id, st := advFixture(t)
		advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"op":"apply","applied":true,"verified":true,"steps_ok":6,"steps_total":6}`)
		advComplete(t, db, probe.ID, st.Ends[1].CommandID, "succeeded", `{"op":"apply","applied":false,"aborted":true,"conflict":true,"collisions":["/api/v2/cmdb/vpn.ipsec/phase1-interface/fwm-t`+strconv.Itoa(int(id))+`"],"error":"one or more objects already exist on the device (see collisions)","steps_ok":0,"steps_total":6}`)
		AdvanceIPSecDeploys(context.Background(), db)
		record("auto_rollback_collision", advRawPoll(t, h, id))
		for _, re := range deployStateOf(t, db, id).Rollback.Ends {
			advComplete(t, db, probe.ID, re.CommandID, "succeeded", `{"op":"remove","applied":false,"error":"object in use","steps_ok":1,"steps_total":4}`)
		}
		if _, _, _, err := db.ResolveIPSecRollback(id); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		record("rollback_failed_kept", advRawPoll(t, h, id))
	}

	// cleared_rolled_back: a compensating rollback that removed everything.
	{
		h, db, probe, id, st := advFixture(t)
		advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"op":"apply","applied":true,"verified":true,"steps_ok":6,"steps_total":6}`)
		advComplete(t, db, probe.ID, st.Ends[1].CommandID, "succeeded", `{"op":"apply","applied":true,"verified":false,"error":"verify failed","steps_ok":5,"steps_total":6}`)
		AdvanceIPSecDeploys(context.Background(), db)
		for _, re := range deployStateOf(t, db, id).Rollback.Ends {
			advComplete(t, db, probe.ID, re.CommandID, "succeeded", `{"op":"remove","applied":true,"steps_ok":4,"steps_total":4}`)
		}
		if _, _, _, err := db.ResolveIPSecRollback(id); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		record("cleared_rolled_back", advRawPoll(t, h, id))
	}

	// operator_rolling_back: an operator's rollback of a settled tunnel.
	{
		h, db, probe, id, st := advFixture(t)
		for _, e := range st.Ends {
			advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"op":"apply","applied":true,"verified":true,"steps_ok":6,"steps_total":6}`)
		}
		AdvanceIPSecDeploys(context.Background(), db)
		for _, e := range deployStateOf(t, db, id).Ends {
			advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", advUpDoc(id))
		}
		AdvanceIPSecDeploys(context.Background(), db)
		if s, _ := advStatus(t, db, id); s != "up" {
			t.Fatalf("setup: status = %q, want up", s)
		}
		if rec := rollbackReq(t, h, id); rec.Code != http.StatusOK {
			t.Fatalf("rollback = %d: %s", rec.Code, rec.Body.String())
		}
		record("operator_rolling_back", advRawPoll(t, h, id))
	}

	// rollback_failed_unreachable: end A's remove reached the API on no step
	// (the fwm-t14 IKE-TCP lockout) — the frame carries its hand-cleanup CLI.
	{
		h, _, id := rollbackToFailed(t, fullApply, allUnreachableRemove("fwm-tN"))
		record("rollback_failed_unreachable", advRawPoll(t, h, id))
	}

	// preflight_report: end A answered (one failed check), end B pending.
	{
		h, db, _, id, _ := advFixture(t)
		c, rec := jsonReq(http.MethodPost, "/x", "")
		c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
		h.PreflightIPSecTunnel(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("preflight = %d: %s", rec.Code, rec.Body.String())
		}
		row, _ := db.GetIPSecTunnel(id)
		pf, err := parsePreflightState(row)
		if err != nil || pf == nil {
			t.Fatalf("preflight state: %v", err)
		}
		for _, e := range pf.Ends {
			if e.End != 0 {
				continue
			}
			result := `{"vendor":"fortigate","end":0,"reachable":true,"auth_ok":true,"os_version":"v7.4.4","conflict":false,"indeterminate":false,"checks":[` +
				`{"check":"auth","path":"/api/v2/monitor/system/status","status_code":200,"ok":true},` +
				`{"check":"phase1","path":"/api/v2/cmdb/vpn.ipsec/phase1-interface/fwm-t` + strconv.Itoa(int(id)) + `","status_code":404,"ok":true,"present":false},` +
				`{"check":"wan","path":"/api/v2/cmdb/system/interface/wan1","status_code":403,"ok":false,"note":"the API user cannot read interfaces"},` +
				// The IKE-TCP lockout guard's reads: ike-tcp-port 4500 rules the
				// lockout out, so this end carries no blocker.
				clearGuardChecks + `]}`
			if err := db.Gorm().Model(&models.ProbeCommand{}).Where("command_id = ?", e.CommandID).
				Updates(map[string]any{"status": "succeeded", "result": result}).Error; err != nil {
				t.Fatalf("complete preflight: %v", err)
			}
		}
		c, rec = jsonReq(http.MethodGet, "/x", "")
		c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
		h.GetIPSecPreflightResult(c)
		if rec.Code != http.StatusOK {
			t.Fatalf("preflight GET = %d: %s", rec.Code, rec.Body.String())
		}
		record("preflight_report", rec.Body.String())
	}

	out, err := json.MarshalIndent(frames, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, '\n')

	path := goldenFramesPath(t)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, out, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v — run UPDATE_GOLDEN=1 go test ./internal/api/handlers -run TestIPSecFramesGolden", path, err)
	}
	if !bytes.Equal(want, out) {
		t.Fatalf("the server's IPSec progress frames changed: %s no longer matches.\n"+
			"Run UPDATE_GOLDEN=1 go test ./internal/api/handlers -run TestIPSecFramesGolden, then make the ui-v2 tests (which read that file) pass against the new shape.", path)
	}
}

var (
	goldenTunnelName = regexp.MustCompile(`fwm-t\d+`)
	goldenTunnelID   = regexp.MustCompile(`"tunnel_id":\s*\d+`)
	goldenDeviceID   = regexp.MustCompile(`"device_id":\s*(\d+)`)
)

// goldenNormalise extracts the response's `data` and rewrites the values that
// differ between runs of the fixture (ids, the generated tunnel name) TEXTUALLY
// — notes and collector report bodies embed them too — then re-encodes it
// with sorted keys.
func goldenNormalise(t *testing.T, body string) json.RawMessage {
	t.Helper()
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil || len(env.Data) == 0 {
		t.Fatalf("not an API envelope: %v (%s)", err, body)
	}
	s := string(env.Data)
	s = goldenTunnelName.ReplaceAllString(s, "fwm-t7")
	s = goldenTunnelID.ReplaceAllString(s, `"tunnel_id":7`)
	ids := map[string]string{}
	s = goldenDeviceID.ReplaceAllStringFunc(s, func(m string) string {
		raw := goldenDeviceID.FindStringSubmatch(m)[1]
		if _, ok := ids[raw]; !ok {
			ids[raw] = strconv.Itoa(len(ids) + 1)
		}
		return `"device_id":` + ids[raw]
	})
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("re-decode: %v", err)
	}
	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// goldenFramesPath is the fixture's path in the repo, found from this file.
func goldenFramesPath(t *testing.T) string {
	t.Helper()
	_, here, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the test file")
	}
	return filepath.Join(filepath.Dir(here), "..", "..", "..", "ui-v2", "src", "lib", "__fixtures__", "ipsec-frames.golden.json")
}
