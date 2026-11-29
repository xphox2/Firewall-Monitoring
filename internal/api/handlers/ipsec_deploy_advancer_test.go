package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/database"
	"firewall-mon/internal/ipsec"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// These tests drive the deploy saga through the BACKGROUND advancer only —
// never an HTTP poll unless the test says so — because the point of the
// advancer is that a deploy finishes when nobody is watching.

// advFixture deploys a FortiGate⇄FortiGate tunnel and returns its id and
// deploy state, with both apply commands still pending.
func advFixture(t *testing.T) (*Handler, *database.Database, *models.Probe, uint, ipsec.DeployState) {
	t.Helper()
	// The advancer's rest and error-dedupe state is package-level and keyed by
	// tunnel id; every test's fresh database reuses the same ids.
	ipsecAdvanceIdle.forgetExcept(nil)
	ipsecAdvanceLog.forgetExcept(nil)
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	devA := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	devB := makeFortiDevice(t, db, probe.ID, "203.0.113.10")
	id := createTunnelRow(t, db, "fortigate", "fortigate", devA.ID, devB.ID, 1)
	if _, code := deployReq(t, h, id); code != http.StatusOK {
		t.Fatalf("deploy = %d", code)
	}
	return h, db, probe, id, deployStateOf(t, db, id)
}

func advStatus(t *testing.T, db *database.Database, id uint) (string, string) {
	t.Helper()
	row, err := db.GetIPSecTunnel(id)
	if err != nil {
		t.Fatalf("get tunnel: %v", err)
	}
	return row.Status, row.LastError
}

func advCommandCount(t *testing.T, db *database.Database) int64 {
	t.Helper()
	var n int64
	if err := db.Gorm().Model(&models.ProbeCommand{}).Count(&n).Error; err != nil {
		t.Fatalf("count commands: %v", err)
	}
	return n
}

func advComplete(t *testing.T, db *database.Database, probeID uint, cid, status, result string) {
	t.Helper()
	if _, _, err := db.CompleteProbeCommand(probeID, cid, status, result); err != nil {
		t.Fatalf("complete %s: %v", cid, err)
	}
}

// advSetDeployedAt rewrites the deploy record's age.
func advSetDeployedAt(t *testing.T, db *database.Database, id uint, at time.Time) {
	t.Helper()
	st := deployStateOf(t, db, id)
	st.DeployedAt = at.UTC().Format(time.RFC3339)
	blob, _ := json.Marshal(st)
	if err := db.Gorm().Model(&models.IPSecTunnel{}).Where("id = ?", id).Updates(map[string]any{"deploy_json": string(blob), "deploy_rev": gorm.Expr("deploy_rev + 1")}).Error; err != nil {
		t.Fatalf("set deployed_at: %v", err)
	}
}

func advPruneCommand(t *testing.T, db *database.Database, cid string) {
	t.Helper()
	if err := db.Gorm().Where("command_id = ?", cid).Delete(&models.ProbeCommand{}).Error; err != nil {
		t.Fatalf("prune %s: %v", cid, err)
	}
}

// advRawPoll returns the raw JSON body of GET …/deploy: a null-vs-[] check
// must read the bytes, not a decoded []any.
func advRawPoll(t *testing.T, h *Handler, id uint) string {
	t.Helper()
	c, rec := jsonReq(http.MethodGet, "/x", "")
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(id))}}
	h.GetIPSecDeployResult(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("poll = %d (%s)", rec.Code, rec.Body.String())
	}
	return rec.Body.String()
}

// (a) both ends applied + verified → degraded with the SA probes queued.
func TestAdvancer_AllGood_ToDegradedWithSAProbes(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "degraded" {
		t.Fatalf("status = %q, want degraded", s)
	}
	st2 := deployStateOf(t, db, id)
	for _, e := range st2.Ends {
		cmd, _ := db.GetProbeCommandByCommandID(e.StatusCommandID)
		if cmd == nil || cmd.Type != database.ProbeCommandTypeIPSecStatus {
			t.Errorf("end %d: SA probe not queued: %+v", e.End, cmd)
		}
	}
}

// (b) one end applied, one failed, fresh deploy → automatic rollback.
func TestAdvancer_FreshPartialFailure_AutoRollback(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
	advComplete(t, db, probe.ID, st.Ends[1].CommandID, "succeeded", `{"applied":true,"verified":false,"error":"verify failed"}`)
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "rolling_back" {
		t.Fatalf("status = %q, want rolling_back", s)
	}
	st2 := deployStateOf(t, db, id)
	if st2.Rollback == nil || !st2.Rollback.Auto || len(st2.Rollback.Ends) != 2 {
		t.Fatalf("want an automatic two-end rollback, got %+v", st2.Rollback)
	}
	for _, re := range st2.Rollback.Ends {
		cmd, _ := db.GetProbeCommandByCommandID(re.CommandID)
		if cmd == nil || cmd.Type != database.ProbeCommandTypeIPSecRemove {
			t.Errorf("end %d: remove command not queued", re.End)
		}
	}
}

// (c) still pending → nothing changes and nothing is written.
func TestAdvancer_Pending_NoWrite(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	before := advCommandCount(t, db)
	rowBefore, _ := db.GetIPSecTunnel(id)
	AdvanceIPSecDeploys(context.Background(), db)
	rowAfter, _ := db.GetIPSecTunnel(id)
	if rowAfter.Status != "deploying" || rowAfter.DeployJSON != rowBefore.DeployJSON {
		t.Fatalf("pending deploy must not change: %q", rowAfter.Status)
	}
	if after := advCommandCount(t, db); after != before {
		t.Fatalf("pending deploy queued %d commands", after-before)
	}
}

// (d) degraded → up when every end's SA is up, down when one is not.
func TestAdvancer_Degraded_ToUpAndDown(t *testing.T) {
	for _, tc := range []struct {
		name string
		body func(id uint) string
		want string
	}{
		{"up", func(id uint) string {
			return `{"results":[{"name":"fwm-t` + strconv.Itoa(int(id)) + `","connection-phase":"up","proxyid":[{"status":"up"}]}]}`
		}, "up"},
		{"down", func(uint) string { return `{"results":[]}` }, "down"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, db, probe, id, st := advFixture(t)
			for _, e := range st.Ends {
				advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
			}
			AdvanceIPSecDeploys(context.Background(), db)
			doc, _ := json.Marshal(map[string]any{"vendor": "fortigate", "steps": []map[string]any{{"path": "/x", "status": 200, "body": tc.body(id)}}})
			for _, e := range deployStateOf(t, db, id).Ends {
				advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", string(doc))
			}
			AdvanceIPSecDeploys(context.Background(), db)
			if s, note := advStatus(t, db, id); s != tc.want {
				t.Fatalf("status = %q (%s), want %q", s, note, tc.want)
			}
		})
	}
}

// (e) a lost race: the poll moved the row first, then an advance computed from
// the STALE row runs. It must not write a second time, must not queue a second
// set of SA probes, and must describe the STORED row.
func TestAdvancer_LostRace_RebuildsFromStoredRow(t *testing.T) {
	h, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	stale, _ := db.GetIPSecTunnel(id) // still deploying
	if data := pollDeploy(t, h, id); data["status"] != "degraded" {
		t.Fatalf("poll = %v, want degraded", data["status"])
	}
	// The stored row moves on to up, so the loser's own outcome (degraded)
	// and the stored one differ: only a rebuild from the STORED row can pass.
	doc, _ := json.Marshal(map[string]any{"vendor": "fortigate", "steps": []map[string]any{{"path": "/x", "status": 200,
		"body": `{"results":[{"name":"fwm-t` + strconv.Itoa(int(id)) + `","connection-phase":"up","proxyid":[{"status":"up"}]}]}`}}})
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", string(doc))
	}
	if data := pollDeploy(t, h, id); data["status"] != "up" {
		t.Fatalf("poll = %v, want up", data["status"])
	}
	before := advCommandCount(t, db)
	frame, transitioned, err := advanceIPSecDeploy(db, stale, advanceOpts{})
	if err != nil {
		t.Fatalf("advance: %v", err)
	}
	if transitioned {
		t.Error("the losing writer must report transitioned=false")
	}
	if frame["status"] != "up" {
		t.Errorf("frame status = %v, want the stored up", frame["status"])
	}
	if s, _ := advStatus(t, db, id); s != "up" {
		t.Errorf("the losing writer changed the row to %q", s)
	}
	if after := advCommandCount(t, db); after != before {
		t.Errorf("the losing writer queued %d extra commands", after-before)
	}
}

// (f) the advancer lists only deploying and degraded tunnels, and an
// evaluation of a settled (up) tunnel writes nothing even when called.
func TestAdvancer_SettledTunnelIsNeverWritten(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	if err := db.Gorm().Model(&models.IPSecTunnel{}).Where("id = ?", id).Update("status", "up").Error; err != nil {
		t.Fatal(err)
	}
	before, _ := db.GetIPSecTunnel(id)
	AdvanceIPSecDeploys(context.Background(), db)
	after, _ := db.GetIPSecTunnel(id)
	if after.Status != "up" || after.DeployJSON != before.DeployJSON || after.LastError != before.LastError {
		t.Fatalf("an up tunnel was changed: %q", after.Status)
	}
	// Called directly (the poll path), the classify switch only runs for
	// deploying: a settled tunnel is reported, never transitioned.
	_, transitioned, err := advanceIPSecDeploy(db, after, advanceOpts{})
	if err != nil || transitioned {
		t.Fatalf("evaluating an up tunnel: transitioned=%v err=%v", transitioned, err)
	}
	if again, _ := db.GetIPSecTunnel(id); again.Status != "up" || again.DeployJSON != before.DeployJSON {
		t.Fatalf("evaluating an up tunnel changed it: %q", again.Status)
	}
}

// (g) one tunnel that panics does not stop the others.
func TestAdvancer_PanicInOneTunnel_OthersStillAdvance(t *testing.T) {
	h, db, probe, idA, stA := advFixture(t)
	devC := makeFortiDevice(t, db, probe.ID, "203.0.113.11")
	devD := makeFortiDevice(t, db, probe.ID, "203.0.113.12")
	idB := createTunnelRow(t, db, "fortigate", "fortigate", devC.ID, devD.ID, 1)
	if _, code := deployReq(t, h, idB); code != http.StatusOK {
		t.Fatalf("deploy B = %d", code)
	}
	for _, e := range append(stA.Ends, deployStateOf(t, db, idB).Ends...) {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	orig := ipsecAdvanceTunnel
	t.Cleanup(func() { ipsecAdvanceTunnel = orig })
	ipsecAdvanceTunnel = func(db database.Store, m *models.IPSecTunnel, opts advanceOpts) (gin.H, bool, error) {
		if m.ID == idA {
			panic("vendor parser exploded")
		}
		return orig(db, m, opts)
	}
	AdvanceIPSecDeploys(context.Background(), db) // must not panic
	if s, _ := advStatus(t, db, idA); s != "deploying" {
		t.Errorf("the panicking tunnel moved to %q", s)
	}
	if s, _ := advStatus(t, db, idB); s != "degraded" {
		t.Errorf("the healthy tunnel = %q, want degraded", s)
	}
}

// (h) A2: an apply result pruned before anything evaluated it must NEVER
// trigger a removal. The tunnel goes to error with its record kept and no
// command queued — on the background path AND the poll path.
func TestAdvancer_PrunedApplyRow_ErrorNoRemoval(t *testing.T) {
	for _, viaPoll := range []bool{false, true} {
		t.Run(map[bool]string{false: "advancer", true: "poll"}[viaPoll], func(t *testing.T) {
			h, db, probe, id, st := advFixture(t)
			advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
			advPruneCommand(t, db, st.Ends[1].CommandID)
			before := advCommandCount(t, db)
			if viaPoll {
				body := advRawPoll(t, h, id)
				if !strings.Contains(body, `"status":"error"`) || !strings.Contains(body, "no longer available") {
					t.Errorf("the transition frame must carry the reason: %s", body)
				}
			} else {
				AdvanceIPSecDeploys(context.Background(), db)
			}
			s, lastErr := advStatus(t, db, id)
			if s != "error" || !strings.Contains(lastErr, "no longer available") {
				t.Fatalf("status = %q (%s), want error with the lost-result reason", s, lastErr)
			}
			if row, _ := db.GetIPSecTunnel(id); row.DeployJSON == "" {
				t.Error("the deploy record must be kept for the operator's rollback")
			}
			if st2 := deployStateOf(t, db, id); st2.Rollback != nil {
				t.Error("no rollback may be started on lost evidence")
			}
			if after := advCommandCount(t, db); after != before {
				t.Errorf("queued %d commands on lost evidence", after-before)
			}
			// The operator can still roll back from error.
			if rec := rollbackReq(t, h, id); rec.Code != http.StatusOK {
				t.Errorf("operator rollback from error = %d (%s)", rec.Code, rec.Body.String())
			}
		})
	}
}

// Precedence: a missing end does not abandon the other end's live command.
func TestAdvancer_MissingAndPending_StaysDeploying(t *testing.T) {
	_, db, _, id, st := advFixture(t)
	advPruneCommand(t, db, st.Ends[1].CommandID) // end A still pending
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "deploying" {
		t.Fatalf("status = %q, want deploying while end A is still in flight", s)
	}
}

// The age guard: an old failure nobody reviewed is NOT rolled back
// automatically — by the advancer or by a poll; a fresh one is.
func TestAdvancer_AgeGuard(t *testing.T) {
	for _, tc := range []struct {
		name    string
		age     time.Duration
		viaPoll bool
		want    string
	}{
		{"old unattended", 2 * time.Hour, false, "error"},
		{"fresh unattended", 5 * time.Minute, false, "rolling_back"},
		// A GET is not a decision: opening View progress on an old failure
		// must not be what removes the tunnel.
		{"old via the poll", 2 * time.Hour, true, "error"},
		{"fresh via the poll", 5 * time.Minute, true, "rolling_back"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, probe, id, st := advFixture(t)
			advSetDeployedAt(t, db, id, time.Now().Add(-tc.age))
			advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
			advComplete(t, db, probe.ID, st.Ends[1].CommandID, "failed", "boom")
			before := advCommandCount(t, db)
			if tc.viaPoll {
				_ = pollDeploy(t, h, id)
			} else {
				AdvanceIPSecDeploys(context.Background(), db)
			}
			s, lastErr := advStatus(t, db, id)
			if s != tc.want {
				t.Fatalf("status = %q (%s), want %q", s, lastErr, tc.want)
			}
			if tc.want == "error" {
				if !strings.Contains(lastErr, "automatic rollback withheld") {
					t.Errorf("last_error must say the rollback was withheld: %q", lastErr)
				}
				if after := advCommandCount(t, db); after != before {
					t.Errorf("withheld rollback still queued %d commands", after-before)
				}
			}
		})
	}
}

// A4: the frames are null-safe and carry the rollback context whoever wrote
// the transition.
func TestDeployFrame_RollbackContextAndNullSafety(t *testing.T) {
	h, db, probe, id, st := advFixture(t)
	// The settled frame: collisions must be [], never null.
	body := advRawPoll(t, h, id)
	if !strings.Contains(body, `"collisions":[]`) {
		t.Errorf("collisions must be [] on the wire: %s", body)
	}
	// Partial failure → the ADVANCER starts the automatic rollback; the panel's
	// first poll is the rolling_back frame.
	advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
	advComplete(t, db, probe.ID, st.Ends[1].CommandID, "succeeded", `{"applied":false,"aborted":false,"verified":false,"error":"addGateway rejected","steps":[{"op":"apply","path":"/api/ipsec/addGateway","ok":false,"note":"400"}]}`)
	AdvanceIPSecDeploys(context.Background(), db)
	body = advRawPoll(t, h, id)
	for _, want := range []string{`"op":"rollback"`, `"auto":true`, `"rollback_ends":[{`, `"apply_ends":[{`, "addGateway rejected"} {
		if !strings.Contains(body, want) {
			t.Errorf("rolling_back frame lacks %s: %s", want, body)
		}
	}
	// The background reconciler resolves the rollback as FAILED before the panel
	// polls again: the next (classify) frame must still carry the reason and
	// the remove results, not the original apply's collision advice.
	st2 := deployStateOf(t, db, id)
	for _, re := range st2.Rollback.Ends {
		advComplete(t, db, probe.ID, re.CommandID, "succeeded", `{"applied":false,"error":"object in use"}`)
	}
	if _, _, _, err := db.ResolveIPSecRollback(id); err != nil {
		t.Fatalf("resolve: %v", err)
	}
	body = advRawPoll(t, h, id)
	for _, want := range []string{`"status":"rollback_failed"`, "object in use", `"op":"rollback"`, `"rollback_ends":[{`, `"conflict":false`} {
		if !strings.Contains(body, want) {
			t.Errorf("rollback_failed re-poll lacks %s: %s", want, body)
		}
	}
}

// failingDeviceStore makes every device read fail with a non-not-found error.
type failingDeviceStore struct{ database.Store }

func (failingDeviceStore) GetDevice(uint) (*models.Device, error) {
	return nil, errors.New("connection reset")
}

// A device read that FAILS proves nothing: the end must fail honestly, never
// be skipped as "gone" (which would count a live end as clean).
func TestPlanRollbackEnd_TransientDeviceError_FailsNotSkipped(t *testing.T) {
	_, db, _, id, st := advFixture(t)
	m, _ := db.GetIPSecTunnel(id)
	p := ipsecPlanRollbackEnd(failingDeviceStore{db}, m, st.Ends[0])
	if p.Skipped {
		t.Fatal("a failed device read must not skip the end")
	}
	if p.FailReason == "" || p.Cmd != nil {
		t.Fatalf("want a failed end with no command, got %+v", p)
	}
	// A device that is really gone is still skipped.
	if err := db.Gorm().Unscoped().Delete(&models.Device{}, st.Ends[0].DeviceID).Error; err != nil {
		t.Fatal(err)
	}
	if p := ipsecPlanRollbackEnd(db, m, st.Ends[0]); !p.Skipped {
		t.Fatalf("a purged device must be skipped, got %+v", p)
	}
}

// advUpDoc is a FortiGate SA document reporting the tunnel up.
func advUpDoc(id uint) string {
	doc, _ := json.Marshal(map[string]any{"vendor": "fortigate", "steps": []map[string]any{{"path": "/x", "status": 200,
		"body": `{"results":[{"name":"fwm-t` + strconv.Itoa(int(id)) + `","connection-phase":"up","proxyid":[{"status":"up"}]}]}`}}})
	return string(doc)
}

// When the ADVANCER writes up, the panel's next poll is a settled frame; it
// must still show each end's SA.
func TestDeployFrame_SettledUpCarriesSA(t *testing.T) {
	h, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", advUpDoc(id))
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "up" {
		t.Fatalf("status = %q, want up", s)
	}
	body := advRawPoll(t, h, id)
	if strings.Count(body, `"sa":{`) != 2 {
		t.Errorf("the settled up frame must carry both ends' SA: %s", body)
	}
}

// A purged peer's command rows go with it. That end has nothing to remove, so
// it is not lost evidence: a fresh partial deploy still compensates the live
// end, as before.
func TestAdvancer_PurgedPeerMissingRow_StillCompensates(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
	advPruneCommand(t, db, st.Ends[1].CommandID)
	if err := db.Gorm().Unscoped().Delete(&models.Device{}, st.Ends[1].DeviceID).Error; err != nil {
		t.Fatal(err)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if s, lastErr := advStatus(t, db, id); s != "rolling_back" {
		t.Fatalf("status = %q (%s), want rolling_back (the live end must be cleaned)", s, lastErr)
	}
	st2 := deployStateOf(t, db, id)
	if st2.Rollback == nil || !st2.Rollback.Ends[1].Skipped || st2.Rollback.Ends[0].CommandID == "" {
		t.Fatalf("want the purged end skipped and the live end removed: %+v", st2.Rollback)
	}
}

// A writer that keeps the status but changes the record (banking, discovery,
// recheck) between the advancer's read and its write must not be overwritten
// by the stale blob — on the deploy path and the SA path.
func TestAdvancer_SameStatusWriterIsNotOverwritten(t *testing.T) {
	t.Run("deploying", func(t *testing.T) {
		_, db, probe, id, st := advFixture(t)
		for _, e := range st.Ends {
			advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
		}
		stale, _ := db.GetIPSecTunnel(id)
		// A same-status writer (e.g. discovery) changes the record.
		st2 := deployStateOf(t, db, id)
		st2.DiscoveryCommandID = "disc-1"
		blob, _ := json.Marshal(st2)
		if err := db.TransitionIPSecDeploy(id, []string{"deploying"}, "deploying", "", string(blob), false, nil); err != nil {
			t.Fatal(err)
		}
		before := advCommandCount(t, db)
		frame, transitioned, err := advanceIPSecDeploy(db, stale, advanceOpts{})
		if err != nil || transitioned {
			t.Fatalf("stale advance: transitioned=%v err=%v", transitioned, err)
		}
		if got := deployStateOf(t, db, id).DiscoveryCommandID; got != "disc-1" {
			t.Errorf("the stale write overwrote the record (discovery id %q)", got)
		}
		if after := advCommandCount(t, db); after != before {
			t.Errorf("the losing writer queued %d commands", after-before)
		}
		// The rebuild reads the stored row (depth 1 never writes from the
		// classify switch), so it still reports deploying.
		if frame["status"] != "deploying" {
			t.Errorf("frame status = %v, want the stored deploying", frame["status"])
		}
		// The next tick, from the fresh record, advances it.
		AdvanceIPSecDeploys(context.Background(), db)
		if s, _ := advStatus(t, db, id); s != "degraded" {
			t.Errorf("next tick: status = %q, want degraded", s)
		}
	})
	t.Run("degraded (recheck)", func(t *testing.T) {
		_, db, probe, id, st := advFixture(t)
		for _, e := range st.Ends {
			advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
		}
		AdvanceIPSecDeploys(context.Background(), db)
		for _, e := range deployStateOf(t, db, id).Ends {
			advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", advUpDoc(id))
		}
		stale, _ := db.GetIPSecTunnel(id)
		// A recheck replaces the SA probes (degraded → degraded).
		st2 := deployStateOf(t, db, id)
		for i := range st2.Ends {
			st2.Ends[i].StatusCommandID = "recheck-" + strconv.Itoa(i)
		}
		blob, _ := json.Marshal(st2)
		if err := db.TransitionIPSecDeploy(id, []string{"degraded"}, "degraded", "", string(blob), false, nil); err != nil {
			t.Fatal(err)
		}
		_, transitioned, err := advanceIPSecDeploy(db, stale, advanceOpts{})
		if err != nil || transitioned {
			t.Fatalf("stale SA advance: transitioned=%v err=%v", transitioned, err)
		}
		if s, _ := advStatus(t, db, id); s != "degraded" {
			t.Errorf("a stale SA result moved the rechecked tunnel to %q", s)
		}
		if got := deployStateOf(t, db, id).Ends[0].StatusCommandID; got != "recheck-0" {
			t.Errorf("the recheck's probes were overwritten (%q)", got)
		}
	})
}

// Losing twice: the rebuild at depth 1 reports the stored row as it stands.
func TestRebuildAfterLostRace_DepthOneReportsStoredRow(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	if err := db.UpdateIPSecTunnelStatus(id, "error", "stored reason"); err != nil {
		t.Fatal(err)
	}
	frame, transitioned, err := ipsecRebuildAfterLostRace(db, id, advanceOpts{depth: 1})
	if err != nil || transitioned {
		t.Fatalf("rebuild: transitioned=%v err=%v", transitioned, err)
	}
	if frame["status"] != "error" || frame["note"] != "stored reason" {
		t.Errorf("frame = %v, want the stored row", frame)
	}
	if ends, ok := frame["ends"].([]ipsecDeployEndReport); !ok || ends == nil {
		t.Errorf("ends must be a non-nil list, got %#v", frame["ends"])
	}
}

// M2: a collision report means nothing was written on that end, whatever its
// aborted flag says — it must never become a rollback aimed at objects that
// existed before the deploy.
func TestAdvancer_CollisionWithoutAbortedFlag_NoRollback(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	collision := `{"applied":false,"verified":false,"conflict":true,"collisions":["/api/v2/cmdb/vpn.ipsec/phase1-interface/fwm-x"]}`
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", collision)
	}
	before := advCommandCount(t, db)
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "error" {
		t.Fatalf("status = %q, want error (nothing was written, nothing to reverse)", s)
	}
	if after := advCommandCount(t, db); after != before {
		t.Errorf("a collision queued %d commands", after-before)
	}
}

// M3: the automatic rollback's frames keep the collision evidence (why the
// deploy failed), and every frame names its kind.
func TestDeployFrame_AutoRollbackKeepsCollisionEvidence(t *testing.T) {
	h, db, probe, id, st := advFixture(t)
	body := advRawPoll(t, h, id)
	if !strings.Contains(body, `"frame":"classify"`) {
		t.Errorf("classify frame lacks its kind: %s", body)
	}
	advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
	advComplete(t, db, probe.ID, st.Ends[1].CommandID, "succeeded", `{"applied":false,"aborted":true,"conflict":true,"collisions":["phase1/fwm-x"]}`)
	AdvanceIPSecDeploys(context.Background(), db) // end A wrote → compensating rollback
	if s, _ := advStatus(t, db, id); s != "rolling_back" {
		t.Fatalf("status = %q, want rolling_back", s)
	}
	// Top-level fields, decoded: the raw apply report inside apply_ends also
	// says "conflict":true, so a substring check could not tell them apart.
	data := pollDeploy(t, h, id)
	if data["frame"] != "rollback" || data["conflict"] != true {
		t.Errorf("rolling_back frame: frame=%v conflict=%v, want rollback / true", data["frame"], data["conflict"])
	}
	if cols, _ := data["collisions"].([]any); len(cols) != 1 || cols[0] != "phase1/fwm-x" {
		t.Errorf("collisions = %v, want [phase1/fwm-x]", data["collisions"])
	}
}

// L1: an end whose rollback command was never recorded reads as FAILED, the
// same verdict ResolveIPSecRollback reaches.
func TestRollbackEnds_UnrecordedCommandIsFailed(t *testing.T) {
	_, db, _, _, st := advFixture(t)
	st.Rollback = &ipsec.RollbackState{Ends: []ipsec.RollbackEndState{{End: 0, DeviceID: st.Ends[0].DeviceID}, {End: 1, DeviceID: st.Ends[1].DeviceID}}}
	rb, err := ipsecReadRollbackEnds(db, &st)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rb {
		if r.Status != "failed" || !strings.Contains(r.FailReason, "not recorded") {
			t.Errorf("end %d = %+v, want failed / not recorded", r.End, r)
		}
	}
}

// L6: the record guard itself — a stale snapshot affects 0 rows and inserts
// none of its commands.
func TestTransitionIfUnchanged_StaleSnapshotWritesNothing(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	row, _ := db.GetIPSecTunnel(id)
	before := advCommandCount(t, db)
	cmd := &models.ProbeCommand{CommandID: "stale-cmd", ProbeID: 1, DeviceID: row.ADeviceID, Type: database.ProbeCommandTypeIPSecStatus}
	err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, row.DeployRev+1, "degraded", "", row.DeployJSON, false, []*models.ProbeCommand{cmd})
	if !errors.Is(err, database.ErrIPSecConcurrentDeploy) {
		t.Fatalf("err = %v, want ErrIPSecConcurrentDeploy", err)
	}
	if s, _ := advStatus(t, db, id); s != "deploying" {
		t.Errorf("a stale snapshot moved the row to %q", s)
	}
	if after := advCommandCount(t, db); after != before {
		t.Errorf("a stale snapshot inserted %d commands", after-before)
	}
	if err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, row.DeployRev, "deploying", "", row.DeployJSON, false, nil); err != nil {
		t.Errorf("the current snapshot must write: %v", err)
	}
}

// L3: an inconclusive degraded tunnel is re-read once a minute, not every
// tick; a deploying one every tick.
func TestAdvancer_InconclusiveDegradedBacksOff(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	now := time.Now()
	origNow := ipsecAdvanceNow
	t.Cleanup(func() { ipsecAdvanceNow = origNow; ipsecAdvanceIdle.wake(id) })
	ipsecAdvanceNow = func() time.Time { return now }
	AdvanceIPSecDeploys(context.Background(), db) // → degraded, probes queued
	// The SA probes fail: inconclusive, the tunnel stays degraded.
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "failed", "unknown command type")
	}
	calls := 0
	orig := ipsecAdvanceTunnel
	t.Cleanup(func() { ipsecAdvanceTunnel = orig })
	ipsecAdvanceTunnel = func(db database.Store, m *models.IPSecTunnel, opts advanceOpts) (gin.H, bool, error) {
		calls++
		return orig(db, m, opts)
	}
	AdvanceIPSecDeploys(context.Background(), db) // evaluated: inconclusive → rests
	AdvanceIPSecDeploys(context.Background(), db) // resting
	if calls != 1 {
		t.Fatalf("evaluations within the minute = %d, want 1", calls)
	}
	now = now.Add(ipsecDegradedIdleRecheck + time.Second)
	AdvanceIPSecDeploys(context.Background(), db)
	if calls != 2 {
		t.Fatalf("after the minute: evaluations = %d, want 2", calls)
	}
	if s, _ := advStatus(t, db, id); s != "degraded" {
		t.Fatalf("status = %q, want degraded (inconclusive)", s)
	}
}

// A recheck wakes a resting degraded tunnel on the next tick: the rest is keyed
// on the deploy record's deploy_rev, which the recheck's write moves — even
// when another API instance served it.
func TestAdvancer_RecheckWakesARestingTunnel(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	now := time.Now()
	origNow := ipsecAdvanceNow
	t.Cleanup(func() { ipsecAdvanceNow = origNow })
	ipsecAdvanceNow = func() time.Time { return now }
	AdvanceIPSecDeploys(context.Background(), db)
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "failed", "unknown command type")
	}
	AdvanceIPSecDeploys(context.Background(), db) // inconclusive → rests
	calls := 0
	orig := ipsecAdvanceTunnel
	t.Cleanup(func() { ipsecAdvanceTunnel = orig })
	ipsecAdvanceTunnel = func(db database.Store, m *models.IPSecTunnel, opts advanceOpts) (gin.H, bool, error) {
		calls++
		return orig(db, m, opts)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if calls != 0 {
		t.Fatalf("a resting tunnel was evaluated %d times", calls)
	}
	// A recheck rewrites the record (new SA probes): the row changes.
	time.Sleep(5 * time.Millisecond)
	st2 := deployStateOf(t, db, id)
	for i := range st2.Ends {
		st2.Ends[i].StatusCommandID = "recheck-" + strconv.Itoa(i)
	}
	blob, _ := json.Marshal(st2)
	row, _ := db.GetIPSecTunnel(id)
	if err := db.TransitionIPSecDeployIfUnchanged(id, []string{"degraded"}, row.DeployRev, "degraded", "", string(blob), false, nil); err != nil {
		t.Fatal(err)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if calls != 1 {
		t.Fatalf("after a recheck: evaluations = %d, want 1 (the changed row wakes it)", calls)
	}
}

// Losing twice on a degraded row with SA probes recorded must keep the panel
// polling: the frame is not "cleared" and carries sa_pending.
func TestRebuildAfterLostRace_DepthOneDegradedKeepsPolling(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	AdvanceIPSecDeploys(context.Background(), db) // → degraded, SA probes recorded
	frame, _, err := ipsecRebuildAfterLostRace(db, id, advanceOpts{depth: 1})
	if err != nil {
		t.Fatal(err)
	}
	if frame["frame"] != "classify" || frame["sa_pending"] != true || frame["status"] != "degraded" {
		t.Errorf("frame = %v, want a classify frame, degraded, sa_pending", frame)
	}
}

// M-a: a refusal because the RECORD changed (status still allows the move) is
// told apart from a refusal because the status no longer allows it — and is
// still a lost race to every existing caller.
func TestTransitionIfUnchanged_RecordChangedIsDistinct(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	row, _ := db.GetIPSecTunnel(id)
	err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, row.DeployRev+1, "degraded", "", row.DeployJSON, false, nil)
	if !errors.Is(err, database.ErrIPSecDeployRecordChanged) || !errors.Is(err, database.ErrIPSecConcurrentDeploy) {
		t.Fatalf("record changed: err = %v, want ErrIPSecDeployRecordChanged (which is an ErrIPSecConcurrentDeploy)", err)
	}
	err = db.TransitionIPSecDeployIfUnchanged(id, []string{"up"}, row.DeployRev, "degraded", "", row.DeployJSON, false, nil)
	if errors.Is(err, database.ErrIPSecDeployRecordChanged) || !errors.Is(err, database.ErrIPSecConcurrentDeploy) {
		t.Fatalf("wrong status: err = %v, want a plain ErrIPSecConcurrentDeploy", err)
	}
}

// L-a (refuted, pinned): a RETIRED peer still exists and may still hold the
// tunnel's objects, so its lost apply result IS lost evidence — error, record
// kept, nothing removed. Only a PURGED peer is exempt.
func TestAdvancer_RetiredPeerMissingRow_IsLostEvidence(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	advComplete(t, db, probe.ID, st.Ends[0].CommandID, "succeeded", `{"applied":true,"verified":true}`)
	advPruneCommand(t, db, st.Ends[1].CommandID)
	if err := db.RetireDevice(st.Ends[1].DeviceID); err != nil {
		t.Fatal(err)
	}
	before := advCommandCount(t, db)
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "error" {
		t.Fatalf("status = %q, want error (a retired peer may still hold objects)", s)
	}
	if after := advCommandCount(t, db); after != before {
		t.Errorf("queued %d commands on lost evidence", after-before)
	}
}

// racingStore loses every guarded deploy write, as if another writer always
// changed the record first.
type racingStore struct{ database.Store }

func (racingStore) TransitionIPSecDeployIfUnchanged(uint, []string, uint64, string, string, string, bool, []*models.ProbeCommand) error {
	return database.ErrIPSecDeployRecordChanged
}

// WithContextStore keeps the wrapper when a handler asks for a request-scoped
// store (reqDB): the embedded *Database's would return the unwrapped store.
// Note what it does NOT cover: database methods that write through the inner
// *Database directly (ResolveIPSecRollback, BankIPSecCapturedUUIDs) bypass it.
func (r racingStore) WithContextStore(context.Context) database.Store { return r }

// M-b: a discovery whose findings could not be saved (lost twice) says so in
// the report, so the operator does not roll back on unsaved findings.
func TestDiscoveryReport_UnsavedMergeIsSurfaced(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	fw := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	opn := makeOpnsenseDevice(t, db, probe.ID, "198.51.100.7")
	id := createTunnelRow(t, db, "fortigate", "opnsense", fw.ID, opn.ID, 1)
	deployAndSettle(t, h, db, id, "up")
	if resp := discoverReq(t, h, id); resp.code != http.StatusOK {
		t.Fatalf("discover = %d: %s", resp.code, resp.body)
	}
	st := deployStateOf(t, db, id)
	name := id2name(t, db, id)
	result, _ := json.Marshal(map[string]any{"steps": []map[string]any{
		{"path": "/api/ipsec/connections/searchConnection", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/ipsec/pre_shared_keys/searchItem", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/firewall/filter/searchRule?searchPhrase=" + name, "status": 200, "body": `{"total":0,"rows":[]}`},
	}})
	advComplete(t, db, probe.ID, st.DiscoveryCommandID, "succeeded", string(result))
	m, _ := db.GetIPSecTunnel(id)
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		t.Fatal(err)
	}
	rep, rerr := ipsecDiscoveryReportFor(racingStore{db}, m, &st, intent)
	if rerr != nil {
		t.Fatalf("report: %v", rerr)
	}
	if !rep.MergeRaced || !strings.Contains(rep.Note, "could not be saved") {
		t.Fatalf("an unsaved merge must be surfaced: raced=%v note=%q", rep.MergeRaced, rep.Note)
	}
	if got := deployStateOf(t, db, id).Ends[1].DiscoveryState; got != "" {
		t.Errorf("nothing may be stored on a lost merge, got discovery state %q", got)
	}
}

// onceRacingStore loses the first guarded deploy write, then behaves.
type onceRacingStore struct {
	database.Store
	lost *bool
}

func (s onceRacingStore) TransitionIPSecDeployIfUnchanged(id uint, from []string, prev uint64, to, lastErr, blob string, setAt bool, cmds []*models.ProbeCommand) error {
	if !*s.lost {
		*s.lost = true
		return database.ErrIPSecDeployRecordChanged
	}
	return s.Store.TransitionIPSecDeployIfUnchanged(id, from, prev, to, lastErr, blob, setAt, cmds)
}

// A discovery merge that loses ONCE is retried and saved: the report is not
// flagged, the record carries the findings, and the caller's snapshot is the
// stored record.
func TestDiscoveryReport_MergeRetriedOnce(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	fw := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	opn := makeOpnsenseDevice(t, db, probe.ID, "198.51.100.7")
	id := createTunnelRow(t, db, "fortigate", "opnsense", fw.ID, opn.ID, 1)
	deployAndSettle(t, h, db, id, "up")
	if resp := discoverReq(t, h, id); resp.code != http.StatusOK {
		t.Fatalf("discover = %d: %s", resp.code, resp.body)
	}
	st := deployStateOf(t, db, id)
	name := id2name(t, db, id)
	result, _ := json.Marshal(map[string]any{"steps": []map[string]any{
		{"path": "/api/ipsec/connections/searchConnection", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/ipsec/pre_shared_keys/searchItem", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/firewall/filter/searchRule?searchPhrase=" + name, "status": 200, "body": `{"total":0,"rows":[]}`},
	}})
	advComplete(t, db, probe.ID, st.DiscoveryCommandID, "succeeded", string(result))
	m, _ := db.GetIPSecTunnel(id)
	intent, err := database.IPSecModelToIntent(m)
	if err != nil {
		t.Fatal(err)
	}
	lost := false
	rep, rerr := ipsecDiscoveryReportFor(onceRacingStore{Store: db, lost: &lost}, m, &st, intent)
	if rerr != nil || rep.MergeRaced || !lost {
		t.Fatalf("report: err=%v raced=%v lostOnce=%v, want the retry to save it", rerr, rep.MergeRaced, lost)
	}
	stored, _ := db.GetIPSecTunnel(id)
	if got := deployStateOf(t, db, id).Ends[1].DiscoveryState; got != ipsec.DiscoveryStateClean {
		t.Errorf("the retried merge was not saved (state %q)", got)
	}
	if m.DeployJSON != stored.DeployJSON || m.DeployRev != stored.DeployRev {
		t.Error("the caller's snapshot must be the stored record after the merge")
	}
}

// A merge with nothing to add still moves the caller's snapshot to the fresh
// record, so the caller's next guarded write is not refused.
func TestDiscoveryMerge_NoChangeAdoptsTheFreshRecord(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	stale, _ := db.GetIPSecTunnel(id)
	// Another writer changes the record (status kept).
	st2 := deployStateOf(t, db, id)
	st2.DiscoveryCommandID = "disc-x"
	blob, _ := json.Marshal(st2)
	if err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, stale.DeployRev, "deploying", "", string(blob), false, nil); err != nil {
		t.Fatal(err)
	}
	var st ipsec.DeployState
	if err := ipsecMergeDiscovery(db, stale, &st, ipsecDiscoveryOutcome{}, 99); err != nil {
		t.Fatal(err)
	}
	if stale.DeployJSON != string(blob) || stale.DeployRev != deployRevOf(t, db, id) {
		t.Error("a no-change merge must adopt the fresh record into the caller's snapshot")
	}
}

// deployRevOf reads a tunnel's deploy record revision.
func deployRevOf(t *testing.T, db *database.Database, id uint) uint64 {
	t.Helper()
	row, err := db.GetIPSecTunnel(id)
	if err != nil {
		t.Fatal(err)
	}
	return row.DeployRev
}

// Every write of the deploy record — guarded or not — moves its revision by
// exactly one, in the same UPDATE. That is what makes "guarded on rev N" mean
// "nothing wrote the record since I read it".
func TestDeployRev_EveryWriteBumpsByOne(t *testing.T) {
	_, db, _, id, _ := advFixture(t)
	r0 := deployRevOf(t, db, id)
	if r0 == 0 {
		t.Fatalf("the deploy POST wrote the record, so its rev must be > 0, got %d", r0)
	}
	row, _ := db.GetIPSecTunnel(id)
	if err := db.TransitionIPSecDeploy(id, []string{"deploying"}, "deploying", "", row.DeployJSON, false, nil); err != nil {
		t.Fatal(err)
	}
	if r := deployRevOf(t, db, id); r != r0+1 {
		t.Fatalf("unguarded write: rev %d, want %d", r, r0+1)
	}
	if err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, r0+1, "deploying", "", row.DeployJSON, false, nil); err != nil {
		t.Fatal(err)
	}
	if r := deployRevOf(t, db, id); r != r0+2 {
		t.Fatalf("guarded write: rev %d, want %d", r, r0+2)
	}
	// A write that is refused does not move it.
	if err := db.TransitionIPSecDeployIfUnchanged(id, []string{"deploying"}, r0, "deploying", "", row.DeployJSON, false, nil); !errors.Is(err, database.ErrIPSecDeployRecordChanged) {
		t.Fatalf("stale rev: err = %v", err)
	}
	if r := deployRevOf(t, db, id); r != r0+2 {
		t.Fatalf("a refused write moved the rev to %d", r)
	}
}

// Only a write of the DEPLOY RECORD wakes a resting tunnel: a preflight
// record write (the other production writer that can touch a resting row)
// does not.
func TestAdvancer_PreflightWriteDoesNotWakeARestingTunnel(t *testing.T) {
	_, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	now := time.Now()
	origNow := ipsecAdvanceNow
	t.Cleanup(func() { ipsecAdvanceNow = origNow })
	ipsecAdvanceNow = func() time.Time { return now }
	AdvanceIPSecDeploys(context.Background(), db)
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "failed", "unknown command type")
	}
	AdvanceIPSecDeploys(context.Background(), db) // inconclusive → rests
	calls := 0
	orig := ipsecAdvanceTunnel
	t.Cleanup(func() { ipsecAdvanceTunnel = orig })
	ipsecAdvanceTunnel = func(db database.Store, m *models.IPSecTunnel, opts advanceOpts) (gin.H, bool, error) {
		calls++
		return orig(db, m, opts)
	}
	if err := db.SetIPSecPreflightState(id, `{"ends":[]}`); err != nil {
		t.Fatal(err)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if calls != 0 {
		t.Fatalf("a preflight write woke a resting tunnel (%d evaluations)", calls)
	}
}

// The bulk cleanup must not act on a discovery merge that could not be saved:
// with every guarded write lost, the second bulk call answers "discovering"
// and removes nothing.
func TestBulkRollbackOrphaned_UnsavedMergeAnswersDiscovering(t *testing.T) {
	h, db := setupTestHandler(t)
	probe, _ := setupProbeAndDevice(t, db)
	gone := makeFortiDevice(t, db, probe.ID, "203.0.113.9")
	live := makeOpnsenseDevice(t, db, probe.ID, "198.51.100.7")
	id := createTunnelRow(t, db, "fortigate", "opnsense", gone.ID, live.ID, 1)
	deployAndSettle(t, h, db, id, "up")
	if err := db.RetireDevice(gone.ID); err != nil {
		t.Fatal(err)
	}
	if report := bulkRollback(t, h); len(report) != 1 || report[0]["action"] != "discovering" {
		t.Fatalf("first call: %+v, want discovering", report)
	}
	st := deployStateOf(t, db, id)
	name := id2name(t, db, id)
	result, _ := json.Marshal(map[string]any{"steps": []map[string]any{
		{"path": "/api/ipsec/connections/searchConnection", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/ipsec/pre_shared_keys/searchItem", "status": 200, "body": `{"total":0,"rows":[]}`},
		{"path": "/api/firewall/filter/searchRule?searchPhrase=" + name, "status": 200, "body": `{"total":0,"rows":[]}`},
	}})
	advComplete(t, db, probe.ID, st.DiscoveryCommandID, "succeeded", string(result))
	before := advCommandCount(t, db)
	h.db = racingStore{db} // from here on, every guarded write loses
	report := bulkRollback(t, h)
	if len(report) != 1 || report[0]["action"] != "discovering" {
		t.Fatalf("second call with the merge unsaved: %+v, want discovering", report)
	}
	if after := advCommandCount(t, db); after != before {
		t.Errorf("an unsaved merge queued %d commands", after-before)
	}
	if s, _ := advStatus(t, db, id); s != "up" {
		t.Errorf("status = %q, want unchanged (up)", s)
	}
}

// An operator Rollback refused only because the record changed under it says
// so — not "not in a rollback-able state".
func TestRollback_RecordChangedAnswersTryAgain(t *testing.T) {
	h, db, probe, id, st := advFixture(t)
	for _, e := range st.Ends {
		advComplete(t, db, probe.ID, e.CommandID, "succeeded", `{"applied":true,"verified":true}`)
	}
	AdvanceIPSecDeploys(context.Background(), db)
	for _, e := range deployStateOf(t, db, id).Ends {
		advComplete(t, db, probe.ID, e.StatusCommandID, "succeeded", advUpDoc(id))
	}
	AdvanceIPSecDeploys(context.Background(), db)
	if s, _ := advStatus(t, db, id); s != "up" {
		t.Fatalf("setup: status %q, want up", s)
	}
	h.db = racingStore{db}
	rec := rollbackReq(t, h, id)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "changed while the rollback was starting") {
		t.Fatalf("rollback = %d %s, want 409 'changed while the rollback was starting'", rec.Code, rec.Body.String())
	}
}
