package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"firewall-mon/internal/database"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// idStr renders a profile id as the route parameter.
func idStr(id uint) string { return strconv.FormatUint(uint64(id), 10) }

// alertPolicyReq builds a request for the notification-profile endpoints.
func alertPolicyReq(t *testing.T, method, path, body string) (*gin.Context, *httptest.ResponseRecorder) {
	t.Helper()
	c, rec := jsonReq(method, path, body)
	return c, rec
}

// TestUpdateAlertPolicy_DefaultIsEnforcedByTheStore pins that the ONE
// default notification profile is a property of the STORE, not of whichever
// client happened to be last.
//
// The console used to demote the other default itself, in a second request:
// a failure between the two left two profiles marked default, and the alert
// engine then picked one of them by name (internal/alerts/policy.go keeps the
// last default it walks). The server now does the demotion in the same
// transaction as the promotion.
//
// It also pins the refusal: clearing the LAST default is a 400 with a
// readable reason, not a silent write — the engine resolves the default
// profile for every scope that has no override, so a fleet without one has no
// channels at all.
func TestUpdateAlertPolicy_DefaultIsEnforcedByTheStore(t *testing.T) {
	db := database.NewDatabaseForTesting(t)
	h := &Handler{db: db}

	first := &models.AlertPolicy{Name: "first", IsDefault: true, CooldownMinutes: 5}
	if err := db.CreateAlertPolicy(first); err != nil {
		t.Fatalf("create the first profile: %v", err)
	}
	second := &models.AlertPolicy{Name: "second", CooldownMinutes: 5}
	if err := db.CreateAlertPolicy(second); err != nil {
		t.Fatalf("create the second profile: %v", err)
	}

	t.Run("promoting a profile demotes the other one", func(t *testing.T) {
		body, err := json.Marshal(map[string]interface{}{
			"name":             "second",
			"cooldown_minutes": 5,
			"is_default":       true,
		})
		if err != nil {
			t.Fatalf("marshal the body: %v", err)
		}
		c, rec := alertPolicyReq(t, http.MethodPut,
			"/admin/api/alert-policies/"+idStr(second.ID), string(body))
		c.Params = gin.Params{{Key: "id", Value: idStr(second.ID)}}
		h.UpdateAlertPolicy(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("the promotion was refused: %d %s", rec.Code, rec.Body.String())
		}
		policies, err := db.GetAlertPolicies()
		if err != nil {
			t.Fatalf("read the policies back: %v", err)
		}
		defaults := 0
		for _, p := range policies {
			if p.IsDefault {
				defaults++
			}
		}
		if defaults != 1 {
			t.Errorf("%d profiles carry the default flag after the promotion, want exactly 1", defaults)
		}
		old, err := db.GetAlertPolicy(first.ID)
		if err != nil {
			t.Fatalf("read the old default back: %v", err)
		}
		if old.IsDefault {
			t.Error("the old default is still marked default after the promotion")
		}
	})

	t.Run("clearing the last default is refused with a 400", func(t *testing.T) {
		body, err := json.Marshal(map[string]interface{}{
			"name":             "second",
			"cooldown_minutes": 5,
			"is_default":       false,
		})
		if err != nil {
			t.Fatalf("marshal the body: %v", err)
		}
		c, rec := alertPolicyReq(t, http.MethodPut,
			"/admin/api/alert-policies/"+idStr(second.ID), string(body))
		c.Params = gin.Params{{Key: "id", Value: idStr(second.ID)}}
		h.UpdateAlertPolicy(c)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("clearing the only default answered %d, want 400: %s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "default") {
			t.Errorf("the refusal does not name the reason: %s", rec.Body.String())
		}
		stored, err := db.GetAlertPolicy(second.ID)
		if err != nil {
			t.Fatalf("read the profile back: %v", err)
		}
		if !stored.IsDefault {
			t.Error("the refused update still cleared the default flag")
		}
	})

	t.Run("a body without is_default keeps the stored flag", func(t *testing.T) {
		c, rec := alertPolicyReq(t, http.MethodPut,
			"/admin/api/alert-policies/"+idStr(second.ID),
			`{"name":"second","cooldown_minutes":9}`)
		c.Params = gin.Params{{Key: "id", Value: idStr(second.ID)}}
		h.UpdateAlertPolicy(c)

		if rec.Code != http.StatusOK {
			t.Fatalf("an update that does not mention is_default answered %d: %s", rec.Code, rec.Body.String())
		}
		stored, err := db.GetAlertPolicy(second.ID)
		if err != nil {
			t.Fatalf("read the profile back: %v", err)
		}
		if !stored.IsDefault {
			t.Error("an update that does not mention is_default cleared the default flag")
		}
		if stored.CooldownMinutes != 9 {
			t.Errorf("the other columns were not written: cooldown %d, want 9", stored.CooldownMinutes)
		}
	})
}

// TestDeleteAlertPolicy_DefaultIsA400 pins that deleting the default profile
// is refused as the caller's mistake, with the store's reason, and leaves the
// profile in place.
func TestDeleteAlertPolicy_DefaultIsA400(t *testing.T) {
	db := database.NewDatabaseForTesting(t)
	h := &Handler{db: db}

	def := &models.AlertPolicy{Name: "default", IsDefault: true, CooldownMinutes: 5}
	if err := db.CreateAlertPolicy(def); err != nil {
		t.Fatalf("create the default profile: %v", err)
	}

	c, rec := alertPolicyReq(t, http.MethodDelete, "/admin/api/alert-policies/"+idStr(def.ID), "")
	c.Params = gin.Params{{Key: "id", Value: idStr(def.ID)}}
	h.DeleteAlertPolicy(c)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("deleting the default answered %d, want 400: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "default") {
		t.Errorf("the refusal does not name the reason: %s", rec.Body.String())
	}
	if stored, err := db.GetAlertPolicy(def.ID); err != nil || !stored.IsDefault {
		t.Errorf("the default profile did not survive the refused delete: %v", err)
	}
}
