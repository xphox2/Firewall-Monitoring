package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// An acknowledge only ever makes the open -> acknowledged transition, and an
// acknowledge without a note keeps the note the row already has. These pin
// both rules on all three routes (single, by-ID bulk, by-filter bulk): the
// API has to hold them itself, since a client-side guard protects nobody who
// calls the endpoint directly.

// doAdminParamRequest serves a route with an :id segment: the handler is
// registered on the pattern and requested with the id filled in.
func doAdminParamRequest(t *testing.T, h func(*gin.Context), method, pattern, id string, body interface{}) *httptest.ResponseRecorder {
	t.Helper()
	router := gin.New()
	router.Handle(method, pattern, h)
	var payload []byte
	if body != nil {
		var err error
		if payload, err = json.Marshal(body); err != nil {
			t.Fatalf("marshal body: %v", err)
		}
	}
	req := httptest.NewRequest(method, strings.Replace(pattern, ":id", id, 1), bytes.NewBuffer(payload))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func loadAlert(t *testing.T, h *Handler, id uint) models.Alert {
	t.Helper()
	var a models.Alert
	if err := h.db.Gorm().First(&a, id).Error; err != nil {
		t.Fatalf("load alert %d: %v", id, err)
	}
	return a
}

// preAck marks one seeded alert acknowledged an hour ago with an
// auto-resolution note - the row whose notes prefix the MTTA statistic reads.
func preAck(t *testing.T, h *Handler, id uint) time.Time {
	t.Helper()
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := h.db.Gorm().Model(&models.Alert{}).Where("id = ?", id).Updates(map[string]interface{}{
		"acknowledged":    true,
		"acknowledged_at": at,
		"notes":           "Auto-resolved: link back up",
	}).Error; err != nil {
		t.Fatalf("pre-ack alert %d: %v", id, err)
	}
	return at
}

func setNotes(t *testing.T, h *Handler, id uint, notes string) {
	t.Helper()
	if err := h.db.Gorm().Model(&models.Alert{}).Where("id = ?", id).Update("notes", notes).Error; err != nil {
		t.Fatalf("set notes on alert %d: %v", id, err)
	}
}

func assertUntouched(t *testing.T, h *Handler, id uint, at time.Time) {
	t.Helper()
	a := loadAlert(t, h, id)
	if a.Notes != "Auto-resolved: link back up" {
		t.Errorf("acknowledged alert %d notes = %q, want them untouched", id, a.Notes)
	}
	if a.AcknowledgedAt == nil || !a.AcknowledgedAt.Equal(at) {
		t.Errorf("acknowledged alert %d acknowledged_at = %v, want the original %v", id, a.AcknowledgedAt, at)
	}
}

func assertAckedKeepingNotes(t *testing.T, h *Handler, id uint, want string) {
	t.Helper()
	a := loadAlert(t, h, id)
	if !a.Acknowledged || a.AcknowledgedAt == nil {
		t.Errorf("alert %d not acknowledged (acknowledged=%v at=%v)", id, a.Acknowledged, a.AcknowledgedAt)
	}
	if a.Notes != want {
		t.Errorf("alert %d notes = %q, want %q", id, a.Notes, want)
	}
}

func TestAcknowledgeAlert_EmptyNotesKeepExistingNotes(t *testing.T) {
	h, db := setupTestHandler(t)
	_, device := setupProbeAndDevice(t, db)
	ids := seedAlerts(t, h, device.ID, 3)
	setNotes(t, h, ids[0], "operator note")
	setNotes(t, h, ids[1], "operator note")

	path := "/api/alerts/:id/acknowledge"
	// No body at all (the classic console's row Ack with an empty note).
	if w := doAdminParamRequest(t, h.AcknowledgeAlert, "POST", path, fmt.Sprint(ids[0]), nil); w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
	}
	assertAckedKeepingNotes(t, h, ids[0], "operator note")

	// Blank notes are "no note", not a note of spaces.
	if w := doAdminParamRequest(t, h.AcknowledgeAlert, "POST", path, fmt.Sprint(ids[1]), map[string]interface{}{"notes": "  "}); w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
	}
	assertAckedKeepingNotes(t, h, ids[1], "operator note")

	// A real note on a fresh acknowledge is still stored.
	if w := doAdminParamRequest(t, h.AcknowledgeAlert, "POST", path, fmt.Sprint(ids[2]), map[string]interface{}{"notes": "on it"}); w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
	}
	assertAckedKeepingNotes(t, h, ids[2], "on it")
}

func TestAcknowledgeAlert_AlreadyAcknowledgedIsUntouched(t *testing.T) {
	h, db := setupTestHandler(t)
	_, device := setupProbeAndDevice(t, db)
	ids := seedAlerts(t, h, device.ID, 1)
	at := preAck(t, h, ids[0])

	w := doAdminParamRequest(t, h.AcknowledgeAlert, "POST", "/api/alerts/:id/acknowledge",
		fmt.Sprint(ids[0]), map[string]interface{}{"notes": "late re-ack"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s), want 200 (a repeat is a no-op, not an error)", w.Code, w.Body.String())
	}
	assertUntouched(t, h, ids[0], at)
}

func TestBulkAcknowledgeAlerts_EmptyNotesKeepExistingNotes(t *testing.T) {
	h, db := setupTestHandler(t)
	_, device := setupProbeAndDevice(t, db)
	ids := seedAlerts(t, h, device.ID, 2)
	setNotes(t, h, ids[0], "operator note")

	w := doAdminTestRequest(t, h.BulkAcknowledgeAlerts, "POST", "/api/alerts/bulk-acknowledge",
		map[string]interface{}{"ids": ids})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
	}
	assertAckedKeepingNotes(t, h, ids[0], "operator note")
	assertAckedKeepingNotes(t, h, ids[1], "")
}

func TestBulkAcknowledgeByFilter_NeverRewritesAcknowledgedRows(t *testing.T) {
	// Each of these filters matched acknowledged rows before: one with no
	// acknowledged term, and one that asks for acknowledged rows outright (the
	// History tab's "Acknowledge all N matching").
	for _, query := range []string{"severity=warning", "acknowledged=true", "severity=warning&acknowledged=true"} {
		t.Run(query, func(t *testing.T) {
			h, db := setupTestHandler(t)
			_, device := setupProbeAndDevice(t, db)
			ids := seedAlerts(t, h, device.ID, 2) // severity warning
			at := preAck(t, h, ids[0])
			setNotes(t, h, ids[1], "operator note")

			w := doAdminQueryRequest(t, h.BulkAcknowledgeAlertsByFilter,
				"POST", "/api/alerts/bulk-acknowledge-filter", query, map[string]interface{}{"notes": ""})
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
			}
			assertUntouched(t, h, ids[0], at)

			open := loadAlert(t, h, ids[1])
			if open.Notes != "operator note" {
				t.Errorf("open alert notes = %q, want them kept", open.Notes)
			}
			wantAcked := query == "severity=warning"
			if open.Acknowledged != wantAcked {
				t.Errorf("open alert acknowledged = %v, want %v", open.Acknowledged, wantAcked)
			}
		})
	}
}

func TestBulkAcknowledgeByFilter_SnoozedScopeStillHoldsWithOpenOnly(t *testing.T) {
	// The unconditional "open rows only" predicate must AND with the snooze
	// predicate (itself an OR): a snoozed open alert stays out of scope.
	h, db := setupTestHandler(t)
	_, device := setupProbeAndDevice(t, db)
	ids := seedAlerts(t, h, device.ID, 2)
	at := preAck(t, h, ids[0])
	until := time.Now().Add(time.Hour)
	if err := db.Gorm().Model(&models.Alert{}).Where("id = ?", ids[1]).Update("snoozed_until", until).Error; err != nil {
		t.Fatalf("snooze: %v", err)
	}

	w := doAdminQueryRequest(t, h.BulkAcknowledgeAlertsByFilter,
		"POST", "/api/alerts/bulk-acknowledge-filter", "severity=warning", map[string]interface{}{"notes": "sweep"})
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body=%s)", w.Code, w.Body.String())
	}
	assertUntouched(t, h, ids[0], at)
	if a := loadAlert(t, h, ids[1]); a.Acknowledged {
		t.Errorf("snoozed open alert was acknowledged; the snooze scope was lost")
	}
}
