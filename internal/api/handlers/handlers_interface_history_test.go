package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// TestGetInterfaceHistory_ReturnsTheNewestSamplesOldestFirst pins the window
// a capped answer covers: the newest samples, not the oldest. A busy
// interface has more rows in a day than the cap, and the ascending-limit
// query stopped hours before now.
func TestGetInterfaceHistory_ReturnsTheNewestSamplesOldestFirst(t *testing.T) {
	h, _ := setupTestHandler(t)
	assertInterfaceHistoryNewestOldestFirst(t, h)
}

// assertInterfaceHistoryNewestOldestFirst is the body of the newest-N test,
// shared by the SQLite unit test and the PostgreSQL integration variant: the
// DESC-limit-then-reverse query must hold on both dialects.
func assertInterfaceHistoryNewestOldestFirst(t *testing.T, h *Handler) {
	t.Helper()
	dev := &models.Device{Name: "fw-history", IPAddress: "192.0.2.10"}
	if err := h.db.Gorm().Create(dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}
	const total = interfaceHistoryLimit + 100
	newest := time.Now().Add(-time.Minute).Truncate(time.Second)
	rows := make([]models.InterfaceStats, 0, total)
	for i := 0; i < total; i++ {
		rows = append(rows, models.InterfaceStats{
			DeviceID:   dev.ID,
			Index:      3,
			Name:       "port3",
			Timestamp:  newest.Add(-time.Duration(total-1-i) * time.Minute),
			InDiscards: uint64(i),
		})
	}
	// Another interface of the same device must not leak into the answer.
	rows = append(rows, models.InterfaceStats{DeviceID: dev.ID, Index: 4, Name: "port4", Timestamp: newest})
	if err := h.db.Gorm().CreateInBatches(rows, 200).Error; err != nil {
		t.Fatalf("seed interface_stats: %v", err)
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/devices/x/interfaces/3/history?hours=24", nil)
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(dev.ID))}, {Key: "ifIndex", Value: "3"}}
	h.GetInterfaceHistory(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (%s)", w.Code, w.Body.String())
	}
	var env struct {
		Data []models.InterfaceStats `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(env.Data) != interfaceHistoryLimit {
		t.Fatalf("got %d rows, want the cap %d", len(env.Data), interfaceHistoryLimit)
	}
	for i := 1; i < len(env.Data); i++ {
		if env.Data[i].Timestamp.Before(env.Data[i-1].Timestamp) {
			t.Fatalf("rows are not oldest first at %d", i)
		}
	}
	for _, r := range env.Data {
		if r.Index != 3 {
			t.Fatalf("row of interface %d leaked into interface 3's history", r.Index)
		}
	}
	if last := env.Data[len(env.Data)-1]; last.InDiscards != total-1 {
		t.Errorf("the last row is sample %d, want the newest (%d)", last.InDiscards, total-1)
	}
	if first := env.Data[0]; first.InDiscards != total-interfaceHistoryLimit {
		t.Errorf("the first row is sample %d, want %d (the oldest of the newest %d)", first.InDiscards, total-interfaceHistoryLimit, interfaceHistoryLimit)
	}
}

// TestGetInterfaceHistory_EmptyIsAnArray pins that an interface with no rows
// answers [] rather than null.
func TestGetInterfaceHistory_EmptyIsAnArray(t *testing.T) {
	h, _ := setupTestHandler(t)
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/devices/1/interfaces/9/history", nil)
	c.Params = gin.Params{{Key: "id", Value: "1"}, {Key: "ifIndex", Value: "9"}}
	h.GetInterfaceHistory(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(env.Data) != "[]" {
		t.Errorf("data = %s, want []", env.Data)
	}
}
