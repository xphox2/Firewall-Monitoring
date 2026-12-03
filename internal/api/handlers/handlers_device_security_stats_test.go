package handlers

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

func callDeviceSecurityStats(t *testing.T, h *Handler, deviceID uint) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/devices/x/security-stats?hours=24", nil)
	c.Params = gin.Params{{Key: "id", Value: strconv.Itoa(int(deviceID))}}
	h.GetDeviceSecurityStats(c)
	return w
}

// TestGetDeviceSecurityStats_HistoryFailureIs500 pins that a failed history
// read is an error, not a 200 with history:null — the console shows the latter
// as "No security samples", which would be a false statement about the device.
func TestGetDeviceSecurityStats_HistoryFailureIs500(t *testing.T) {
	h, db := setupTestHandler(t)
	dev := &models.Device{Name: "fw-sec", IPAddress: "192.0.2.20"}
	if err := db.Gorm().Create(dev).Error; err != nil {
		t.Fatalf("create device: %v", err)
	}

	// With no samples the answer is still a 200: no data is not an error.
	if w := callDeviceSecurityStats(t, h, dev.ID); w.Code != http.StatusOK {
		t.Fatalf("empty history: status = %d, want 200 (%s)", w.Code, w.Body.String())
	}

	if err := db.Gorm().Migrator().DropTable(&models.SecurityStats{}); err != nil {
		t.Fatalf("drop security_stats: %v", err)
	}
	if w := callDeviceSecurityStats(t, h, dev.ID); w.Code != http.StatusInternalServerError {
		t.Fatalf("failed history read: status = %d, want 500 (%s)", w.Code, w.Body.String())
	}
}
