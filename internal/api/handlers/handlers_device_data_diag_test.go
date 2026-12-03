package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

// TestGetDeviceDataDiag_NoDatabaseIs503 pins that a server without its
// database says so. It used to answer 200 with data:null, which the console's
// diagnostics drawer read as an empty device list and so told the operator the
// device was not active.
func TestGetDeviceDataDiag_NoDatabaseIs503(t *testing.T) {
	h := &Handler{} // no database
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/admin/api/dashboard/diag", nil)
	h.GetDeviceDataDiag(c)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (%s)", w.Code, w.Body.String())
	}
}
