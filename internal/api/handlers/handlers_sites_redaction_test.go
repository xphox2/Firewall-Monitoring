package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"firewall-mon/internal/httputil"
	"firewall-mon/internal/models"

	"github.com/gin-gonic/gin"
)

// TestUpdateSite_RedactsProbes: a site update answers with the site read back
// through db.GetSite, which preloads Site.Probes — the registration-key hash
// and the TLS material. The route is operator-level, so the response must
// carry the mask, never the stored values.
func TestUpdateSite_RedactsProbes(t *testing.T) {
	h, db := setupTestHandler(t)

	site := &models.Site{Name: "redact-site"}
	if err := db.Gorm().Create(site).Error; err != nil {
		t.Fatalf("create site: %v", err)
	}
	probe := &models.Probe{
		Name:            "redact-probe",
		SiteID:          site.ID,
		RegistrationKey: "sha256:stored-hash",
		TLSCertPath:     "/etc/fwmon/probe.crt",
		TLSKeyPath:      "/etc/fwmon/probe.key",
	}
	if err := db.Gorm().Create(probe).Error; err != nil {
		t.Fatalf("create probe: %v", err)
	}

	router := gin.New()
	router.PUT("/admin/api/sites/:id", h.UpdateSite)
	body, _ := json.Marshal(map[string]interface{}{"name": "redact-site-renamed"})
	req := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/admin/api/sites/%d", site.ID), bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("UpdateSite: status=%d body=%s", w.Code, w.Body.String())
	}

	var got struct {
		Data models.Site `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(got.Data.Probes) != 1 {
		t.Fatalf("response carries %d probes, want 1 (the read-back preloads them)", len(got.Data.Probes))
	}
	p := got.Data.Probes[0]
	for field, v := range map[string]string{
		"registration_key": p.RegistrationKey,
		"tls_cert_path":    p.TLSCertPath,
		"tls_key_path":     p.TLSKeyPath,
	} {
		if v != httputil.RedactedMask {
			t.Errorf("PUT /sites/:id probe %s = %q, want the mask", field, v)
		}
	}
}
