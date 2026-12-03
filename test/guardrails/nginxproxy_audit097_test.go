package guardrails

import (
	"os"
	"strings"
	"testing"
)

// TestNginxCompanionConfig_AUDIT097 pins that the hardened companion
// reverse-proxy config exists and carries every feature the audit said the
// stock docker-compose.proxy.yml was missing — TLS termination, HSTS,
// gzip and real client IP — and that the compose file points operators at
// it. The app serves no WebSocket route, so the config carries no upgrade
// plumbing: a location proxying a route that does not exist is dead config
// operators copy.
func TestNginxCompanionConfig_AUDIT097(t *testing.T) {
	const confPath = "../../docs/nginx.conf"
	data, err := os.ReadFile(confPath)
	if err != nil {
		t.Fatalf("docs/nginx.conf not found at %s — AUDIT-097 ships this hardened proxy example; err: %v", confPath, err)
	}
	conf := string(data)

	features := []struct {
		needle string
		why    string
	}{
		{"ssl_certificate", "TLS termination must be configured"},
		{"Strict-Transport-Security", "HSTS header must be sent"},
		{"gzip on", "gzip compression must be enabled"},
		{"real_ip_header", "real client IP forwarding must be configured"},
		{"X-Forwarded-Proto", "the proxy must tell the app the browser used HTTPS"},
		{"location / {", "one location must proxy the whole app"},
	}
	for _, f := range features {
		if !strings.Contains(conf, f.needle) {
			t.Errorf("docs/nginx.conf is missing %q: %s (AUDIT-097).", f.needle, f.why)
		}
	}
	for _, dead := range []string{"$http_upgrade", "$connection_upgrade", "location ~ ^/(admin/connections|admin/irc)"} {
		if strings.Contains(conf, dead) {
			t.Errorf("docs/nginx.conf carries WebSocket plumbing (%q) for a route the app does not serve.", dead)
		}
	}

	// The compose file must reference the example so operators discover it.
	const composePath = "../../docker-compose.proxy.yml"
	cdata, err := os.ReadFile(composePath)
	if err != nil {
		t.Fatalf("docker-compose.proxy.yml not found at %s; err: %v", composePath, err)
	}
	if !strings.Contains(string(cdata), "docs/nginx.conf") {
		t.Error("docker-compose.proxy.yml does not reference docs/nginx.conf (AUDIT-097): the hardened config must be discoverable from the compose file.")
	}
}
