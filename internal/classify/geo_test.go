package classify

import (
	"strings"
	"testing"
)

// Close releases a test resolver's memory-mapped databases, including any a
// Reload retired. The production resolver lives as long as the process.
func (g *GeoResolver) Close() error {
	var err error
	for _, p := range []*geoDB{g.country.Swap(nil), g.asn.Swap(nil)} {
		if p != nil {
			if e := p.closeAll(); e != nil && err == nil {
				err = e
			}
		}
	}
	g.retireMu.Lock()
	toClose := g.retired
	g.retired = nil
	g.retireMu.Unlock()
	for _, r := range toClose {
		if e := r.Close(); e != nil && err == nil {
			err = e
		}
	}
	return err
}

// TestGeoResolver_DisabledIsNilSafe verifies the disabled path: NewGeoResolver
// returns (nil, nil) and every method on the nil resolver is safe and empty.
func TestGeoResolver_DisabledIsNilSafe(t *testing.T) {
	g, err := NewGeoResolver(false, "", "")
	if err != nil {
		t.Fatalf("NewGeoResolver(disabled) err = %v, want nil", err)
	}
	if g != nil {
		t.Fatalf("NewGeoResolver(disabled) = %v, want nil", g)
	}
	if g.Enabled() {
		t.Error("nil resolver Enabled() = true, want false")
	}
	if got := g.Country("8.8.8.8"); got != "" {
		t.Errorf("nil resolver Country = %q, want empty", got)
	}
	if n, org := g.ASNInfo("8.8.8.8"); n != 0 || org != "" {
		t.Errorf("nil resolver ASNInfo = (%d,%q), want (0,\"\")", n, org)
	}
	if got := g.Source(); got != "disabled" {
		t.Errorf("nil resolver Source = %q, want \"disabled\"", got)
	}
}

// TestGeoResolver_BundleEnabled verifies that with geo enabled and no live dir,
// the embedded DB-IP Lite bundle loads and resolves known IPs correctly — this
// is the "works out of the box" guarantee and the DB-IP schema-mapping check.
func TestGeoResolver_BundleEnabled(t *testing.T) {
	g, err := NewGeoResolver(true, "", t.TempDir())
	if err != nil {
		t.Fatalf("NewGeoResolver(bundle) err = %v, want nil", err)
	}
	if g == nil || !g.Enabled() {
		t.Fatal("bundle resolver not enabled")
	}
	defer g.Close()

	if got := g.Source(); got != "bundled (DB-IP Lite)" {
		t.Errorf("Source = %q, want bundled", got)
	}
	// DB-IP Lite must map onto the geoip2 typed reader (Country.IsoCode + ASN).
	cases := []struct {
		ip, wantCC string
		wantASN    uint32
	}{
		{"8.8.8.8", "US", 15169}, // Google
		{"1.1.1.1", "AU", 13335}, // Cloudflare
	}
	for _, tc := range cases {
		if cc := g.Country(tc.ip); cc != tc.wantCC {
			t.Errorf("Country(%s) = %q, want %q", tc.ip, cc, tc.wantCC)
		}
		if n, org := g.ASNInfo(tc.ip); n != tc.wantASN || org == "" {
			t.Errorf("ASNInfo(%s) = (%d,%q), want (%d, non-empty)", tc.ip, n, org, tc.wantASN)
		}
	}
	// Private ranges are unmapped.
	if cc := g.Country("10.0.0.1"); cc != "" {
		t.Errorf("Country(private) = %q, want empty", cc)
	}
}

// TestGeoResolver_ASNInfoNet_Prefix verifies the ASN network prefix comes back
// (via the raw maxminddb LookupNetwork) alongside the number + org.
func TestGeoResolver_ASNInfoNet_Prefix(t *testing.T) {
	g, err := NewGeoResolver(true, "", t.TempDir())
	if err != nil || g == nil || !g.Enabled() {
		t.Skip("geo bundle unavailable")
	}
	defer g.Close()

	asn, org, prefix := g.ASNInfoNet("8.8.8.8")
	if asn != 15169 || org == "" {
		t.Errorf("ASNInfoNet(8.8.8.8) = (%d,%q,%q), want AS15169 + non-empty org", asn, org, prefix)
	}
	if !strings.Contains(prefix, "/") {
		t.Errorf("ASNInfoNet(8.8.8.8) prefix = %q, want a CIDR (e.g. 8.8.8.0/24)", prefix)
	}
	// Private addresses have no ASN/prefix.
	if a, o, p := g.ASNInfoNet("10.0.0.1"); a != 0 || o != "" || p != "" {
		t.Errorf("ASNInfoNet(private) = (%d,%q,%q), want all zero", a, o, p)
	}
	// A nil resolver is safe.
	var nilG *GeoResolver
	if a, o, p := nilG.ASNInfoNet("8.8.8.8"); a != 0 || o != "" || p != "" {
		t.Errorf("nil ASNInfoNet = (%d,%q,%q), want all zero", a, o, p)
	}
}

// TestGeoResolver_ReloadNilSafe verifies the reload path is nil-safe and that a
// repeated Reload on the bundle resolver doesn't flip Enabled() off.
func TestGeoResolver_ReloadNilSafe(t *testing.T) {
	var g *GeoResolver // disabled
	g.Reload()         // must not panic

	r, err := NewGeoResolver(true, "", t.TempDir())
	if err != nil {
		t.Fatalf("NewGeoResolver err = %v", err)
	}
	defer r.Close()
	r.Reload()
	if !r.Enabled() {
		t.Error("bundle resolver reported not-Enabled after Reload")
	}
}
