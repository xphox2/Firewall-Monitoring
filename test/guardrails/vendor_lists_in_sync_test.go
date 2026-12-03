package guardrails

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestVendorListsInSync pins the four hand-maintained copies of the vendor
// set to each other: the API allow-list (handlers.go validVendors), the
// console's device editor (DEVICE_VENDORS) and event-rule builder
// (VENDOR_OPTIONS), and internal/snmp's apiValidVendors
// (vendor_registry_test.go), which in turn pins the SNMP registry to the set.
// A vendor accepted by the API but missing from the editor cannot be
// selected; one in the editor but not the API is a 400 on save; one missing
// from the rule builder cannot be scoped; one missing from apiValidVendors
// escapes the registry-completeness test.
func TestVendorListsInSync(t *testing.T) {
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		return string(data)
	}
	names := func(re *regexp.Regexp, text, what string) []string {
		t.Helper()
		var out []string
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, m[1])
		}
		if len(out) == 0 {
			t.Fatalf("%s: no vendor names found — the extractor regex no longer matches the source", what)
		}
		sort.Strings(out)
		return out
	}

	goSrc := read("../../internal/api/handlers/handlers.go")
	block := regexp.MustCompile(`(?s)var validVendors = map\[string\]bool\{(.*?)\n\}`).FindStringSubmatch(goSrc)
	if block == nil {
		t.Fatal("handlers.go: validVendors map literal not found")
	}
	api := names(regexp.MustCompile(`(?m)^\s*"([a-z_]+)":\s*true,`), block[1], "validVendors")

	snmpSrc := read("../../internal/snmp/vendor_registry_test.go")
	pin := regexp.MustCompile(`(?s)var apiValidVendors = \[\]string\{(.*?)\n\}`).FindStringSubmatch(snmpSrc)
	if pin == nil {
		t.Fatal("vendor_registry_test.go: apiValidVendors slice literal not found")
	}
	snmp := names(regexp.MustCompile(`(?m)^\s*"([a-z_]+)",`), pin[1], "apiValidVendors")

	// The console's two copies: the device editor's vendor select
	// (ui-v2/src/lib/device-vendors.ts — DEVICE_VENDORS) and the event-rule
	// builder's vendor scope (ui-v2/src/lib/event-rule-fields.ts —
	// VENDOR_OPTIONS, whose empty first entry is "any vendor" and is not a
	// vendor). They are pinned HERE as well as in the console's own unit
	// tests, so a vendor added to the Go allow-list alone fails `go test`
	// and not only the JavaScript suite.
	v2Devices := readV2(t, "lib/device-vendors.ts")
	devBlock := regexp.MustCompile(`(?s)export const DEVICE_VENDORS[^=]*=\s*\[(.*?)\n\]`).FindStringSubmatch(v2Devices)
	if devBlock == nil {
		t.Fatal("ui-v2/src/lib/device-vendors.ts: DEVICE_VENDORS array literal not found")
	}
	v2Form := names(regexp.MustCompile(`value:\s*'([a-z_]+)'`), devBlock[1], "DEVICE_VENDORS")

	v2RuleSrc := readV2(t, "lib/event-rule-fields.ts")
	ruleBlock := regexp.MustCompile(`(?s)export const VENDOR_OPTIONS[^=]*=\s*\[(.*?)\n\]`).FindStringSubmatch(v2RuleSrc)
	if ruleBlock == nil {
		t.Fatal("ui-v2/src/lib/event-rule-fields.ts: VENDOR_OPTIONS array literal not found")
	}
	v2Rules := names(regexp.MustCompile(`\[\s*'([a-z_]+)'\s*,`), ruleBlock[1], "VENDOR_OPTIONS")

	for _, other := range []struct {
		what  string
		names []string
	}{
		{"internal/snmp apiValidVendors", snmp},
		{"ui-v2 device-vendors.ts DEVICE_VENDORS", v2Form},
		{"ui-v2 event-rule-fields.ts VENDOR_OPTIONS", v2Rules},
	} {
		if strings.Join(other.names, ",") != strings.Join(api, ",") {
			t.Errorf("%s = %v, but handlers.go validVendors = %v — every list must carry the same vendor set", other.what, other.names, api)
		}
	}
}

// TestV2SNMPOptionsInSync pins the V2 device editor's SNMP lists
// (ui-v2/src/lib/snmp-options.ts) to the Go code that reads the values.
//
// The protocol names are stored as typed and matched by two switch statements
// (internal/config/config.go — SNMPConfig.V3AuthProto / V3PrivProto); a name
// the console offers that neither switch knows is polled with the fallback
// protocol, and a name a switch accepts that the console does not offer
// cannot be chosen at all. The version list is validated on save
// (internal/api/handlers/handlers_devices.go — the snmp_version check), so a
// version outside it is a 400.
//
// The console's own unit test pins the same lists, but it only runs with the
// JavaScript suite: a Go-only change would pass `go test` and ship a form
// that is out of step.
func TestV2SNMPOptionsInSync(t *testing.T) {
	sorted := func(in []string) []string {
		out := append([]string(nil), in...)
		sort.Strings(out)
		return out
	}
	extract := func(re *regexp.Regexp, text, what string) []string {
		t.Helper()
		var out []string
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			out = append(out, m[1])
		}
		if len(out) == 0 {
			t.Fatalf("%s: nothing extracted — the extractor regex no longer matches the source", what)
		}
		return sorted(out)
	}

	cfg := readRepoFile(t, "internal/config/config.go")
	// goCases returns the protocol names one of the two helpers switches on.
	goCases := func(fn string) []string {
		t.Helper()
		start := strings.Index(cfg, "func (s *SNMPConfig) "+fn+"()")
		if start < 0 {
			t.Fatalf("internal/config/config.go: %s not found", fn)
		}
		body := cfg[start:]
		// Stop at the next function so the sibling helper's cases are not read.
		if end := strings.Index(body[1:], "\nfunc "); end >= 0 {
			body = body[:end+1]
		}
		return extract(regexp.MustCompile(`case "([A-Za-z0-9]+)":`), body, "config.go "+fn)
	}

	ts := readV2(t, "lib/snmp-options.ts")
	// tsValues returns the non-empty option values of one exported list. The
	// empty value is the "use the default" option, not a protocol name.
	tsValues := func(name string) []string {
		t.Helper()
		block := regexp.MustCompile(`(?s)export const ` + name + `[^=]*=\s*\[(.*?)\n\]`).FindStringSubmatch(ts)
		if block == nil {
			t.Fatalf("ui-v2/src/lib/snmp-options.ts: %s array literal not found", name)
		}
		return extract(regexp.MustCompile(`value:\s*'([A-Za-z0-9]+)'`), block[1], "snmp-options.ts "+name)
	}

	for _, pair := range []struct {
		tsName string
		goFn   string
	}{
		{"SNMP_V3_AUTH_PROTOCOLS", "V3AuthProto"},
		{"SNMP_V3_PRIV_PROTOCOLS", "V3PrivProto"},
	} {
		offered, accepted := tsValues(pair.tsName), goCases(pair.goFn)
		if strings.Join(offered, ",") != strings.Join(accepted, ",") {
			t.Errorf("snmp-options.ts %s = %v, but config.go %s switches on %v — the editor must offer exactly the protocols the Go code knows",
				pair.tsName, offered, pair.goFn, accepted)
		}
	}

	// The versions: the save handler's own check, read from its condition.
	handlers := readRepoFile(t, "internal/api/handlers/handlers_devices.go")
	check := regexp.MustCompile(`(?s)filteredUpdates\["snmp_version"\].*?\{(.*?)c\.JSON`).FindStringSubmatch(handlers)
	if check == nil {
		t.Fatal("handlers_devices.go: the snmp_version validation was not found")
	}
	accepted := extract(regexp.MustCompile(`s != "([A-Za-z0-9]+)"`), check[1], "handlers_devices.go snmp_version check")
	offered := tsValues("SNMP_VERSIONS")
	if strings.Join(offered, ",") != strings.Join(accepted, ",") {
		t.Errorf("snmp-options.ts SNMP_VERSIONS = %v, but handlers_devices.go accepts %v — a version the server refuses is a 400 on save", offered, accepted)
	}
}
