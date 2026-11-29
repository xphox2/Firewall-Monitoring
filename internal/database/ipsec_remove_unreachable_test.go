package database

import (
	"strconv"
	"strings"
	"testing"
)

// IPSecRemoveAllUnreachable must PROVE nothing was removed: the collector
// lists only non-OK steps (capped at 40), so the listed steps alone are not
// enough.
func TestIPSecRemoveAllUnreachable(t *testing.T) {
	reset := `unreachable: Get \"https://10.0.5.254:443/api/v2/cmdb/firewall/policy/42901\": read tcp 10.0.5.25:52508->10.0.5.254:443: read: connection reset by peer`
	cases := []struct {
		name      string
		result    string
		want      bool
		wantCause string
	}{
		{"all six reset (fwm-t14)", `{"steps_ok":0,"steps_total":2,"steps":[{"path":"/a","status":0,"note":"` + reset + `"},{"path":"/b","status":0,"note":"` + reset + `"}]}`, true, "connection reset by peer"},
		{"a step succeeded", `{"steps_ok":1,"steps_total":2,"steps":[{"path":"/a","status":0,"note":"` + reset + `"}]}`, false, ""},
		// Past the collector's 40-row cap: steps_ok == 0 still proves nothing
		// was removed, and listed + omitted must account for every step.
		{"steps omitted past the cap, all listed unreachable", `{"steps_ok":0,"steps_total":2,"steps_omitted":1,"steps":[{"path":"/a","status":0,"note":"` + reset + `"}]}`, true, "connection reset by peer"},
		{"steps omitted but a step succeeded", `{"steps_ok":1,"steps_total":3,"steps_omitted":1,"steps":[{"path":"/a","status":0,"note":"` + reset + `"}]}`, false, ""},
		{"listed + omitted do not add up", `{"steps_ok":0,"steps_total":41,"steps_omitted":1,"steps":[{"path":"/a","status":0,"note":"` + reset + `"}]}`, false, ""},
		{"fewer listed than total", `{"steps_ok":0,"steps_total":3,"steps":[{"path":"/a","status":0,"note":"` + reset + `"}]}`, false, ""},
		{"collector friendly timeout keeps only the cause", `{"steps_ok":0,"steps_total":1,"steps":[{"path":"/a","status":0,"note":"unreachable: connection timed out — the API did not respond. Check that HTTPS admin access is enabled"}]}`, true, "connection timed out"},
		{"OPNsense wording is never 'unreachable'", `{"steps_ok":0,"steps_total":1,"steps":[{"path":"/a","status":500,"note":"delete failed: HTTP 500"}]}`, false, ""},
		{"no steps", `{"steps_ok":0,"steps_total":0}`, false, ""},
		{"not JSON", `boom`, false, ""},
		{"timeout text without ': '", `{"steps_ok":0,"steps_total":1,"steps":[{"path":"/a","status":0,"note":"unreachable: i/o timeout"}]}`, true, "i/o timeout"},
	}
	// The collector's real cap shape: 40 failed steps listed, the 41st only
	// counted in steps_omitted (Firewall-Collector internal/fwapi/apply.go).
	var listed []string
	for i := 0; i < 40; i++ {
		listed = append(listed, `{"path":"/p`+strconv.Itoa(i)+`","status":0,"note":"`+reset+`"}`)
	}
	capShape := `{"steps_ok":0,"steps_total":41,"steps_omitted":1,"steps":[` + strings.Join(listed, ",") + `]}`
	cases = append(cases, struct {
		name      string
		result    string
		want      bool
		wantCause string
	}{"collector cap shape: 40 listed + 1 omitted", capShape, true, "connection reset by peer"})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cause := IPSecRemoveAllUnreachable([]byte(tc.result))
			if got != tc.want || cause != tc.wantCause {
				t.Fatalf("= (%v, %q), want (%v, %q)", got, cause, tc.want, tc.wantCause)
			}
		})
	}
}

func TestIPSecNetCause_Capped(t *testing.T) {
	long := strings.Repeat("x", 300)
	if got := ipsecNetCause(long); len([]rune(got)) != 121 || !strings.HasSuffix(got, "…") {
		t.Fatalf("a cause without ': ' must be capped at 120 runes + ellipsis, got %d runes", len([]rune(got)))
	}
}
