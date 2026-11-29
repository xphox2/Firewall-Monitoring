package guardrails

import (
	"regexp"
	"testing"
)

// The V2 console's filter bars.
//
// The shared Select is a form control: full width. A full-width item in a
// wrapping filter row takes the whole line, which is how the event, syslog,
// alert and trap bars came to be one select per line.
//
// The geometry itself is measured in a browser (ui-v2/e2e/filter-bars.spec.ts).
// This pins the one class that makes it true, so the cause cannot return
// through the shared control without a test saying why.
func TestV2TheFilterSelectIsContentSized(t *testing.T) {
	src := stripComments(readV2(t, "components/ui/filter-bar.tsx"))

	fn := regexp.MustCompile(`(?s)export function FilterSelect\(.*?\n}\n`).FindString(src)
	if fn == "" {
		t.Fatal("filter-bar.tsx has no FilterSelect — the filter bars need a select that is not full width")
	}
	if !regexp.MustCompile(`['" ]w-auto['" ]`).MatchString(fn) {
		t.Error("FilterSelect must carry `w-auto`: without it the Select primitive's `w-full` gives every filter its own line")
	}
	if !regexp.MustCompile(`max-w-\[`).MatchString(fn) {
		t.Error("FilterSelect must cap its width: one long device name otherwise pushes the rest of the bar onto another line")
	}
}

// TestV2TheEventFilterBarHasNoFullWidthSelect pins the shared bar itself.
//
// Events, Syslog and Traps all render through it, so one form-sized Select
// here puts a full line into three pages at once.
func TestV2TheEventFilterBarHasNoFullWidthSelect(t *testing.T) {
	src := stripComments(readV2(t, "components/events/event-filter-bar.tsx"))
	if regexp.MustCompile(`<Select[\s/>]`).MatchString(src) {
		t.Error("event-filter-bar.tsx renders the form-sized <Select>: a filter bar uses <FilterSelect>, which is not full width")
	}
	if !regexp.MustCompile(`<FilterSelect[\s/>]`).MatchString(src) {
		t.Error("event-filter-bar.tsx no longer uses <FilterSelect>")
	}
}

// TestV2ThePageFilterBarsUseTheFilterSelect covers the bars that are written
// in the page itself rather than through the shared event bar: inside a
// <FilterBar> there is a <FilterSelect> and no form-sized <Select>.
//
// The report preview's row in SystemWorkspace.tsx is not a <FilterBar>, so
// for that file this is a file-level tripwire only.
func TestV2ThePageFilterBarsUseTheFilterSelect(t *testing.T) {
	block := regexp.MustCompile(`(?s)<FilterBar[\s>].*?</FilterBar>`)
	for _, rel := range []string{
		"pages/AlertsWorkspace.tsx",
		"pages/ThreatIntelWorkspace.tsx",
	} {
		src := stripComments(readV2(t, rel))
		bars := block.FindAllString(src, -1)
		if len(bars) == 0 {
			t.Errorf("%s has no <FilterBar>", rel)
		}
		for _, bar := range bars {
			if !regexp.MustCompile(`<FilterSelect[\s/>]`).MatchString(bar) {
				t.Errorf("%s: a <FilterBar> has no <FilterSelect>", rel)
			}
			if regexp.MustCompile(`<Select[\s/>]`).MatchString(bar) {
				t.Errorf("%s: a <FilterBar> renders the form-sized <Select>, which is full width and takes a whole line of the row", rel)
			}
		}
	}
	if !regexp.MustCompile(`<FilterSelect[\s/>]`).MatchString(stripComments(readV2(t, "pages/SystemWorkspace.tsx"))) {
		t.Error("pages/SystemWorkspace.tsx: the report preview row no longer uses <FilterSelect>")
	}
}
