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
