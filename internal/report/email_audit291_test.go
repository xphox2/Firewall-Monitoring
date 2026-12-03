package report

import (
	"strings"
	"testing"
)

// TestBuildDailyWeeklyReturnAttachments (AUDIT-291): the email render of the
// daily and weekly report embeds cid: chart images. It MUST return the PNG
// attachments alongside the html so the send path can attach them — the old
// wrappers discarded them, leaving every cid: image broken. A fleet with
// alerts + drawable devices guarantees at least the alert-timeline attachment.
func TestBuildDailyWeeklyReturnAttachments(t *testing.T) {
	t.Parallel()
	devices, dd := makeFleet(6) // device 1 has 5 critical alerts + CPU/Mem history

	for _, tc := range []struct {
		period string
		hours  int
	}{{"Daily", 24}, {"Weekly", 168}} {
		t.Run(tc.period, func(t *testing.T) {
			_, html, _, atts, err := BuildReportWithOps(devices, dd, "UTC", tc.hours, tc.period, "", false, nil, ThemeByName(""))
			if err != nil {
				t.Fatal(err)
			}
			if len(atts) == 0 {
				t.Fatal("no attachments returned — cid: chart images would be broken")
			}
			for _, a := range atts {
				if len(a.Data) == 0 {
					t.Errorf("attachment %s has no data", a.ContentID)
				}
				if !strings.Contains(html, "cid:"+a.ContentID) {
					t.Errorf("attachment %s has no matching cid: anchor in html", a.ContentID)
				}
			}
		})
	}
}
