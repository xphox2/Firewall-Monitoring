package guardrails

import (
	"os"
	"strings"
	"testing"
)

// Drag-to-zoom re-queries real data (v0.11.270). These pin the mechanisms that
// would silently regress to "zoom only stretches the points already loaded",
// or to a loading state that cannot be cancelled or never goes away.

func TestPublicModal_ZoomRequeries(t *testing.T) {
	js := readJS(t, "public-dashboard.js")
	must := func(sub, why string) {
		t.Helper()
		if !strings.Contains(js, sub) {
			t.Errorf("public-dashboard.js is missing %q — %s", sub, why)
		}
	}
	must("onZoomComplete: function(ctx) { onModalZoom(ctx.chart); }", "a drag or wheel zoom re-queries")
	must("if (lo <= 0 && hi >= n - 1) return;", "zooming out to the whole loaded range fetches nothing")
	must("if (modalLastReq && modalLastReq[0] === lo && modalLastReq[1] === hi) return;", "duplicate callbacks are absorbed")
	must("modalLastReq = null; // labels are re-based", "the memo resets on every render")
	must("if (modalWidgetDef) { modalWindow = null; loadModal(); }", "Reset re-fetches the dashboard range")
	must("fetch(url, { signal: signal })", "the modal fetch is cancellable")
	must("if (restore) restore();\n                showModalNotice(", "an empty zoom restores the previous view and says so")
	must("var failed = modalWindow; // Retry asks for the view that failed", "Retry re-asks for the window that failed")
	if strings.Contains(js, "setTimeout(function() { onModalZoom") || strings.Contains(js, "wheelTimer") {
		t.Error("no app-side wheel debounce: chartjs-plugin-zoom already debounces wheel before onZoomComplete")
	}
	i := strings.Index(js, "btn-reset-zoom")
	if i < 0 || strings.Contains(js[i:i+400], "modalChart.resetZoom()") {
		t.Error("the Reset button must re-fetch, not call the plugin's resetZoom (which stretches back only to the zoomed data)")
	}
	html, err := os.ReadFile("../../web/public/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(html), "@media (prefers-reduced-motion: reduce) { .chart-load-overlay, .chart-load-spinner { animation: none; } }") {
		t.Error("the public overlay must respect reduced motion")
	}
}
