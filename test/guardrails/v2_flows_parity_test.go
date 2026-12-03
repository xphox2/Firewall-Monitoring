package guardrails

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// readV2FlowsUI concatenates pages/FlowsWorkspace.tsx and components/flows/*.{ts,tsx}
// so guardrails that previously scanned the monolithic page file follow the split.
func readV2FlowsUI(t *testing.T) string {
	t.Helper()
	var sb strings.Builder
	sb.WriteString(readV2(t, "pages/FlowsWorkspace.tsx"))
	sb.WriteByte('\n')

	dir := filepath.Join(v2Src, "components", "flows")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.Contains(name, ".test.") {
			continue
		}
		if strings.HasSuffix(name, ".ts") || strings.HasSuffix(name, ".tsx") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("components/flows has no source files")
	}
	for _, name := range names {
		sb.WriteString(readV2(t, filepath.Join("components", "flows", name)))
		sb.WriteByte('\n')
	}
	return sb.String()
}

// readV2FlowsSurface reads the Flows page, components/flows/*, and lib/flows.ts.
func readV2FlowsSurface(t *testing.T) string {
	t.Helper()
	return readV2FlowsUI(t) + "\n" + readV2(t, "lib/flows.ts")
}

// TestV2FlowsStreamRunnerClosesEventSourceOnEveryExit pins that runFlowStatsStream
// closes its EventSource on result, fail, transport error, abort, and setup failure
// — an unclosed EventSource reconnects automatically and re-runs the report.
func TestV2FlowsStreamRunnerClosesEventSourceOnEveryExit(t *testing.T) {
	src := stripComments(readV2(t, "lib/flow-stats-stream.ts"))

	checks := []struct {
		name string
		re   *regexp.Regexp
	}{
		{
			name: "abort listener",
			re:   regexp.MustCompile(`(?s)const onAbort\s*=\s*\(\)\s*=>\s*\{[^}]*es\.close\(\)`),
		},
		{
			name: "result event listener",
			re:   regexp.MustCompile(`(?s)es\.addEventListener\(\s*'result'[^{]*\{[^}]*es\.close\(\)`),
		},
		{
			name: "fail event listener",
			re:   regexp.MustCompile(`(?s)es\.addEventListener\(\s*'fail'[^{]*\{[^}]*es\.close\(\)`),
		},
		{
			name: "onerror handler",
			re:   regexp.MustCompile(`(?s)es\.onerror\s*=\s*\([^)]*\)\s*=>\s*\{[^}]*es\.close\(\)`),
		},
		{
			name: "listener setup catch block",
			re:   regexp.MustCompile(`(?s)try\s*\{\s*es\.addEventListener\(.*?\}\s*catch\s*(?:\([^)]*\))?\s*\{[^}]*es\.close\(\)`),
		},
	}
	for _, c := range checks {
		if !c.re.MatchString(src) {
			t.Errorf("lib/flow-stats-stream.ts does not call es.close() in %s — an unclosed EventSource reconnects and re-runs the report", c.name)
		}
	}
}

func parseTSOptionList(t *testing.T, name, body string) map[string]string {
	t.Helper()
	out := map[string]string{}
	re := regexp.MustCompile(`\{\s*value:\s*'([^']+)',\s*label:\s*'([^']+)'\s*\}`)
	for _, m := range re.FindAllStringSubmatch(body, -1) {
		if prev, dup := out[m[1]]; dup {
			t.Errorf("lib/flows.ts %s has duplicate value %q (%q and %q)", name, m[1], prev, m[2])
		}
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		t.Fatalf("lib/flows.ts %s: parsed zero { value, label } entries", name)
	}
	return out
}

// TestV2FlowsLabelMapsMatchServer parses the server's Go category, direction,
// and protocol id -> label maps and verifies that lib/flows.ts binds every
// numeric id to the exact label the server emits.
func TestV2FlowsLabelMapsMatchServer(t *testing.T) {
	flowsLib := stripComments(readV2(t, "lib/flows.ts"))
	classifyGo := stripComments(readRepoFile(t, "internal/classify/classify.go"))
	dbFlowsGo := stripComments(readRepoFile(t, "internal/database/flows.go"))

	// 1. Categories: resolve Category iota constants + categoryNames id -> label.
	catConstBlock := regexp.MustCompile(`(?s)const\s*\(\s*(\w+\s+Category\s*=\s*iota\b.*?)\n\)`).FindStringSubmatch(classifyGo)
	if catConstBlock == nil {
		t.Fatal("internal/classify/classify.go: Category iota const block not found")
	}
	catConstIDs := map[string]string{}
	iotaIdx := 0
	for _, line := range strings.Split(catConstBlock[1], "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		catConstIDs[fields[0]] = strconv.Itoa(iotaIdx)
		iotaIdx++
	}

	catBlock := regexp.MustCompile(`(?s)var categoryNames = map\[Category\]string\{(.*?)\n\}`).FindStringSubmatch(classifyGo)
	if catBlock == nil {
		t.Fatal("internal/classify/classify.go: categoryNames map not found")
	}
	serverCats := map[string]string{}
	for _, m := range regexp.MustCompile(`(\w+):\s*"([^"]+)"`).FindAllStringSubmatch(catBlock[1], -1) {
		id, ok := catConstIDs[m[1]]
		if !ok {
			t.Fatalf("internal/classify/classify.go: categoryNames references unknown Category const %q", m[1])
		}
		serverCats[id] = m[2]
	}
	if len(serverCats) == 0 || len(serverCats) != len(catConstIDs) {
		t.Fatalf("parsed %d categoryNames entries vs %d Category constants", len(serverCats), len(catConstIDs))
	}

	catOptionsBlock := regexp.MustCompile(`(?s)APP_CATEGORY_OPTIONS\s*=\s*\[(.*?)\];`).FindStringSubmatch(flowsLib)
	if catOptionsBlock == nil {
		t.Fatal("lib/flows.ts: APP_CATEGORY_OPTIONS not found")
	}
	tsCats := parseTSOptionList(t, "APP_CATEGORY_OPTIONS", catOptionsBlock[1])
	if len(tsCats) != len(serverCats) {
		t.Errorf("lib/flows.ts APP_CATEGORY_OPTIONS has %d entries, server has %d", len(tsCats), len(serverCats))
	}
	for id, label := range serverCats {
		if got, ok := tsCats[id]; !ok || got != label {
			t.Errorf("lib/flows.ts APP_CATEGORY_OPTIONS[%q] = %q, server classify.go has %q", id, got, label)
		}
	}

	// 2. Directions: resolve Dir* uint8 constants + directionNames id -> label.
	dirConstBlock := regexp.MustCompile(`(?s)const\s*\(\s*(Dir\w+\s+uint8\s*=\s*\d+.*?)\n\)`).FindStringSubmatch(classifyGo)
	if dirConstBlock == nil {
		t.Fatal("internal/classify/classify.go: Dir* const block not found")
	}
	dirConstIDs := map[string]string{}
	for _, m := range regexp.MustCompile(`(Dir\w+)\s+uint8\s*=\s*(\d+)`).FindAllStringSubmatch(dirConstBlock[1], -1) {
		dirConstIDs[m[1]] = m[2]
	}

	dirBlock := regexp.MustCompile(`(?s)var directionNames = map\[uint8\]string\{(.*?)\n\}`).FindStringSubmatch(classifyGo)
	if dirBlock == nil {
		t.Fatal("internal/classify/classify.go: directionNames map not found")
	}
	serverDirs := map[string]string{}
	for _, m := range regexp.MustCompile(`(Dir\w+):\s*"([^"]+)"`).FindAllStringSubmatch(dirBlock[1], -1) {
		id, ok := dirConstIDs[m[1]]
		if !ok {
			t.Fatalf("internal/classify/classify.go: directionNames references unknown Dir const %q", m[1])
		}
		serverDirs[id] = m[2]
	}
	if len(serverDirs) == 0 || len(serverDirs) != len(dirConstIDs) {
		t.Fatalf("parsed %d directionNames entries vs %d Dir constants", len(serverDirs), len(dirConstIDs))
	}

	dirOptionsBlock := regexp.MustCompile(`(?s)FLOW_DIRECTIONS\s*=\s*\[(.*?)\];`).FindStringSubmatch(flowsLib)
	if dirOptionsBlock == nil {
		t.Fatal("lib/flows.ts: FLOW_DIRECTIONS not found")
	}
	tsDirs := parseTSOptionList(t, "FLOW_DIRECTIONS", dirOptionsBlock[1])
	if len(tsDirs) != len(serverDirs) {
		t.Errorf("lib/flows.ts FLOW_DIRECTIONS has %d entries, server has %d", len(tsDirs), len(serverDirs))
	}
	for id, label := range serverDirs {
		if got, ok := tsDirs[id]; !ok || got != label {
			t.Errorf("lib/flows.ts FLOW_DIRECTIONS[%q] = %q, server classify.go has %q", id, got, label)
		}
	}

	// 3. Protocols: parse protoNames num -> name from internal/database/flows.go.
	protoBlock := regexp.MustCompile(`(?s)var protoNames = map\[uint8\]string\{(.*?)\n\}`).FindStringSubmatch(dbFlowsGo)
	if protoBlock == nil {
		t.Fatal("internal/database/flows.go: protoNames map not found")
	}
	tsProtoBlock := regexp.MustCompile(`(?s)FLOW_PROTOCOLS:\s*Record<string,\s*string>\s*=\s*\{(.*?)\};`).FindStringSubmatch(flowsLib)
	if tsProtoBlock == nil {
		t.Fatal("lib/flows.ts: FLOW_PROTOCOLS map not found")
	}
	serverProtos := regexp.MustCompile(`(\d+):\s*"([^"]+)"`).FindAllStringSubmatch(protoBlock[1], -1)
	if len(serverProtos) == 0 {
		t.Fatal("parsed zero protocols from database/flows.go")
	}
	for _, m := range serverProtos {
		num, name := m[1], m[2]
		want := `'` + num + `': '` + name + `'`
		if !strings.Contains(tsProtoBlock[1], want) {
			t.Errorf("lib/flows.ts FLOW_PROTOCOLS is missing %s", want)
		}
	}
}

// legacyFlowURLKeys are the query keys old Flows links carry (the deleted
// first console's URL_KEYS, frozen here when it was removed in v0.11.483).
// Bookmarks and shared links carry them, so the Flows page must still read
// every one.
var legacyFlowURLKeys = []string{
	"hours", "site_id", "device_id", "probe_id", "protocol", "src", "dst", "dport",
	"svc", "category", "direction", "country", "asn", "source", "event", "tab",
}

// TestV2FlowUrlCoversEveryLegacyUrlKey ensures lib/flow-url.ts handles every
// URL key an old Flows link can carry.
func TestV2FlowUrlCoversEveryLegacyUrlKey(t *testing.T) {
	v2 := stripComments(readV2(t, "lib/flow-url.ts"))
	v2Block := regexp.MustCompile(`(?s)FLOW_URL_KEYS\s*=\s*\[(.*?)\]\s*as const`).FindStringSubmatch(v2)
	if v2Block == nil {
		t.Fatal("lib/flow-url.ts: FLOW_URL_KEYS not found")
	}
	for _, key := range legacyFlowURLKeys {
		if !strings.Contains(v2Block[1], `'`+key+`'`) {
			t.Errorf("lib/flow-url.ts FLOW_URL_KEYS is missing the URL key %q that old Flows links carry", key)
		}
	}
}

// v2NonTestCodeFiles returns every non-test `.ts` and `.tsx` file under `ui-v2/src`.
func v2NonTestCodeFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.Walk(v2Src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			if info.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		name := info.Name()
		if strings.HasSuffix(name, ".d.ts") ||
			strings.HasSuffix(name, ".test.ts") ||
			strings.HasSuffix(name, ".test.tsx") {
			return nil
		}
		if !strings.HasSuffix(name, ".ts") && !strings.HasSuffix(name, ".tsx") {
			return nil
		}
		rel, err := filepath.Rel(v2Src, path)
		if err != nil {
			return err
		}
		out = append(out, rel)
		return nil
	})
	if err != nil {
		t.Fatalf("walk v2 non-test code files: %v", err)
	}
	if len(out) == 0 {
		t.Fatal("no v2 non-test code files found")
	}
	return out
}

// TestV2OnlyFlagPrimitiveCallsCountryCodeToFlag ensures no non-test .ts or .tsx
// file references countryCodeToFlag outside its definition in lib/utils.ts and
// the shared <Flag> primitive in components/ui/flag.tsx (which applies .fwmon-flag
// for Windows browsers).
func TestV2OnlyFlagPrimitiveCallsCountryCodeToFlag(t *testing.T) {
	flagPath := filepath.Join("components", "ui", "flag.tsx")
	utilsPath := filepath.Join("lib", "utils.ts")
	seenFlag := false
	seenUtils := false
	for _, rel := range v2NonTestCodeFiles(t) {
		src := stripComments(readV2(t, rel))
		if rel == flagPath {
			seenFlag = true
			if !strings.Contains(src, "countryCodeToFlag") || !strings.Contains(src, "fwmon-flag") {
				t.Errorf("%s must call countryCodeToFlag and apply the fwmon-flag class", rel)
			}
			continue
		}
		if rel == utilsPath {
			seenUtils = true
			if !strings.Contains(src, "export function countryCodeToFlag") {
				t.Errorf("%s must define export function countryCodeToFlag", rel)
			}
			continue
		}
		if strings.Contains(src, "countryCodeToFlag") {
			t.Errorf("%s references countryCodeToFlag directly — use <Flag code={...} /> so .fwmon-flag is always applied", rel)
		}
	}
	if !seenFlag {
		t.Fatalf("did not find %s during source scan", flagPath)
	}
	if !seenUtils {
		t.Fatalf("did not find %s during source scan", utilsPath)
	}
}

// TestV2FlowsUsesStatsStreamAndEvents pins that the v2 Flows page drives its
// aggregate statistics from /admin/api/flows/stats/stream and listens to all
// three server event names (progress, result, fail).
func TestV2FlowsUsesStatsStreamAndEvents(t *testing.T) {
	page := stripComments(readV2(t, "pages/FlowsWorkspace.tsx"))
	hook := stripComments(readV2(t, "components/flows/use-flow-stats.ts"))
	stream := stripComments(readV2(t, "lib/flow-stats-stream.ts"))

	if !strings.Contains(page, "useFlowStats(") {
		t.Error("FlowsWorkspace.tsx does not call useFlowStats")
	}
	if !strings.Contains(hook, "runFlowStatsStream(") {
		t.Error("use-flow-stats.ts does not call runFlowStatsStream")
	}
	if !strings.Contains(stream, "/admin/api/flows/stats/stream?") {
		t.Error("lib/flow-stats-stream.ts does not connect to /admin/api/flows/stats/stream?")
	}
	for _, ev := range []string{"'progress'", "'result'", "'fail'"} {
		if !strings.Contains(stream, "es.addEventListener("+ev) {
			t.Errorf("lib/flow-stats-stream.ts does not listen for SSE event %s", ev)
		}
	}
}

// extractUseQueryBlocks returns the parenthesised argument text of every
// `useQuery(...)` call in `src` so query options can be pinned per query
// rather than satisfied by another `useQuery` in the same file.
func extractUseQueryBlocks(src string) []string {
	re := regexp.MustCompile(`\buseQuery\s*(?:<[^>]*>)?\s*\(`)
	var blocks []string
	for _, m := range re.FindAllStringIndex(src, -1) {
		openParen := m[1] - 1
		depth := 0
		for i := openParen; i < len(src); i++ {
			switch src[i] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					blocks = append(blocks, src[openParen:i+1])
					i = len(src)
				}
			}
		}
	}
	return blocks
}

func findQueryBlock(t *testing.T, rel string, blocks []string, needle string) string {
	t.Helper()
	for _, b := range blocks {
		if strings.Contains(b, needle) {
			return b
		}
	}
	t.Fatalf("%s: did not find a useQuery(...) block containing %q", rel, needle)
	return ""
}

// TestV2FlowsStatsAndDetectionsDoNotAutoPollOrFocusRefetch pins per query that
// the stats, detections, and reclassification-status queries never auto-poll and
// explicitly set both `refetchOnWindowFocus: false` and `refetchOnReconnect: false`
// (while summary-status keeps its 5-minute poll and disables focus/reconnect refetch).
func TestV2FlowsStatsAndDetectionsDoNotAutoPollOrFocusRefetch(t *testing.T) {
	statsRel := "components/flows/use-flow-stats.ts"
	statsBlocks := extractUseQueryBlocks(stripComments(readV2(t, statsRel)))
	statsQuery := findQueryBlock(t, statsRel, statsBlocks, "runFlowStatsStream")
	if strings.Contains(statsQuery, "refetchInterval") {
		t.Errorf("%s stats query sets refetchInterval — Flows stats must not auto-poll", statsRel)
	}
	for _, opt := range []string{"refetchOnWindowFocus: false", "refetchOnReconnect: false"} {
		if !strings.Contains(statsQuery, opt) {
			t.Errorf("%s stats query must explicitly set %s", statsRel, opt)
		}
	}

	detRel := "components/flows/flow-detections.tsx"
	detBlocks := extractUseQueryBlocks(stripComments(readV2(t, detRel)))
	_ = findQueryBlock(t, detRel, detBlocks, "/admin/api/flows/detections")
	for idx, q := range detBlocks {
		if strings.Contains(q, "refetchInterval") {
			t.Errorf("%s useQuery #%d sets refetchInterval — Flows detections must not auto-poll", detRel, idx+1)
		}
		for _, opt := range []string{"refetchOnWindowFocus: false", "refetchOnReconnect: false"} {
			if !strings.Contains(q, opt) {
				t.Errorf("%s useQuery #%d must explicitly set %s", detRel, idx+1, opt)
			}
		}
	}

	statusRel := "components/flows/flow-status.tsx"
	statusBlocks := extractUseQueryBlocks(stripComments(readV2(t, statusRel)))
	reclassQuery := findQueryBlock(t, statusRel, statusBlocks, "/admin/api/flows/reclassify/status")
	if strings.Contains(reclassQuery, "refetchInterval") {
		t.Errorf("%s reclassification-status query sets refetchInterval — it must load on page entry only", statusRel)
	}
	for _, opt := range []string{"refetchOnWindowFocus: false", "refetchOnReconnect: false"} {
		if !strings.Contains(reclassQuery, opt) {
			t.Errorf("%s reclassification-status query must explicitly set %s", statusRel, opt)
		}
	}

	summaryQuery := findQueryBlock(t, statusRel, statusBlocks, "/admin/api/flows/summary/status")
	for _, opt := range []string{"refetchOnWindowFocus: false", "refetchOnReconnect: false"} {
		if !strings.Contains(summaryQuery, opt) {
			t.Errorf("%s summary-status query must explicitly set %s", statusRel, opt)
		}
	}
}

// TestV2FlowsSamplesLoadFailureIsAnnounced pins that the Flow Samples error
// banner in `flow-samples.tsx` carries `role="alert"`. Unlike inline JSX strings
// caught by `TestV2EveryLoadFailureIsAnnounced`, the samples `"Could not load …"`
// message is produced in `lib/flow-samples-state.ts` (`.ts`, not `.tsx`).
func TestV2FlowsSamplesLoadFailureIsAnnounced(t *testing.T) {
	stateSrc := stripComments(readV2(t, "lib/flow-samples-state.ts"))
	if !strings.Contains(stateSrc, "Could not load") {
		t.Fatal("lib/flow-samples-state.ts no longer defines the 'Could not load' samples failure text")
	}

	samplesRel := "components/flows/flow-samples.tsx"
	samplesSrc := stripComments(readV2(t, samplesRel))
	errBranch := regexp.MustCompile(`(?s)notice\?\.kind\s*===\s*'error'\s*\?(.*?):\s*null`).FindStringSubmatchIndex(samplesSrc)
	if errBranch == nil {
		t.Fatalf("%s: could not locate samplesState.notice?.kind === 'error' branch", samplesRel)
	}
	branchStart, branchEnd := errBranch[2], errBranch[3]
	msgRel := strings.Index(samplesSrc[branchStart:branchEnd], "notice.message")
	if msgRel < 0 {
		t.Fatalf("%s: error branch does not render notice.message", samplesRel)
	}
	msgPos := branchStart + msgRel
	if !alertOnContainingElement(samplesSrc, msgPos) {
		line := strings.Count(samplesSrc[:msgPos], "\n") + 1
		t.Errorf("%s:%d renders the samples error notice without role=\"alert\" on its containing element", samplesRel, line)
	}
}

// TestV2FlowsSamplesHookUsesNoTimer pins that the samples hook and state machine
// never poll or schedule timers.
func TestV2FlowsSamplesHookUsesNoTimer(t *testing.T) {
	for _, rel := range []string{
		"components/flows/use-flow-samples.ts",
		"lib/flow-samples-state.ts",
	} {
		src := stripComments(readV2(t, rel))
		for _, banned := range []string{"setInterval", "setTimeout", "refetchInterval"} {
			if strings.Contains(src, banned) {
				t.Errorf("%s uses %s — the samples state machine must use no timer", rel, banned)
			}
		}
	}
}

// TestV2FlowsNeverReplacesSearchParamsWithBareTab pins that switching tabs on
// Flows never wipes active filter query parameters via `setSearchParams({ tab })`.
func TestV2FlowsNeverReplacesSearchParamsWithBareTab(t *testing.T) {
	bareTab := regexp.MustCompile(`setSearchParams\s*\(\s*\{\s*tab\b`)
	targets := []string{
		readV2FlowsUI(t),
		readV2(t, "lib/flow-url.ts"),
		readV2(t, "lib/flow-view.ts"),
	}
	for _, raw := range targets {
		src := stripComments(raw)
		if bareTab.MatchString(src) {
			t.Error("Flows code calls setSearchParams({ tab }) which wipes every active filter parameter from the URL")
		}
	}
}
