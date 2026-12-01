package guardrails

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The V2 console's workflows must stay in step with the server's, and its
// failures must not be silent.
//
// Each test here pins something that was WRONG in the V2 console and would
// otherwise drift back:
//
//   - the V2 console could not CREATE or EDIT a device connection (only
//     delete), although the server's endpoints were live and unused;
//   - the V2 console could not acknowledge or snooze alerts ACROSS PAGES,
//     although the server's by-filter endpoints were live and unused;
//   - 7 of the console's 59 mutations had no error handler, so a failed
//     action — revoking an API token, retiring a device — failed SILENTLY;
//   - the connection-type list the console offers was not pinned to the
//     server's allowlist, which is the AUDIT-184 guard (connection_type is
//     rendered by the badge helpers, so a value outside the list is
//     rejected by the server and must not be offered).
//
// The mutations check parses the TypeScript rather than grepping for it: a
// mutation's options object is brace-matched, so an `onError` belonging to a
// NEIGHBOURING mutation cannot be mistaken for this one's.

// v2Src is the V2 console's source root.
const v2Src = "../../ui-v2/src"

func readV2(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(v2Src, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

// TestV2ConsoleCreatesAndEditsConnections pins the create/edit workflow.
//
// The server's endpoints: POST /admin/api/connections (create) and
// PUT /admin/api/connections/:id (partial update). The V2 console had only
// DELETE, so a link between two devices could not be declared or corrected
// from it at all.
func TestV2ConsoleCreatesAndEditsConnections(t *testing.T) {
	editor := readV2(t, "components/topology/connection-editor.tsx")
	workspace := readV2(t, "pages/TopologyWorkspace.tsx")

	for _, needle := range []string{
		// Both verbs, against the right paths.
		"'/admin/api/connections'",
		"/admin/api/connections/${connection.id}",
		"method: connection ? 'PUT' : 'POST'",
		// The endpoints are the ONLY way to declare a link; the console must
		// actually offer them, not merely be able to call them.
		"New connection",
		"setConnToEdit(row.original)",
		"<ConnectionEditor",
	} {
		if !strings.Contains(editor+workspace, needle) {
			t.Errorf("the V2 console is missing %q — it must be able to CREATE and EDIT a device connection, not only delete one", needle)
		}
	}

	// The fields the server binds. A body the server does not accept is
	// silently dropped, so the form must send the server's names.
	for _, needle := range []string{
		"source_device_id",
		"dest_device_id",
		"connection_type",
	} {
		if !strings.Contains(editor, needle) {
			t.Errorf("connection-editor.tsx missing %q — the server binds this field name", needle)
		}
	}
}

// TestV2ConsoleBulkActionsCanCrossPages pins the cross-page selection.
//
// The server's endpoints: POST /admin/api/alerts/bulk-acknowledge-filter and
// POST /admin/api/alerts/bulk-snooze-filter. Both take the filter in the
// QUERY and require at least one filter.
func TestV2ConsoleBulkActionsCanCrossPages(t *testing.T) {
	alerts := readV2(t, "pages/AlertsWorkspace.tsx")

	for _, needle := range []string{
		"/admin/api/alerts/bulk-acknowledge-filter?",
		"/admin/api/alerts/bulk-snooze-filter?",
		"setSelectAllMatching(true)",
		"selectAllMatching ? bulkAckFilter.mutate() : bulkAck.mutate()",
		"selectAllMatching ? bulkSnoozeFilter.mutate() : bulkSnooze.mutate()",
	} {
		if !strings.Contains(alerts, needle) {
			t.Errorf("AlertsWorkspace.tsx missing %q — the operator must be able to act on every alert matching the filter, not only the rows on one page", needle)
		}
	}

	// The cross-page action must carry the SITE: the server scopes the bulk
	// action by site (handlers_analytics.go, bulkAlertFilter). It once could
	// not, and the classic console's "Select all N matching" under a site
	// filter acknowledged alerts in every site.
	bulk := stripComments(readV2(t, "lib/alerts.ts"))
	bulkFn := regexp.MustCompile(`(?s)export function buildAlertBulkFilterQuery\(.*?\n\}`).FindString(bulk)
	if bulkFn == "" {
		t.Fatal("lib/alerts.ts missing buildAlertBulkFilterQuery — the cross-page bulk action must build its query in one tested place")
	}
	if !strings.Contains(bulkFn, "params.set('site_id'") {
		t.Error("buildAlertBulkFilterQuery does not send site_id — under a site filter the action would reach every site")
	}
	server := stripComments(readRepoFile(t, "internal/api/handlers/handlers_analytics.go"))
	if !strings.Contains(server, `c.Query("site_id")`) || !strings.Contains(server, "filter.SiteID = v") {
		t.Error("the bulk-by-filter handler does not read site_id — a site-scoped request would widen to every site")
	}
}

// TestV2MutationsAllReportFailures pins that no mutation fails silently.
//
// A mutation without an onError leaves the operator looking at a button that
// did nothing. Revoking an API token that failed silently is the worst case:
// the operator believes the token is dead when it is still live.
func TestV2MutationsAllReportFailures(t *testing.T) {
	var files []string
	err := filepath.Walk(v2Src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".tsx") {
			return nil
		}
		files = append(files, path)
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", v2Src, err)
	}
	sort.Strings(files)

	// useMutation( — the call, not the import.
	call := regexp.MustCompile(`useMutation`)

	total := 0
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		src := string(body)
		for _, loc := range call.FindAllStringIndex(src, -1) {
			line := strings.Count(src[:loc[0]], "\n") + 1
			// The WHOLE line, so an import statement is recognised: the match
			// sits mid-line, so slicing from the match would miss the
			// "import" keyword.
			lineStart := strings.LastIndexByte(src[:loc[0]], '\n') + 1
			lineEnd := strings.IndexByte(src[loc[0]:], '\n')
			if lineEnd < 0 {
				lineEnd = len(src)
			} else {
				lineEnd += loc[0]
			}
			lineText := src[lineStart:lineEnd]
			if strings.Contains(lineText, "import") {
				continue // the import statement
			}
			// The options object: the first '{' after the call.
			open := strings.IndexByte(src[loc[1]:], '{')
			if open < 0 {
				continue
			}
			open += loc[1]
			depth := 0
			end := open
			for ; end < len(src); end++ {
				switch src[end] {
				case '{':
					depth++
				case '}':
					depth--
					if depth == 0 {
						end++
						goto done
					}
				}
			}
		done:
			if end <= open {
				continue
			}
			total++
			if !strings.Contains(src[open:end], "onError") {
				t.Errorf("%s:%d — a useMutation with no onError fails SILENTLY: the operator sees a button that did nothing", file, line)
			}
		}
	}
	if total == 0 {
		t.Fatal("no useMutation calls found — the scan is broken, not the console clean")
	}
	t.Logf("scanned %d useMutation call sites", total)
}

// TestV2ConnectionTypesMatchTheServer pins the console's list of connection
// types to the server's allowlist.
//
// The server rejects anything outside the list (AUDIT-184: connection_type is
// rendered by the badge helpers, so it is an XSS vector and is allowlisted).
// The console must offer exactly what the server accepts — no more, because
// an offered type would 400; no less, because a valid type that is not
// offered cannot be used.
//
// The server's list is PARSED from the Go source, not copied here: a copy
// would pass against a stale server allowlist and let the two drift apart
// unnoticed, which is the whole point of the test.
func TestV2ConnectionTypesMatchTheServer(t *testing.T) {
	editor := readV2(t, "components/topology/connection-editor.tsx")

	block := regexp.MustCompile(`(?s)CONNECTION_TYPES\s*=\s*\[(.*?)\]`).FindStringSubmatch(editor)
	if block == nil {
		t.Fatal("connection-editor.tsx missing the CONNECTION_TYPES list — the console must offer the connection types the server accepts")
	}
	quoted := regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllStringSubmatch(block[1], -1)
	got := map[string]bool{}
	for _, m := range quoted {
		got[m[1]] = true
	}

	// The server's allowlist, parsed from its source.
	goSrc := readRepoFile(t, "internal/api/handlers/handlers_connections.go")
	serverBlock := regexp.MustCompile(`(?s)var validConnectionTypes = map\[string\]bool\{(.*?)\n\}`).FindStringSubmatch(goSrc)
	if serverBlock == nil {
		t.Fatal("handlers_connections.go: validConnectionTypes not found — the server's allowlist is the source of truth for the console's list")
	}
	serverQuoted := regexp.MustCompile(`"([a-z0-9_]+)"`).FindAllStringSubmatch(serverBlock[1], -1)
	want := map[string]bool{}
	for _, m := range serverQuoted {
		want[m[1]] = true
	}
	if len(want) == 0 {
		t.Fatal("the server's connection-type allowlist parsed empty — the parser is broken, not the server")
	}

	for typ := range want {
		if !got[typ] {
			t.Errorf("the console does not offer connection type %q — the server accepts it, so not offering it makes a valid link impossible to declare", typ)
		}
	}
	for typ := range got {
		if !want[typ] {
			t.Errorf("the console offers connection type %q — the server rejects it with 400 (AUDIT-184 allowlist)", typ)
		}
	}
}

// TestV2ConnectionEditorSendsOnlyRealColumns pins the connection editor's
// request body to the columns the model actually has.
//
// models.DeviceConnection has NO Description column (only Notes), but the
// server's update allowlist listed "description". A client that sent it got
// a 500 on EVERY update, because a GORM map update turns the key into a
// column name. The console had the same field, so every edit failed.
//
// The check is general: every field the editor's body carries must be a
// column of the model, and a column the model does not have must not be
// offered as a form field.
func TestV2ConnectionEditorSendsOnlyRealColumns(t *testing.T) {
	editor := readV2(t, "components/topology/connection-editor.tsx")

	// The body the editor builds.
	body := regexp.MustCompile(`(?s)const body: Record<string, unknown> = \{(.*?)\n      \};`).FindStringSubmatch(editor)
	if body == nil {
		t.Fatal("connection-editor.tsx: could not find the request body — the guard is looking for `const body: Record<string, unknown> = {`")
	}
	sent := regexp.MustCompile(`(?m)^\s*([a-z_]+):`).FindAllStringSubmatch(body[1], -1)
	if len(sent) == 0 {
		t.Fatal("connection-editor.tsx: the request body is empty — the guard is broken, not the editor")
	}

	// The model's columns.
	modelSrc := readRepoFile(t, "internal/models/models.go")
	structBlock := regexp.MustCompile(`(?s)type DeviceConnection struct \{(.*?)\n\}`).FindStringSubmatch(modelSrc)
	if structBlock == nil {
		t.Fatal("models.go: type DeviceConnection not found")
	}
	columns := map[string]bool{}
	for _, m := range regexp.MustCompile(`json:"([a-z0-9_]+)`).FindAllStringSubmatch(structBlock[1], -1) {
		columns[m[1]] = true
	}
	if len(columns) == 0 {
		t.Fatal("the model's columns parsed empty — the parser is broken, not the model")
	}

	for _, m := range sent {
		field := m[1]
		if !columns[field] {
			t.Errorf("connection-editor.tsx sends %q, which is not a column of models.DeviceConnection — the server would ignore it on create and 500 on update", field)
		}
	}
}

// readRepoFile is the package's existing helper (passkey_ui_test.go): it
// reads a file from the repository root.

// ---------------------------------------------------------------------------
// TypeScript / JavaScript comment stripping for the IPSec guardrails.
//
// WHY a scanner and not the regex strippers above (stripComments,
// stripJSComments): a substring guardrail is only worth something if a needle
// that merely sits in a COMMENT does not satisfy it. A regex stripper cannot
// tell a comment from a `//` inside a string, a template or a regex literal,
// and a naive scanner loses string/code parity on a JSX-text apostrophe
// ("hasn't") or on a `"` inside a regex literal (ui-v2/src/lib/flows.ts:495),
// after which every comment in the rest of the file survives — silently.
//
// So this scanner tracks strings, templates (with ${…} holes as code) and
// regex literals, and it REPORTS whether it ended cleanly (ok). readV2Code
// and readRepoCode fail the test when it did not, so a parity break can never
// pass unnoticed. The regex-literal count is returned too: the whole-file
// proof (ts_comment_stripper_test.go) pins it per file, so a JSX slash
// misread as a regex fails loudly instead of swallowing a comment.
//
// The existing regex strippers stay as they are for their callers: replacing
// them would change the line structure some callers compute positions from.
// ---------------------------------------------------------------------------

// tsScan is the detailed result of scanning one source.
type tsScan struct {
	code    string
	regexes int
	ok      bool
	// openQuoteLines are the source texts of quote strings ('…' or "…") that a
	// NEWLINE ended rather than a closing quote: JSX text apostrophes. A
	// comment opener inside one would not be stripped, so the whole-file proof
	// asserts none of them contains one (the scanner's one known blind spot).
	openQuoteLines []string
}

// scanTS strips // and /* */ comments from TypeScript / TSX / JavaScript
// source, keeping every newline, and reports how many regex literals it saw
// and whether it ended cleanly in code state.
func scanTS(src string) (code string, regexes int, ok bool) {
	s := scanTSDetail(src)
	return s.code, s.regexes, s.ok
}

// stripTSComments is scanTS without the regex count.
func stripTSComments(src string) (string, bool) {
	s := scanTSDetail(src)
	return s.code, s.ok
}

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// regexMayStart reports whether a `/` at this point opens a regex literal,
// judged from the code emitted so far (comments already removed).
//
// It opens one after `( , = : [ ! & | ? { ; +`, after an arrow `=>`, and after
// the whole keywords `return` / `typeof`. Never after `}` (JSX `{expr} />` and
// `{a}/{b}` text), `)`, `]`, an identifier, a number, a string or `<`/`>`
// (JSX tags), and never at the start of the source.
func regexMayStart(out []byte) bool {
	i := len(out) - 1
	for i >= 0 && (out[i] == ' ' || out[i] == '\t' || out[i] == '\n' || out[i] == '\r') {
		i--
	}
	if i < 0 {
		return false
	}
	c := out[i]
	switch c {
	case '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';', '+':
		return true
	case '>':
		return i > 0 && out[i-1] == '='
	}
	if isIdentByte(c) {
		j := i
		for j >= 0 && isIdentByte(out[j]) {
			j--
		}
		word := string(out[j+1 : i+1])
		return word == "return" || word == "typeof"
	}
	return false
}

func scanTSDetail(src string) tsScan {
	const (
		stCode = iota
		stLine
		stBlock
		stSingle
		stDouble
		stTemplate
		stRegex
		stRegexClass
	)
	var res tsScan
	out := make([]byte, 0, len(src))
	state := stCode
	// holes is the template stack: one entry per open ${…} hole, holding the
	// depth of plain { } braces opened inside that hole.
	var holes []int
	quoteStart := 0
	failed := false
	for i := 0; i < len(src); i++ {
		c := src[i]
		var next byte
		if i+1 < len(src) {
			next = src[i+1]
		}
		switch state {
		case stCode:
			switch {
			case c == '/' && next == '/':
				state = stLine
				i++
			case c == '/' && next == '*':
				state = stBlock
				i++
			case c == '/' && regexMayStart(out):
				state = stRegex
				res.regexes++
				out = append(out, c)
			case c == '\'':
				state, quoteStart = stSingle, i
				out = append(out, c)
			case c == '"':
				state, quoteStart = stDouble, i
				out = append(out, c)
			case c == '`':
				state = stTemplate
				out = append(out, c)
			case c == '{' && len(holes) > 0:
				holes[len(holes)-1]++
				out = append(out, c)
			case c == '}' && len(holes) > 0:
				if holes[len(holes)-1] == 0 {
					// The hole closes: back into the template.
					holes = holes[:len(holes)-1]
					state = stTemplate
				} else {
					holes[len(holes)-1]--
				}
				out = append(out, c)
			default:
				out = append(out, c)
			}
		case stLine:
			if c == '\n' {
				state = stCode
				out = append(out, c)
			}
		case stBlock:
			if c == '*' && next == '/' {
				state = stCode
				i++
				// One space where the comment was, so `foo/* */bar` cannot
				// join two tokens into a needle.
				out = append(out, ' ')
			} else if c == '\n' {
				out = append(out, c)
			}
		case stSingle, stDouble:
			quote := byte('\'')
			if state == stDouble {
				quote = '"'
			}
			switch {
			case c == '\\' && next != 0:
				out = append(out, c, next)
				i++
			case c == quote:
				state = stCode
				out = append(out, c)
			case c == '\n':
				// A quote string cannot span lines: this was JSX text
				// ("hasn't"), not a string. Resume code at the newline.
				res.openQuoteLines = append(res.openQuoteLines, src[quoteStart:i])
				state = stCode
				out = append(out, c)
			default:
				out = append(out, c)
			}
		case stTemplate:
			switch {
			case c == '\\' && next != 0:
				out = append(out, c, next)
				i++
			case c == '`':
				state = stCode
				out = append(out, c)
			case c == '$' && next == '{':
				holes = append(holes, 0)
				state = stCode
				out = append(out, c, next)
				i++
			default:
				out = append(out, c)
			}
		case stRegex, stRegexClass:
			switch {
			case c == '\n':
				// A regex literal cannot span lines: the `/` was misread.
				failed = true
				state = stCode
				out = append(out, c)
			case c == '\\' && next != 0 && next != '\n':
				out = append(out, c, next)
				i++
			case state == stRegex && c == '[':
				state = stRegexClass
				out = append(out, c)
			case state == stRegexClass && c == ']':
				state = stRegex
				out = append(out, c)
			case state == stRegex && c == '/':
				state = stCode
				out = append(out, c)
			default:
				out = append(out, c)
			}
		}
	}
	res.code = string(out)
	res.ok = !failed && (state == stCode || state == stLine) && len(holes) == 0
	return res
}

// tsScanPins is the number of regex literals the scanner must find in every
// file a guardrail reads through it, taken from a TypeScript parse
// (ui-v2/node_modules/typescript). A `/` misread as a regex — which would
// swallow a comment and let a needle in it pass — changes the count and fails
// loudly. A file not listed here cannot be read through the scanner at all.
var tsScanPins = map[string]int{
	"ui-v2/src/components/topology/ipsec-operation-panel.tsx": 0,
	"ui-v2/src/pages/TopologyWorkspace.tsx":                   0,
	"ui-v2/src/components/topology/ipsec-wizard.tsx":          0,
	"ui-v2/src/lib/ipsec-ops.ts":                              0,
	"ui-v2/src/lib/ipsec.ts":                                  4,
	"ui-v2/src/lib/ipsec-ops.test.ts":                         7,
	"ui-v2/e2e/ipsec-progress.spec.ts":                        11,
	"cmd/api/static/js/admin-ipsec.js":                        14,
	"ui-v2/src/lib/flows.ts":                                  20,
	"ui-v2/src/lib/topology.ts":                               2,
}

// readV2Code reads a V2 source file with its comments stripped, and fails the
// test when the scanner did not end cleanly.
func readV2Code(t *testing.T, rel string) string {
	t.Helper()
	return mustStripTS(t, "ui-v2/src/"+rel, readV2(t, rel))
}

// readRepoCode is readV2Code for a path relative to the repository root
// (e.g. the classic console's cmd/api/static/js files).
func readRepoCode(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("../..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return mustStripTS(t, rel, string(data))
}

func mustStripTS(t *testing.T, name, src string) string {
	t.Helper()
	want, pinned := tsScanPins[name]
	if !pinned {
		t.Fatalf("%s is read through the comment scanner but has no regex-literal pin in tsScanPins — add its count from a TypeScript parse", name)
	}
	code, regexes, ok := scanTS(src)
	if ok && regexes != want {
		t.Fatalf("%s: the scanner found %d regex literals, the pin says %d — a `/` was misread (fix regexMayStart) or the file really changed (re-derive the pin from a TypeScript parse)", name, regexes, want)
	}
	if !ok {
		t.Fatalf("%s: the comment scanner did not end in code state — a string, template or regex literal was misread, so its comments cannot be trusted as stripped. Fix scanTS (v2_workflow_parity_test.go) before relying on it.", name)
	}
	return code
}
