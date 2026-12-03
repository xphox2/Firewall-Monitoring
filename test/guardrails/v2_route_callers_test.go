package guardrails

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Every admin API route has a caller in the V2 console.
//
// Ten routes carried data no screen showed: V1 never had screens for them
// either, and the V1→V2 parity audit compared the two consoles, so it could
// not notice. This guardrail asks the question the audit could not: is each
// `admin.<METHOD>("/api/...")` route in cmd/api/main.go called by a non-test
// source file under ui-v2/src? A route nothing calls is either dead (remove
// it) or data nobody can see (give it a screen).
//
// How a caller is recognised:
//
//   - comments are stripped first (scanTS): many say `GET /admin/api/...`;
//   - a caller is a string or template literal that starts with
//     /admin/api/ — or a template that starts with `${name}`, where `name`
//     is a literal of the same file that does;
//   - its method is the `method:` of the apiFetch call it is the first
//     argument of (GET when there is none). A literal outside an apiFetch
//     call takes the methods of the apiFetch calls whose first argument is
//     the variable or function it is assigned to or returned from, and GET
//     otherwise (a link, an EventSource, a URL built for later);
//   - a `${…}` segment matches a `:param` segment, and a literal segment only
//     through the string-literal union of its identifier's type (`action:
//     'retire' | 'restore'`) — never any segment;
//   - the strings of lib/route-roles.ts and of useRouteGate / routeGate /
//     requiredRoleFor calls name routes for role checks: they call nothing.
//
// The collector's ingest routes are the `api.*("/probes/...")` group, not
// under /admin, so they are outside this check.

const routeCallersMainGo = "../../cmd/api/main.go"

// routeCallerExceptions are admin routes with no V2 caller on purpose. Each
// one repeats data a screen already shows from another route; they are
// removed, with their handlers and tests, in a later PR — after which this
// list is empty. Adding a route here needs the same justification.
var routeCallerExceptions = map[string]string{
	"GET /admin/api/devices/:id/sdwan-health":      "the same latest rows are in /devices/:id/detail",
	"GET /admin/api/devices/:id/ha-status":         "the same latest rows are in /devices/:id/detail",
	"GET /admin/api/devices/:id/vpn/:tunnel/chart": "replaced by /devices/:id/vpn-group-chart",
	"GET /admin/api/sites/:id":                     "the console reads the site list",
	"GET /admin/api/probes/:id":                    "the console reads the probe list",
	"GET /admin/api/alert-policies/:id":            "the console reads the policy list",
	"DELETE /admin/api/devices/:id":                "a safety alias for old V1 tabs; the console retires a device",
	"GET /admin/api/dashboard/:id":                 "the old single-device page on the legacy SNMP client",
	"GET /admin/api/system":                        "the same data is inside /dashboard/health",
}

// routeCallerNotCallers are the functions whose string arguments name a
// route for a role check rather than call it.
var routeCallerNotCallers = map[string]bool{
	"useRouteGate":    true,
	"routeGate":       true,
	"requiredRoleFor": true,
}

var (
	reRouteCallerRoute  = regexp.MustCompile(`(?m)^\s*admin\.(GET|POST|PUT|PATCH|DELETE)\("(/api/[^"]*)"`)
	reRouteCallerMethod = regexp.MustCompile(`['"](GET|POST|PUT|PATCH|DELETE)['"]`)
	reRouteCallerUnion  = `\b%s\??\s*:\s*('[^'\n]*'(?:\s*\|\s*'[^'\n]*')+)`
	reRouteCallerQuoted = regexp.MustCompile(`'([^'\n]*)'`)
)

type adminRoute struct {
	method string
	path   string // /admin/api/...
}

func (r adminRoute) key() string { return r.method + " " + r.path }

func serverAdminAPIRoutes(t *testing.T) []adminRoute {
	t.Helper()
	data, err := os.ReadFile(routeCallersMainGo)
	if err != nil {
		t.Fatalf("read %s: %v", routeCallersMainGo, err)
	}
	var out []adminRoute
	for _, m := range reRouteCallerRoute.FindAllStringSubmatch(string(data), -1) {
		out = append(out, adminRoute{method: m[1], path: "/admin" + m[2]})
	}
	if len(out) < 100 {
		t.Fatalf("read only %d admin API routes from main.go — the parse is broken", len(out))
	}
	return out
}

// tsLit is one quote string or template literal of comment-free source.
type tsLit struct {
	start, end int // the opening and closing quote
	body       string
}

// tsCall is one call expression: the callee's last identifier and its parens.
type tsCall struct {
	name        string
	open, close int
}

// tsLex walks comment-free TypeScript and returns its literals, its calls and
// which bytes are code (outside a literal's text or a regex).
func tsLex(code string) (lits []tsLit, calls []tsCall, isCode []bool) {
	const (
		stCode = iota
		stSingle
		stDouble
		stTemplate
		stRegex
		stRegexClass
	)
	isCode = make([]bool, len(code))
	raw := []byte(code)
	state := stCode
	var holes []int // per open ${ hole: plain braces opened inside it
	var tmplStart []int
	quoteStart := 0
	type open struct {
		name string
		pos  int
	}
	var parens []open
	for i := 0; i < len(code); i++ {
		c := code[i]
		var next byte
		if i+1 < len(code) {
			next = code[i+1]
		}
		switch state {
		case stCode:
			isCode[i] = true
			switch {
			case c == '/' && regexMayStart(raw[:i]):
				state = stRegex
				isCode[i] = false
			case c == '\'':
				state, quoteStart = stSingle, i
			case c == '"':
				state, quoteStart = stDouble, i
			case c == '`':
				state = stTemplate
				tmplStart = append(tmplStart, i)
			case c == '{' && len(holes) > 0:
				holes[len(holes)-1]++
			case c == '}' && len(holes) > 0:
				if holes[len(holes)-1] == 0 {
					holes = holes[:len(holes)-1]
					state = stTemplate
				} else {
					holes[len(holes)-1]--
				}
			case c == '(':
				parens = append(parens, open{calleeBefore(code, i), i})
			case c == ')' && len(parens) > 0:
				p := parens[len(parens)-1]
				parens = parens[:len(parens)-1]
				calls = append(calls, tsCall{name: p.name, open: p.pos, close: i})
			}
		case stSingle, stDouble:
			quote := byte('\'')
			if state == stDouble {
				quote = '"'
			}
			switch {
			case c == '\\' && next != 0:
				i++
			case c == quote:
				state = stCode
				isCode[i] = true
				lits = append(lits, tsLit{start: quoteStart, end: i, body: code[quoteStart+1 : i]})
			case c == '\n':
				// JSX text ("hasn't"), not a string.
				state = stCode
				isCode[i] = true
			}
		case stTemplate:
			switch {
			case c == '\\' && next != 0:
				i++
			case c == '`':
				state = stCode
				isCode[i] = true
				s := tmplStart[len(tmplStart)-1]
				tmplStart = tmplStart[:len(tmplStart)-1]
				lits = append(lits, tsLit{start: s, end: i, body: code[s+1 : i]})
			case c == '$' && next == '{':
				holes = append(holes, 0)
				state = stCode
				i++
				isCode[i] = true
			}
		case stRegex, stRegexClass:
			switch {
			case c == '\n':
				state = stCode
				isCode[i] = true
			case c == '\\' && next != 0 && next != '\n':
				i++
			case state == stRegex && c == '[':
				state = stRegexClass
			case state == stRegexClass && c == ']':
				state = stRegex
			case state == stRegex && c == '/':
				state = stCode
			}
		}
	}
	return lits, calls, isCode
}

// calleeBefore names the function whose argument list opens at code[open]:
// the identifier before it, past a generic argument list (`apiFetch<T>(`).
func calleeBefore(code string, open int) string {
	k := open - 1
	for k >= 0 && (code[k] == ' ' || code[k] == '\n' || code[k] == '\t' || code[k] == '\r') {
		k--
	}
	if k >= 0 && code[k] == '>' && (k == 0 || code[k-1] != '=') {
		depth := 0
		for ; k >= 0; k-- {
			switch {
			case code[k] == '>' && (k == 0 || code[k-1] != '='):
				depth++
			case code[k] == '<':
				depth--
			}
			if depth == 0 {
				break
			}
		}
		k--
		for k >= 0 && (code[k] == ' ' || code[k] == '\n') {
			k--
		}
	}
	end := k + 1
	for k >= 0 && isIdentByte(code[k]) {
		k--
	}
	return code[k+1 : end]
}

// topLevelComma is the first comma of code[from:to] at bracket depth 0, or to.
func topLevelComma(code string, isCode []bool, from, to int) int {
	depth := 0
	for i := from; i < to; i++ {
		if !isCode[i] {
			continue
		}
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return to
}

// callMethods reads the HTTP methods of an apiFetch call's options argument.
func callMethods(code string, isCode []bool, c tsCall) []string {
	comma := topLevelComma(code, isCode, c.open+1, c.close)
	if comma >= c.close {
		return []string{"GET"}
	}
	opts := code[comma+1 : c.close]
	idx := regexp.MustCompile(`\bmethod\s*:`).FindStringIndex(opts)
	if idx == nil {
		return []string{"GET"}
	}
	expr := opts[idx[1]:]
	if end := regexp.MustCompile(`[,}]`).FindStringIndex(expr); end != nil {
		expr = expr[:end[0]]
	}
	var out []string
	for _, m := range reRouteCallerMethod.FindAllStringSubmatch(expr, -1) {
		out = append(out, m[1])
	}
	if len(out) == 0 {
		return []string{"GET"}
	}
	return out
}

// innermostCall is the call whose parentheses hold position pos.
func innermostCall(calls []tsCall, pos int) (tsCall, bool) {
	best, found := tsCall{}, false
	for _, c := range calls {
		if c.open < pos && pos < c.close && (!found || c.open > best.open) {
			best, found = c, true
		}
	}
	return best, found
}

// definitionRange finds where `name` is defined in the file — a function body
// or an assignment's right-hand side — so the literals in it can be credited
// with the methods of the apiFetch calls that use `name`.
func definitionRanges(code string, isCode []bool, name string) [][2]int {
	var out [][2]int
	q := regexp.QuoteMeta(name)
	fn := regexp.MustCompile(`\bfunction\s+` + q + `\s*[(<]`)
	for _, m := range fn.FindAllStringIndex(code, -1) {
		if !isCode[m[0]] {
			continue
		}
		// The body: the first `{` after the parameter list, to its match.
		paren := strings.IndexByte(code[m[1]-1:], '(')
		if paren < 0 {
			continue
		}
		depth, i := 0, m[1]-1+paren
		for ; i < len(code); i++ {
			if !isCode[i] {
				continue
			}
			if code[i] == '(' {
				depth++
			} else if code[i] == ')' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		for i < len(code) && !(isCode[i] && code[i] == '{') {
			i++
		}
		if i >= len(code) {
			continue
		}
		out = append(out, [2]int{i, matchBrace(code, isCode, i)})
	}
	assign := regexp.MustCompile(`\b(?:const|let|var)\s+` + q + `\b[^=\n]*=[^=>]`)
	for _, m := range assign.FindAllStringIndex(code, -1) {
		if !isCode[m[0]] {
			continue
		}
		start := m[1] - 1
		out = append(out, [2]int{start, statementEnd(code, isCode, start)})
	}
	return out
}

func matchBrace(code string, isCode []bool, open int) int {
	depth := 0
	for i := open; i < len(code); i++ {
		if !isCode[i] {
			continue
		}
		switch code[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// statementEnd is the `;` (or the newline after a closed expression) that
// ends the statement starting at from.
func statementEnd(code string, isCode []bool, from int) int {
	depth := 0
	for i := from; i < len(code); i++ {
		if !isCode[i] {
			continue
		}
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return i
			}
		case ';':
			if depth == 0 {
				return i
			}
		}
	}
	return len(code)
}

// litPart is a piece of a URL path segment: text, or a ${…} hole.
type litPart struct {
	text string
	hole bool
}

// splitTemplate cuts a literal body into text and holes.
func splitTemplate(body string) []litPart {
	var parts []litPart
	var buf strings.Builder
	for i := 0; i < len(body); i++ {
		if body[i] == '$' && i+1 < len(body) && body[i+1] == '{' {
			if buf.Len() > 0 {
				parts = append(parts, litPart{text: buf.String()})
				buf.Reset()
			}
			depth := 0
			j := i + 1
			for ; j < len(body); j++ {
				if body[j] == '{' {
					depth++
				} else if body[j] == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			if j >= len(body) {
				j = len(body) - 1
			}
			parts = append(parts, litPart{text: strings.TrimSpace(body[i+2 : j]), hole: true})
			i = j
			continue
		}
		buf.WriteByte(body[i])
	}
	if buf.Len() > 0 {
		parts = append(parts, litPart{text: buf.String()})
	}
	return parts
}

// pathSegments cuts a literal into path segments at the top-level `/`, ending
// at the query string or fragment. A hole stays whole inside its segment.
func pathSegments(parts []litPart) [][]litPart {
	var segs [][]litPart
	var cur []litPart
	done := false
	for _, p := range parts {
		if done {
			break
		}
		if p.hole {
			cur = append(cur, p)
			continue
		}
		text := p.text
		if i := strings.IndexAny(text, "?#"); i >= 0 {
			text, done = text[:i], true
		}
		pieces := strings.Split(text, "/")
		for i, piece := range pieces {
			if i > 0 {
				segs = append(segs, cur)
				cur = nil
			}
			if piece != "" {
				cur = append(cur, litPart{text: piece})
			}
		}
	}
	segs = append(segs, cur)
	// Drop the empty segments of the leading and any trailing slash.
	var out [][]litPart
	for _, s := range segs {
		if len(s) > 0 {
			out = append(out, s)
		}
	}
	return out
}

// callerSeg is one path segment of a caller: fixed text, or a hole that can
// only stand for a `:param` segment.
type callerSeg struct {
	text string
	hole bool
}

// v2Caller is one literal that names an admin API path.
type v2Caller struct {
	file    string
	methods map[string]bool
	// variants are the concrete paths the literal can produce: one per
	// combination of the union literals of its `${…}` segments.
	variants [][]callerSeg
}

// callerVariants turns a literal's segments into concrete paths. A segment
// that is one hole with a string-literal union expands into one path per
// literal; any other hole stays a hole. A trailing hole glued to the last
// segment's text (`folders${q}`) is its query string.
func callerVariants(segs [][]litPart, unions func(string) []string) [][]callerSeg {
	variants := [][]callerSeg{nil}
	for i, seg := range segs {
		var options []callerSeg
		switch {
		case len(seg) == 1 && !seg[0].hole:
			options = []callerSeg{{text: seg[0].text}}
		case len(seg) == 1 && seg[0].hole:
			for _, lit := range unions(seg[0].text) {
				options = append(options, callerSeg{text: lit})
			}
			if len(options) == 0 {
				options = []callerSeg{{hole: true}}
			}
		case i == len(segs)-1 && !seg[0].hole && allHoles(seg[1:]):
			options = []callerSeg{{text: seg[0].text}}
		default:
			options = []callerSeg{{hole: true}}
		}
		next := make([][]callerSeg, 0, len(variants)*len(options))
		for _, v := range variants {
			for _, o := range options {
				nv := append(append([]callerSeg(nil), v...), o)
				next = append(next, nv)
			}
		}
		variants = next
	}
	return variants
}

func allHoles(parts []litPart) bool {
	for _, p := range parts {
		if !p.hole {
			return false
		}
	}
	return true
}

// routeFor is the route a concrete path reaches, as gin's tree picks it: at
// each segment a static child wins over a `:param` one. A hole reaches only
// a `:param` segment.
func routeFor(method string, path []callerSeg, routes []adminRoute) (adminRoute, bool) {
	var best adminRoute
	var bestRank []bool
	found := false
	for _, r := range routes {
		if r.method != method {
			continue
		}
		want := strings.Split(strings.TrimPrefix(r.path, "/"), "/")
		if len(want) != len(path) {
			continue
		}
		rank := make([]bool, len(want))
		ok := true
		for i, w := range want {
			param := strings.HasPrefix(w, ":")
			switch {
			case param:
			case !path[i].hole && path[i].text == w:
				rank[i] = true
			default:
				ok = false
			}
			if !ok {
				break
			}
		}
		if !ok {
			continue
		}
		if !found || moreSpecific(rank, bestRank) {
			best, bestRank, found = r, rank, true
		}
	}
	return best, found
}

func moreSpecific(a, b []bool) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i]
		}
	}
	return false
}

// calledRoutes maps every route a caller reaches to the first file reaching it.
func calledRoutes(callers []v2Caller, routes []adminRoute) map[string]string {
	out := map[string]string{}
	for _, c := range callers {
		for method := range c.methods {
			for _, v := range c.variants {
				if r, ok := routeFor(method, v, routes); ok {
					if _, seen := out[r.key()]; !seen {
						out[r.key()] = c.file
					}
				}
			}
		}
	}
	return out
}

// unionLiterals reads the string-literal union an identifier is declared
// with in the file (`action: 'retire' | 'restore'`), or a type alias of one
// (`op: IpsecOp` with `type IpsecOp = 'a' | 'b'` in any V2 file).
func unionLiterals(code, ident string, aliases map[string][]string) []string {
	if !regexp.MustCompile(`^[A-Za-z_$][\w$]*$`).MatchString(ident) {
		return nil
	}
	var out []string
	re := regexp.MustCompile(strings.Replace(reRouteCallerUnion, "%s", regexp.QuoteMeta(ident), 1))
	for _, m := range re.FindAllStringSubmatch(code, -1) {
		for _, q := range reRouteCallerQuoted.FindAllStringSubmatch(m[1], -1) {
			out = append(out, q[1])
		}
	}
	alias := regexp.MustCompile(`\b` + regexp.QuoteMeta(ident) + `\??\s*:\s*([A-Z]\w*)\b`)
	for _, m := range alias.FindAllStringSubmatch(code, -1) {
		out = append(out, aliases[m[1]]...)
	}
	return out
}

var (
	reRouteCallerAlias  = regexp.MustCompile(`\btype\s+([A-Z]\w*)\s*=\s*('[^'\n]*'(?:\s*\|\s*'[^'\n]*')+)\s*;`)
	reRouteCallerIdent  = regexp.MustCompile(`^([A-Za-z_$][\w$]*)`)
	reRouteCallerPrefix = regexp.MustCompile(`\b(?:const|let)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=$`)
	reRouteCallerExport = `\bexport\s+(?:async\s+)?(?:function|const)\s+%s\b`
)

// v2CodeFiles reads the non-test V2 sources (route-roles.ts excluded: its
// strings name routes for the role check), comments stripped.
func v2CodeFiles(t *testing.T) map[string]string {
	t.Helper()
	codes := map[string]string{}
	for _, rel := range v2NonTestCodeFiles(t) {
		if rel == filepath.Join("lib", "route-roles.ts") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(v2Src, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		code, ok := stripTSComments(string(data))
		if !ok {
			// The scanner reads a `/` in JSX text or after a non-null `x!`
			// as a regex. The line-based stripper is cruder but only ever
			// removes too much (a `//` inside a string), which can hide a
			// caller and fail this test, never invent one.
			code = stripComments(string(data))
		}
		codes[rel] = code
	}
	return codes
}

// lexedFile is one source file with its literals and calls.
type lexedFile struct {
	code   string
	lits   []tsLit
	calls  []tsCall
	isCode []bool
}

// routeCallersOf reads every admin API caller of the given sources.
func routeCallersOf(codes map[string]string) []v2Caller {
	rels := make([]string, 0, len(codes))
	for rel := range codes {
		rels = append(rels, rel)
	}
	sort.Strings(rels)

	files := map[string]*lexedFile{}
	aliases := map[string][]string{}
	for _, rel := range rels {
		code := codes[rel]
		lits, calls, isCode := tsLex(code)
		files[rel] = &lexedFile{code, lits, calls, isCode}
		for _, m := range reRouteCallerAlias.FindAllStringSubmatch(code, -1) {
			for _, q := range reRouteCallerQuoted.FindAllStringSubmatch(m[2], -1) {
				aliases[m[1]] = append(aliases[m[1]], q[1])
			}
		}
	}

	// The methods a URL built away from its apiFetch call is sent with:
	// apiFetch(url, …) and apiFetch(pathFor(x), …) credit the literals of
	// `url`'s assignment and `pathFor`'s body — in the same file, or in the
	// file that exports `pathFor`.
	type span struct {
		from, to int
		methods  []string
	}
	spans := map[string][]span{}
	// credit gives the literals of `name`'s definition the methods. A
	// definition that is itself a call (`const url = urlFor(x)`) passes the
	// methods on to that function, a few levels deep.
	var credit func(rel, name string, methods []string, depth int)
	credit = func(rel, name string, methods []string, depth int) {
		if depth > 3 {
			return
		}
		f := files[rel]
		defs := definitionRanges(f.code, f.isCode, name)
		where := rel
		if len(defs) == 0 {
			export := regexp.MustCompile(strings.Replace(reRouteCallerExport, "%s", regexp.QuoteMeta(name), 1))
			for _, other := range rels {
				if export.MatchString(files[other].code) {
					where = other
					defs = definitionRanges(files[other].code, files[other].isCode, name)
					break
				}
			}
		}
		o := files[where]
		for _, r := range defs {
			spans[where] = append(spans[where], span{r[0], r[1], methods})
			rhs := strings.TrimLeft(o.code[r[0]:r[1]], " =\t\n")
			if m := regexp.MustCompile(`^([A-Za-z_$][\w$]*)\s*\(`).FindStringSubmatch(rhs); m != nil {
				credit(where, m[1], methods, depth+1)
			}
		}
	}
	for _, rel := range rels {
		f := files[rel]
		for _, c := range f.calls {
			if !strings.HasPrefix(c.name, "apiFetch") {
				continue
			}
			first := strings.TrimSpace(f.code[c.open+1 : topLevelComma(f.code, f.isCode, c.open+1, c.close)])
			m := reRouteCallerIdent.FindStringSubmatch(first)
			if m == nil {
				continue
			}
			credit(rel, m[1], callMethods(f.code, f.isCode, c), 0)
		}
	}

	var out []v2Caller
	for _, rel := range rels {
		f := files[rel]
		code := f.code

		// Prefix variables: `const base = \`/admin/api/devices/${id}\`` lets
		// `${base}/chart` be read as the full path.
		prefixes := map[string]string{}
		for _, l := range f.lits {
			if !strings.HasPrefix(l.body, "/admin/api/") {
				continue
			}
			before := strings.TrimRight(code[:l.start], " \t\n")
			if m := reRouteCallerPrefix.FindStringSubmatch(before); m != nil {
				prefixes[m[1]] = l.body
			}
		}

		for _, l := range f.lits {
			body := l.body
			if strings.HasPrefix(body, "${") {
				parts := splitTemplate(body)
				if len(parts) > 0 && parts[0].hole {
					if p, ok := prefixes[parts[0].text]; ok {
						body = p + body[strings.Index(body, "}")+1:]
					}
				}
			}
			if !strings.HasPrefix(body, "/admin/api/") {
				continue
			}
			var methods []string
			if c, ok := innermostCall(f.calls, l.start); ok {
				if routeCallerNotCallers[c.name] {
					continue
				}
				first := topLevelComma(code, f.isCode, c.open+1, c.close)
				if strings.HasPrefix(c.name, "apiFetch") && l.start < first {
					methods = callMethods(code, f.isCode, c)
				}
			}
			if methods == nil {
				for _, s := range spans[rel] {
					if s.from <= l.start && l.end <= s.to {
						methods = append(methods, s.methods...)
					}
				}
			}
			if methods == nil {
				methods = []string{"GET"}
			}
			caller := v2Caller{file: rel, methods: map[string]bool{}}
			for _, m := range methods {
				caller.methods[m] = true
			}
			caller.variants = callerVariants(pathSegments(splitTemplate(body)), func(ident string) []string {
				return unionLiterals(code, ident, aliases)
			})
			out = append(out, caller)
		}
	}
	return out
}

// TestV2EveryAdminRouteHasACaller pins that every admin API route is called
// by the V2 console (or is a listed exception).
func TestV2EveryAdminRouteHasACaller(t *testing.T) {
	routes := serverAdminAPIRoutes(t)
	callers := routeCallersOf(v2CodeFiles(t))
	if len(callers) < 100 {
		t.Fatalf("found only %d admin API callers in ui-v2/src — the scan is broken", len(callers))
	}
	called := calledRoutes(callers, routes)
	registered := map[string]bool{}
	for _, r := range routes {
		registered[r.key()] = true
		file := called[r.key()]
		_, excepted := routeCallerExceptions[r.key()]
		switch {
		case file == "" && !excepted:
			t.Errorf("%s has no caller in ui-v2/src — give its data a screen, or remove the route", r.key())
		case file != "" && excepted:
			t.Errorf("%s is listed in routeCallerExceptions but ui-v2/src/%s calls it — drop the exception", r.key(), file)
		}
	}
	for key := range routeCallerExceptions {
		if !registered[key] {
			t.Errorf("routeCallerExceptions lists %s, which main.go no longer registers — drop the exception", key)
		}
	}
}

// TestV2RouteCallerMatching pins the matcher's rules on small sources, so a
// change that loosens it (a hole matching any segment, a role-check string
// counting as a call) fails here rather than silently passing every route.
func TestV2RouteCallerMatching(t *testing.T) {
	routes := []adminRoute{
		{"GET", "/admin/api/uptime"},
		{"POST", "/admin/api/uptime/reset"},
		{"GET", "/admin/api/devices/:id"},
		{"GET", "/admin/api/devices/:id/detail"},
		{"POST", "/admin/api/devices/:id/purge"},
		{"POST", "/admin/api/devices/:id/retire"},
		{"POST", "/admin/api/devices/:id/restore"},
		{"PUT", "/admin/api/sites/:id"},
		{"GET", "/admin/api/dashboard/summary"},
		{"GET", "/admin/api/dashboard/:id"},
		{"GET", "/admin/api/archive/settings/folders"},
		{"PUT", "/admin/api/devices/:id/alert-config"},
		{"DELETE", "/admin/api/sites/:id"},
		// GET twins of mutating routes, only so the control cases below can
		// show a non-apiFetch literal IS seen (as a GET) and the mutating
		// cases fail on the method, not on a literal the scanner missed.
		{"GET", "/admin/api/uptime/reset"},
		{"GET", "/admin/api/sites/:id"},
		{"GET", "/admin/api/devices/:id/purge"},
	}
	cases := []struct {
		name  string
		files map[string]string
		route string
		want  bool
	}{
		{"param hole", map[string]string{"a.ts": "apiFetch(`/admin/api/devices/${id}/purge`, { method: 'POST' })"}, "POST /admin/api/devices/:id/purge", true},
		{"default GET", map[string]string{"a.ts": "apiFetch(`/admin/api/devices/${id}/purge`)"}, "POST /admin/api/devices/:id/purge", false},
		{"generic", map[string]string{"a.ts": "apiFetch<{ a: () => void }>('/admin/api/uptime?device_id=1')"}, "GET /admin/api/uptime", true},
		{"comment", map[string]string{"a.ts": "// apiFetch('/admin/api/uptime')\nconst x = 1;"}, "GET /admin/api/uptime", false},
		{"route gate", map[string]string{"a.ts": "useRouteGate('POST', '/admin/api/uptime/reset')"}, "POST /admin/api/uptime/reset", false},
		{"hole is not any literal", map[string]string{"a.ts": "apiFetch(`/admin/api/devices/${id}/${x}`, { method: 'POST' })"}, "POST /admin/api/devices/:id/retire", false},
		{"union hole", map[string]string{"a.ts": "const f = (action: 'retire' | 'restore') => apiFetch(`/admin/api/devices/${id}/${action}`, { method: 'POST' })"}, "POST /admin/api/devices/:id/restore", true},
		{"union excludes", map[string]string{"a.ts": "const f = (action: 'retire' | 'restore') => apiFetch(`/admin/api/devices/${id}/${action}`, { method: 'POST' })"}, "POST /admin/api/devices/:id/purge", false},
		{"segment count", map[string]string{"a.ts": "apiFetch(`/admin/api/devices/${id}`)"}, "GET /admin/api/devices/:id/detail", false},
		{"ternary method", map[string]string{"a.ts": "apiFetch(`/admin/api/sites/${id}`, { method: editing ? 'PUT' : 'POST' })"}, "PUT /admin/api/sites/:id", true},
		{"static beats param", map[string]string{"a.ts": "apiFetch('/admin/api/dashboard/summary')"}, "GET /admin/api/dashboard/:id", false},
		{"query hole", map[string]string{"a.ts": "apiFetch(`/admin/api/archive/settings/folders${q}`)"}, "GET /admin/api/archive/settings/folders", true},
		{"prefix variable", map[string]string{"a.ts": "const base = `/admin/api/devices/${id}`;\napiFetch(`${base}/detail`)"}, "GET /admin/api/devices/:id/detail", true},
		{"cross-file builder", map[string]string{
			"lib/a.ts": "export function cfgUrl(id: number) {\n  return `/admin/api/devices/${id}/alert-config`;\n}",
			"b.tsx":    "const url = cfgUrl(1);\napiFetch(url, { method: 'PUT' });",
		}, "PUT /admin/api/devices/:id/alert-config", true},
		{"builder function", map[string]string{
			"lib/a.ts": "export function cfgUrl(id: number) {\n  return `/admin/api/devices/${id}/alert-config`;\n}",
			"b.tsx":    "apiFetch(cfgUrl(1), { method: 'PUT' });",
		}, "PUT /admin/api/devices/:id/alert-config", true},
		// A literal that never reaches apiFetch is a link, an EventSource or a
		// URL kept for later: it is at most a GET. Whatever method sits next to
		// it in some other call, it can never count as the caller of a
		// mutating route — else a dead POST/PUT/DELETE route would pass.
		{"raw fetch is not a POST caller", map[string]string{"a.ts": "fetch('/admin/api/uptime/reset', { method: 'POST' })"}, "POST /admin/api/uptime/reset", false},
		{"href is not a POST caller", map[string]string{"a.tsx": "const el = <a href=\"/admin/api/uptime/reset\">reset</a>;"}, "POST /admin/api/uptime/reset", false},
		{"variable to fetch is not a PUT caller", map[string]string{"a.ts": "const u = `/admin/api/sites/${id}`;\nfetch(u, { method: 'PUT' });"}, "PUT /admin/api/sites/:id", false},
		{"beacon is not a DELETE caller", map[string]string{"a.ts": "navigator.sendBeacon(`/admin/api/sites/${id}`, { method: 'DELETE' })"}, "DELETE /admin/api/sites/:id", false},
		{"EventSource is not a POST caller", map[string]string{"a.ts": "new EventSource(`/admin/api/devices/${id}/purge`)"}, "POST /admin/api/devices/:id/purge", false},
		// Control: the same kind of literal does count as a GET caller, so the
		// cases above fail for the method, not because the scan missed them.
		{"raw fetch literal is a GET caller", map[string]string{"a.ts": "fetch('/admin/api/uptime', { method: 'POST' })"}, "GET /admin/api/uptime", true},
		{"href literal is a GET caller", map[string]string{"a.tsx": "const el = <a href=\"/admin/api/uptime/reset\">reset</a>;"}, "GET /admin/api/uptime/reset", true},
		{"beacon literal is a GET caller", map[string]string{"a.ts": "navigator.sendBeacon(`/admin/api/sites/${id}`, { method: 'DELETE' })"}, "GET /admin/api/sites/:id", true},
		{"EventSource literal is a GET caller", map[string]string{"a.ts": "new EventSource(`/admin/api/devices/${id}/purge`)"}, "GET /admin/api/devices/:id/purge", true},
	}
	for _, tc := range cases {
		codes := map[string]string{}
		for name, src := range tc.files {
			code, ok := stripTSComments(src)
			if !ok {
				t.Fatalf("%s: scanner failed on %q", tc.name, src)
			}
			codes[name] = code
		}
		got := calledRoutes(routeCallersOf(codes), routes)[tc.route] != ""
		if got != tc.want {
			t.Errorf("%s: %s called = %v, want %v", tc.name, tc.route, got, tc.want)
		}
	}
}
