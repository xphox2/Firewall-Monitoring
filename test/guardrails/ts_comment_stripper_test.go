package guardrails

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The comment scanner (scanTS, v2_workflow_parity_test.go) is what makes the
// IPSec guardrails worth anything: a needle that only sits in a comment must
// not satisfy them. These cases pin the traps a naive stripper falls into.
func TestScanTS_StripsComments(t *testing.T) {
	for _, tc := range []struct {
		name    string
		src     string
		regexes int
	}{
		{"line comment", "const a = 1; // needle\nconst b = 2;\n", 0},
		{"block comment", "/* needle */ const a = 1;\n", 0},
		{"JSX expression comment", "<div>{/* needle */}</div>\n", 0},
		// A JSX-text apostrophe must not flip string/code parity for the
		// rest of the file: the quote state ends at the newline.
		{"comment on a line after a JSX-text apostrophe", "<p>hasn't</p>\n{/* needle */}\n// needle\n", 0},
		// ui-v2/src/lib/flows.ts:495 verbatim: a `"` inside a regex literal,
		// then a template. A scanner without regex literals loses parity here.
		{"after flows.ts:495", "  if (/[\",\\n\\r]/.test(text)) return `\"${text.replace(/\"/g, '\"\"')}\"`;\n  // needle\n  /* needle */\n", 2},
		// `}` is not a regex opener: a JSX self-closing tag after an
		// expression, and a slash in JSX text between two expressions.
		{"JSX self-closing tag after an expression", "<A b={c} />\n{/* needle */}\n", 0},
		{"JSX text slash between expressions", "<span>{a}/{b} text</span>\n// needle\n", 0},
		// `=>` opens a regex: without it the `"` inside would open a string.
		{"regex after an arrow", "xs.filter(x => /a\"b/.test(x)) // needle\n", 1},
		{"regex after return", "function f() { return /a\"b/.test(s) } // needle\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, regexes, ok := scanTS(tc.src)
			if !ok {
				t.Fatalf("scanner did not end cleanly on %q", tc.src)
			}
			if strings.Contains(code, "needle") {
				t.Errorf("a needle in a comment survived:\n%s", code)
			}
			if regexes != tc.regexes {
				t.Errorf("regex literals = %d, want %d", regexes, tc.regexes)
			}
			if strings.Count(code, "\n") != strings.Count(tc.src, "\n") {
				t.Errorf("line structure changed: %d newlines, want %d", strings.Count(code, "\n"), strings.Count(tc.src, "\n"))
			}
		})
	}
}

func TestScanTS_KeepsLiterals(t *testing.T) {
	for _, tc := range []struct {
		name, src, keep string
	}{
		{"single-quoted URL", "const u = 'http://x';\n", "'http://x'"},
		{"double-quoted", `const v = "a//b /* c */";` + "\n", `"a//b /* c */"`},
		{"template", "const w = `c//d`;\n", "`c//d`"},
		{"regex literal", `const r = /e\/\/f/;` + "\n", `/e\/\/f/`},
		{"template hole", "const h = `x${'a//b'}y`;\n", "`x${'a//b'}y`"},
		{"division after an identifier", "const q = total / 2; // c\n", "total / 2"},
		{"division after a paren", "const q = (a + b) / 2;\n", "(a + b) / 2"},
		{"division after a word ending in return", "const q = myreturn / 2;\n", "myreturn / 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, ok := stripTSComments(tc.src)
			if !ok {
				t.Fatalf("scanner did not end cleanly on %q", tc.src)
			}
			if !strings.Contains(code, tc.keep) {
				t.Errorf("literal %q was not kept:\n%s", tc.keep, code)
			}
		})
	}
	if _, regexes, _ := scanTS("const q = myreturn / 2; const p = (a) / 3;\n"); regexes != 0 {
		t.Errorf("a division was counted as %d regex literal(s)", regexes)
	}
}

// A parity break must be REPORTED, never pass silently.
func TestScanTS_ReportsAParityBreak(t *testing.T) {
	for _, src := range []string{
		"x = (a, /unterminated\n",   // a regex literal cannot span lines
		"const t = `never closed\n", // an open template
		"const t = `a${b\n",         // an open hole
		"/* never closed\n",
	} {
		if _, _, ok := scanTS(src); ok {
			t.Errorf("scanner reported ok on a broken source %q", src)
		}
	}
	// A `/` at the very start is not a regex (nothing precedes it).
	if _, regexes, ok := scanTS("/ 2\n"); regexes != 0 || !ok {
		t.Errorf("a leading slash: regexes=%d ok=%v", regexes, ok)
	}
}

// KNOWN LIMIT, checked instead of trusted: a comment on the SAME line after a
// JSX-text apostrophe sits inside what the scanner reads as a quote string
// (it ends at the newline), so it is not stripped. The scanner records every
// such newline-ended quote, and TestScanTS_WholeFiles fails if one of them in
// a guarded file contains a comment opener — so the blind spot can never hide
// a needle unnoticed.
func TestScanTS_SameLineApostropheIsReported(t *testing.T) {
	s := scanTSDetail("<p>hasn't</p> {/* needle */}\nconst a = 1;\n")
	if !s.ok {
		t.Fatal("scanner did not end cleanly")
	}
	if len(s.openQuoteLines) != 1 || !strings.Contains(s.openQuoteLines[0], "/*") {
		t.Fatalf("the newline-ended quote must be recorded with its comment opener, got %q", s.openQuoteLines)
	}
}

// The whole-file proof, independent of the regex heuristic: on every file the
// IPSec guardrails read (and flows.ts as a regex-literal canary) the scanner
// ends cleanly, sees EXACTLY the regex literals a TypeScript parse sees, and
// no newline-ended quote hides a comment opener.
//
// The counts were taken from ui-v2/node_modules/typescript (the stripped
// output of all seven files was compared byte-for-byte with the TypeScript
// parse's comment ranges and was identical). A JSX slash misread as a regex
// raises a count here and fails loudly.
func TestScanTS_WholeFiles(t *testing.T) {
	for _, tc := range []struct {
		path    string
		regexes int
	}{
		{"ui-v2/src/components/topology/ipsec-operation-panel.tsx", 0},
		{"ui-v2/src/pages/TopologyWorkspace.tsx", 0},
		{"ui-v2/src/components/topology/ipsec-wizard.tsx", 0},
		{"ui-v2/src/lib/ipsec-ops.ts", 0},
		{"ui-v2/src/lib/ipsec.ts", 4},
		{"cmd/api/static/js/admin-ipsec.js", 14},
		{"ui-v2/src/lib/flows.ts", 20},
	} {
		data, err := os.ReadFile(filepath.Join("../..", tc.path))
		if err != nil {
			t.Fatalf("read %s: %v", tc.path, err)
		}
		s := scanTSDetail(string(data))
		if !s.ok {
			t.Errorf("%s: the scanner did not end in code state", tc.path)
		}
		if s.regexes != tc.regexes {
			t.Errorf("%s: %d regex literals, want %d (a TypeScript parse sees %d) — a `/` was misread; fix regexMayStart, or re-derive the count from a TypeScript parse if a regex was really added or removed", tc.path, s.regexes, tc.regexes, tc.regexes)
		}
		for _, q := range s.openQuoteLines {
			if strings.Contains(q, "//") || strings.Contains(q, "/*") {
				t.Errorf("%s: a comment sits on the same line after a JSX-text apostrophe (%q) — the scanner cannot strip it; move the comment to its own line", tc.path, q)
			}
		}
	}
}
