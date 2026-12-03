package guardrails

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// Shared helpers for guardrails that read source files as text. They live in
// their own file so that deleting one guardrail never breaks another that
// borrowed its helper.

// readJS reads a file under cmd/api/static/js (the public wallboard's scripts
// and vendored libraries).
func readJS(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("../../cmd/api/static/js/" + name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(b)
}

// funcBody extracts a function's body by brace matching, so a pin can be
// scoped to one function instead of matching anywhere in the file.
func funcBody(t *testing.T, js, sigPattern string) string {
	t.Helper()
	loc := regexp.MustCompile(sigPattern).FindStringIndex(js)
	if loc == nil {
		t.Fatalf("function matching %q not found", sigPattern)
	}
	depth, start := 0, -1
	for i := loc[1] - 1; i < len(js); i++ {
		switch js[i] {
		case '{':
			if depth == 0 {
				start = i + 1
			}
			depth++
		case '}':
			depth--
			if depth == 0 {
				return js[start:i]
			}
		}
	}
	t.Fatalf("unbalanced braces after %q", sigPattern)
	return ""
}

// mustContain reports a missing substring with the file it was expected in and
// the reason the pin exists.
func mustContain(t *testing.T, file, src, sub, why string) {
	t.Helper()
	if !strings.Contains(src, sub) {
		t.Errorf("%s is missing %q — %s", file, sub, why)
	}
}
