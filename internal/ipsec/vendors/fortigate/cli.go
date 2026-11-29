package fortigate

import (
	"net/url"
	"strings"

	"firewall-mon/internal/ipsec"
)

var _ ipsec.ManualCleanup = driver{}

// RemoveCLI renders a stored remove snapshot as FortiOS CLI for the operator
// to paste over SSH when the REST API is unreachable (the IKE-TCP lockout
// leaves SSH working).
//
// The collector's remove only deletes an object whose comment names the tunnel
// (ownedBy); pasted CLI has no such guard. So only keys this deploy CREATED —
// and the apply's collision precheck proved absent beforehand, i.e. the keys in
// PreflightProbe — go in confirmed. Every other key the remove sweeps (unfilled
// route slots, disabled phase2 pairs; see RenderRemove) goes in verifyFirst.
// The intent cannot change while a deploy record exists, so PreflightProbe on
// the current view names exactly the keys the deploy prechecked.
func (d driver) RemoveCLI(v ipsec.RenderView, steps []ipsec.ApplyStep) (confirmed, verifyFirst string) {
	created := map[string]bool{}
	for _, p := range d.PreflightProbe(v) {
		if p.ExpectAbsent {
			created[p.Path] = true
		}
	}
	var mine, other []ipsec.ApplyStep
	for _, s := range steps {
		if created[s.Path] {
			mine = append(mine, s)
		} else {
			other = append(other, s)
		}
	}
	return renderDeleteCLI(mine), renderDeleteCLI(other)
}

// RemoveCLIAll renders every step as verify-first CLI: an apply that was
// partial, aborted for another reason, or whose result is gone cannot vouch
// for any key.
func (d driver) RemoveCLIAll(steps []ipsec.ApplyStep) string { return renderDeleteCLI(steps) }

// renderDeleteCLI turns cmdb DELETE steps into `config … / delete … / end`
// blocks, grouping consecutive steps on the same table and keeping the stored
// order (policies → routes → phase2 → phase1 — the order FortiOS needs, since
// a referenced object cannot be deleted).
func renderDeleteCLI(steps []ipsec.ApplyStep) string {
	var b strings.Builder
	cur := ""
	for _, s := range steps {
		table, mkey, ok := cliTarget(s)
		if !ok {
			continue
		}
		if table != cur {
			if cur != "" {
				b.WriteString("end\n")
			}
			b.WriteString("config " + table + "\n")
			cur = table
		}
		b.WriteString("    delete " + cliQuote(mkey) + "\n")
	}
	if cur != "" {
		b.WriteString("end\n")
	}
	return b.String()
}

// cliTarget maps "/api/v2/cmdb/<path>/<name>/<mkey>" to the CLI table
// "<path with '.' as ' '> <name>" and the unescaped mkey.
func cliTarget(s ipsec.ApplyStep) (table, mkey string, ok bool) {
	if s.Kind != ipsec.StepHTTPAPI || s.Method != "DELETE" {
		return "", "", false
	}
	rest, found := strings.CutPrefix(s.Path, "/api/v2/cmdb/")
	if !found {
		return "", "", false
	}
	if i := strings.IndexByte(rest, '?'); i >= 0 {
		rest = rest[:i]
	}
	parts := strings.SplitN(rest, "/", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	key, err := url.PathUnescape(parts[2])
	if err != nil {
		return "", "", false
	}
	return strings.ReplaceAll(parts[0], ".", " ") + " " + parts[1], key, true
}

// cliQuote quotes an mkey that the CLI would otherwise split or misread.
func cliQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\"'\\") {
		return s
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}
