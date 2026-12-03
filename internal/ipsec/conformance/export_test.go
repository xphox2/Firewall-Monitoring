package conformance

// Vendors lists the vendors that have a conformance spec, so the external
// tests can run every spec without a hand-kept list that drifts.
func Vendors() []string {
	out := make([]string, 0, len(specs))
	for v := range specs {
		out = append(out, v)
	}
	return out
}
