# Contributing to Firewall-Mon

Thanks for considering a contribution. This document covers the dev environment, testing requirements, and PR conventions. Known limitations are listed in [`KNOWN-ISSUES.md`](KNOWN-ISSUES.md); bugs and feature requests are tracked as GitHub issues.

## Dev environment

- **Go**: 1.26+ (check `go.mod` for the exact module-level Go version).
- **Postgres**: 14+ (production target). Tests use the in-memory SQLite shim — `:memory:` from `modernc.org/sqlite` — so you can `go test ./...` without a live database.
- **Node**: 22 (pinned in `ui-v2/.nvmrc`; CI uses the same), only for work on the admin console in `ui-v2/` — `make ui-v2` tests it and rebuilds the committed bundle in `cmd/api/static/v2/`. The Go server needs no Node.
- **OS**: Linux / macOS / WSL2. Native Windows builds work but a few helper scripts (`deploy.sh`, `entrypoint.sh`) assume bash + `su-exec`.

Clone and bootstrap:

```bash
git clone https://github.com/xphox2/Firewall-Monitoring.git firewall-mon
cd firewall-mon
go build ./...
go test ./...
```

## What is in scope

- Bug fixes (reference the GitHub issue, or the AUDIT-NNN label when the code already carries one).
- Test coverage for the still-thin packages (`internal/snmp` vendor poll paths behind a mockable SNMP walker, `internal/notifier` SMTP send, `internal/relay` beyond the wire-contract tests).
- Vendor profile additions (`internal/snmp/vendor_*.go` + `internal/configdiff/vendor_*.go` — see AUDIT-113 for the "how").
- Documentation improvements across `docs/` (operator runbooks, the architecture and support-matrix docs, vendor guides).

## What is out of scope (for now)

- Multi-tenant features (see AUDIT-F86; ~XL effort, single-tenant is the v0 scope).
- Replacing GORM with sqlc / Bun / something else (the cost of touching every query exceeds the win).
- Adding new vendored JS libraries without a strong story for why local-only + no CDN is unacceptable (the project has zero CDN deps by design — the CSP allows only same-origin scripts, styles and fonts).

If unsure, open a [discussion](https://github.com/xphox2/Firewall-Monitoring/discussions) before writing code.

## Workflow

1. **Branch** from `master`:
   ```bash
   git checkout -b fix/audit-NNN-short-description
   ```
2. **Make focused changes**. One PR = one logical change. If an unrelated cleanup tempts you, do it in a separate PR.
3. **Run QA locally** *before* pushing. `make ci-local` runs the entire CI gate
   on your machine — `make qa` (gofmt, vet, staticcheck, gosec, govulncheck,
   build, tests, `-race`, console bundle freshness) plus the Postgres integration lane
   that CI adds on top:
   ```bash
   make ci-local      # everything; needs a local Postgres 16 (see TEST_PG_DSN)
   make qa            # the same minus the Postgres lane (no database needed)
   ```
   The Postgres lane defaults to
   `TEST_PG_DSN=postgres://firewall_mon:firewall_mon@localhost:5432/firewall_mon_test?sslmode=disable`
   and **resets** that database's schema on every run, so point it at a throwaway
   database whose name contains `test`. With no database available, run `make qa`.
4. **Update `CHANGELOG.md`** with a new entry **at the top of the file** describing the change. Use the version pattern `[0.10.N+1] - YYYY-MM-DD`. Include the AUDIT-NNN ID if applicable.
5. **Bump `ServerVersion`** in `cmd/api/main.go:39` to the version your CHANGELOG entry uses. (The Dockerfile uses `ARG VERSION=dev` and needs no edit — the build stamps the version in.)
6. **If your change resolves a limitation** listed in `KNOWN-ISSUES.md`, remove that entry in the same PR.
7. **Open the PR**. Title format: `vX.Y.Z: AUDIT-NNN - short description` or `vX.Y.Z: <area> - short description` for non-audit work.
8. **CI** runs `go build`, `go test -race`, `gofmt -l`, `go vet`, `staticcheck`, `gosec`, `govulncheck`, the console's unit, browser and bundle-freshness checks, gitleaks and the Postgres integration suite on every PR — must be green before merge. `make ci-local` runs the same set locally, so you can catch a failure before the CI round trip.
9. **Squash-merge** is the default; the merge commit message becomes the canonical changelog entry on `master`.

## Commit message style

Imperative mood, ≤ 72 char subject. Body explains *why* the change is being made; the diff already shows *what*. Reference the AUDIT-NNN ID and any related v0.10.N CHANGELOG entries when the change is part of a larger thread.

Example:

```
v0.10.246: AUDIT-016 - probe key constant-time compare

validateProbe used Go != string compare which short-circuits at the first
mismatching byte. A network attacker could time the rejection to reduce
the key search space.

Replaced with subtle.ConstantTimeCompare. 9-case regression test in
handlers_probes_audit016_test.go covers all variants a naive == would
short-circuit on.

QA: go build, go test -count=1 ./..., go vet, gofmt -l all clean.
Server-repo only.
```

## Code style

- **Go**: follow `gofmt`. CI rejects unformatted code. No `gci` / `goimports` reordering beyond `gofmt` defaults.
- **Comments**: add comments explaining *why* (especially for security-sensitive code). Avoid restating what the code does — the reader can read it.
- **No new global state**. Prefer dependency injection (see how `database.Database`, `notifier.Notifier`, `alerts.AlertManager` are constructed in `cmd/api/main.go` for the established pattern).
- **No new third-party Go dependencies** without a clear justification in the PR description. The dependency surface is intentionally small.
- **No new vendored browser libraries** without the same justification + a `THIRD-PARTY-NOTICES.md` update.
- **Tests**: prefer table-driven tests. Use `t.TempDir()` for filesystem fixtures. Mark `t.Parallel()` on safe tests.

## Never commit

This is a public repository. Keep anything from a real environment out of it:

- **Real addresses** — no public IPs, site subnets, MAC addresses or serial numbers from a real network. Test data uses reserved ranges: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) for outside hosts, RFC 2544 (`198.18.0.0/15`) for "our own" public space, RFC 1918 for LANs, and RFC 3849 (`2001:db8::/32`) for IPv6.
- **Real names** — no real host names, domains, device names, user names or home-directory paths. Use `example.com` / `example.net` / `lab.example` and neutral device names.
- **Captured data** — no real log lines, config backups, packet captures or database dumps, even "sanitised" ones. Write a synthetic fixture instead.
- **Credentials** — no keys, tokens, passwords or community strings other than obvious placeholders.
- **Working notes** — no task lists, lessons files, review reports, session transcripts or tool settings (`tasks/`, `CLAUDE.md`, `AGENTS.md`, `.claude/`, `docs/audit-*`). They are gitignored.

`test/guardrails/public_hygiene_test.go` fails on real public addresses and home paths, and `test/guardrails/agentmemory_audit115_test.go` fails on tracked working notes. CI also runs [gitleaks](https://github.com/gitleaks/gitleaks) on every push and pull request. To catch secrets before they leave your machine, install gitleaks and add a pre-commit hook:

```bash
printf '#!/bin/sh\nexec gitleaks protect --staged --redact\n' > .git/hooks/pre-commit
chmod +x .git/hooks/pre-commit
```

## Security-sensitive contributions

If your change touches authentication, encryption, secret management, the trap listener, or any of the SSRF-gated `Test*` endpoints, please:

1. Reference the issue (or AUDIT-NNN label) the change addresses.
2. Add a regression test that *fails* without your fix (or document why a test is infeasible).
3. Update `SECURITY.md` if the change affects the threat model.

Do NOT submit a public PR for an undisclosed vulnerability. See `SECURITY.md` for the private disclosure path.

## Code of conduct

This project adopts the Contributor Covenant; see `CODE_OF_CONDUCT.md`.

## Maintainers

See `git log --format='%an' | sort -u` and `.github/CODEOWNERS` (once added — see AUDIT-163).
