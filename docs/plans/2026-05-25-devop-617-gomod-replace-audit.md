# DEVOP-617 — Org-wide go.mod `replace`-directive audit

Linear: https://linear.app/alloralabs/issue/DEVOP-617

## Goal
Detect attacker-fork redirects in any allora-network Go module's
`replace` directive — the canonical Go-side Shai-Hulud vector.

## Deliverables
1. `.github/workflows/gomod-replace-audit.yml` — weekly + manual-dispatch
   org sweep. Enumerates every `go.mod` the token can read by walking each repo's
   default-branch tree (git trees API), fetches each from its default
   branch, runs the awk extractor from
   `shai-hulud-defense/REFERENCE.md` (covers single-line + `replace (...)`
   blocks), and classifies each RHS. SUSPICIOUS (non-allowlisted host and
   a different module path) or absolute-path RHS → rolling GitHub Issue
   (label `gomod-replace-audit`) + Slack page. Fetch failures, and runs
   where a step fails before classification finishes, → rolling issue
   only. Cancelled or timed-out runs are not reported to the issue.
   Full coverage needs a token that can read every org repo; with
   `ACCEPT_PUBLIC_ONLY_AUDIT=true` the audit covers only the repos the
   token can read. Distinct label from DEVOP-560's `shai-hulud-sweep`
   so the two pipelines don't collide.
2. `docs/security/gomod-replace-audit-2026-05-25.md` — initial point-in-time
   audit report: every `replace` directive in the org today, classified.

## Scope notes
- Uses the canonical allowlist from REFERENCE.md and
  `scripts/shai-hulud-ioc-sweep.sh` (`GO_TRUSTED_HOSTS` default, added by
  the unmerged .github PR #8), except that gopkg.in is limited to
  single-segment `gopkg.in/<pkg>.vN` paths.
- The sweep script's `go_suspicious_replace` rule already covers this
  detection on cloned-repo workspaces; this workflow adds a lighter-weight
  no-clone pass via the Contents API so it can scale to all org repos
  weekly without re-cloning everything (DEVOP-560 stays the deeper daily
  forensic sweep).
- Permissions: `contents: read`, `issues: write` only. All `uses:` SHA-pinned.
- Honors user-rules: new files only (workflow + plan + report); no
  application code changes.
