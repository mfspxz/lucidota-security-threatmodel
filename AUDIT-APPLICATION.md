# AUDIT-APPLICATION — threatmodel (sec-008/009/010)

**Date:** 2026-10-10. **Pass:** brutal-audit rollout, slice 5/8 (security cluster).
Applies RIGOR-AUDIT.md findings R-1..R-12 to this repo.

## Code changes in this pass
- **Frozen status schema (R-9):** `Threat.status` changed from `String` to a
  closed `Status` enum (`Mitigated | Partial | Open`, serde
  `rename_all = "lowercase"`). Unknown statuses are now rejected at parse
  time instead of string-allowlisted in tests. Added `Status::as_str()` for
  the organelle's aggregation code. New property test
  `unknown_status_rejected_at_parse`.

## R-1 (instance-only fix claims; one book)
N/A — no fix-verification claims exist in this repo.

## R-2 (honest bounds)
**Applied.** `BOUNDS.md` written: catches schema drift, silent criticals,
missing mitigations; does NOT catch unregistered threats, mitigation
quality, or stale statuses.

## R-3 (out-of-band head)
N/A — no hash-chained log. Marker in `oob-heads/threatmodel.json`.

## R-4 (backlog triage)
**Applied.** No standing findings against this crate. Backlog empty.

## R-5 (signature games best-effort)
N/A — no signature/denylist/strip logic.

## R-6 (detector + consumer + gate)
**Applied (verified, not changed).** The registry invariants are enforced by
`cargo test` (the gate): Critical+Open fails the suite, unknown statuses now
fail at parse. Consumer = whoever runs the tests / the audit process.

## R-7 (property vs change-detection tests)
**Applied to the new test** (`unknown_status_rejected_at_parse` is a
property test: frozen schema rejects free text). Pre-existing tests are
registry-invariant checks; individual labeling is a LOW backlog item; no
expectation rewritten.

## R-8 (honest signing / unsigned provenance)
N/A — no provenance/signature claims.

## R-9 (frozen schemas)
**Applied — the structural fix of this pass.** Status vocabulary is now an
enum, not free text. Residual: `severity` remains a test-allowlisted string
(verdict-like field was the priority; severity freeze is a LOW backlog item).

## R-10 (record in the same motion)
N/A — the registry IS the record; tests enforce it at load time.

## R-11 (explicit UNKNOWN list)
In BOUNDS.md: registry completeness unmeasured.

## R-12 (no unsourced footnotes)
**Applied.** No oral claims found; the "verifiable claim" language in module
docs is now backed by the frozen enum.

## Commits
N/A — not a git repository.

## Test counts (measured 2026-10-10)
`cargo test -p threatmodel`: 11 passed, 0 failed (8 lib incl. 1 new + 3 organelle).

## Wont-fix list (R-4)
None. No standing findings.

## BRUTAL-AUDIT ROLLOUT ROUND 3 — LANE 6 (2026-10-10)

**Scope:** CallOk migration for the 6 security crates round 2 deliberately left
for their owners (in-flight WIP).

**This repo:**
- Commit(s): e927e85
- Tests: 11/11
- Change: CallOk API: X[".."] => X.output[".."] (4 sites, test-only).
- Method: mechanical, test-only, zero behavior change. Selective staging;
  the other lane's WIP (src/lib.rs threat data, BOUNDS.md, this file) left
  unstaged and untouched.
- NOTE (lane 6): this file is untracked (another lane's doc) — section left
  unstaged for the owner.
