# BOUNDS — threatmodel (sec-008/009/010)

**Date:** 2026-10-10 (brutal-audit R-2). Machine-readable threat registry
(`threat-models/threats.json`) with enforced invariants.

## What this crate catches

- Schema drift: `Status` is a frozen enum (R-9, 2026-10-10); unknown statuses
  are rejected at parse time, not string-matched.
- Silent criticals: Critical+Open fails the registry tests (the gate, R-6).
- Missing mitigations, duplicate/malformed ids, uncovered surfaces.

## What it does NOT catch (documented residuals)

- **Threats not in the registry.** The crate verifies the registry's shape,
  not its completeness. A missing threat is invisible by construction.
- **Mitigation quality:** "has a >10-char mitigation that isn't 'none'" is a
  shape check, not a judgment. A bad mitigation passes.
- **Stale statuses:** nothing verifies that "mitigated" is still true.
  Status freshness is a human process, not enforced here.
- Severity is still a string allowlisted by tests (Critical/High/Medium/Low),
  not a frozen enum — R-9 applied to the verdict-like field (status); severity
  freeze is a LOW backlog item.

## UNKNOWN (R-11)

- Registry completeness vs the actual attack surface: unmeasured.
