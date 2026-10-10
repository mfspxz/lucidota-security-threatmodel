# threatmodel (sec-008/009/010) — organelle mapping decisions

Decomposition reviewed 2026-10-10 under the corrected doctrine
(decompose ACTUAL capabilities; map-or-design per unit, justified).

## Capability units found (from src/lib.rs, 104 lines)

| Unit | Source | Organelle op(s) | Decision |
|---|---|---|---|
| Load the machine-readable threat registry (`threats.json`) | `load()` (lib.rs) | — (substrate) | Not an op: loading is the substrate every op stands on. The registry is compiled IN via `include_str!`, so "load" is deterministic and infallible at runtime — there is no caller-visible load capability. Recorded so the omission is visible. |
| Serve the registry: every threat (id, doc, title, severity, mitigation, status) | `load()` + `Threat` | `list` | **Bespoke** (`tm`). Justification: the capability is serving a MACHINE-VERIFIED registry — the crate's tests enforce the invariants (T- ids unique, severity in set, non-empty mitigation). `ref-json-validate` validates arbitrary caller input against a schema; here there is no caller input and the schema is fixed. Different computation. |
| Serve one threat by id | `load()` + `Threat` | `get` | **Bespoke** (`tm`). Justification vs `ref-kv-store`: get-by-id is KV-shaped, but the store is a static embedded registry with domain invariants (T- id format, severity vocabulary, mitigation-required) — not a general-purpose store. Adopting kv-store would lose the invariant story. |
| Aggregate counts by severity and status | (derived over the registry) | `stats` | **Bespoke** (`tm`). A domain projection over the registry, part of the same read surface. |

## Why one organelle, not three

`list`/`get`/`stats` are three read projections over ONE indivisible
substrate: the compiled-in registry. No separate state, no separate
authority. One organelle (`tm`), three ReadOnly ops.

## Reference-organelle check (all 12 considered, none adopted)

- `ref-json-validate`: validates caller input vs a schema; this registry has
  no caller input and a fixed, machine-verified schema. Different computation.
- `ref-kv-store`: KV-shaped reads, but the data is a static domain registry
  with enforced invariants, not a general store. Bespoke.
- `ref-file-cas`, `ref-hash-seal`, `ref-text-transform`, `ref-ledger-append`,
  `ref-notify`, `ref-time-oracle`, `ref-geo-point`, `ref-http-fetch`,
  `ref-scrape-extract`, `ref-model-call`: no overlap.
- Verdict: genuinely bespoke. Nothing reinvented that already existed.

## Deliberate exclusions

- The TM-*.md docs (TM-EXCHANGE.md, TM-CITY.md, TM-FIELD.md) are the HUMAN
  record — prose, not computation. They are deliberately not organelle ops
  (docs are never Tier A computation). The machine record (`threats.json`)
  is what the organelle serves.

## Execution facts

- ReadOnly, Proven (deterministic read of a machine-verified registry;
  the crate's own tests enforce the invariants).
- Provenance: the registry is `include_str!`-embedded — pinned at BUILD
  time, covered by the build source commit. No runtime fs, no network,
  no secrets. Stateless: suspend = no-op, kill = drop.
- Envelope: 1 cpu / 128 MB / 30 s wall-time.
- Receipts: content-addressed sha256, chained; `verify_chain` green in tests.
