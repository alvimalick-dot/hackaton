---
name: sentinel-integration
description: Integrator workflow for SENTINEL AI — merging role branches, running checkpoints C0–C5, end-to-end tests and the acceptance matrix. Use when acting as integrator or preparing a branch for merge.
---

# SENTINEL integration

## Before asking for a merge (every role)
1. `git pull origin main` and merge `main` into your `feat/<role>` branch.
2. Run your package's lint + tests; all green.
3. Confirm you changed nothing outside your folder (except STATUS.md): `git diff --stat origin/main`.
4. Update STATUS.md; push; tell the integrator.

## Integrator procedure
1. Merge order: shared → server → investigator → agent → dashboard → lab.
2. After each merge run that package's tests on `main`.
3. Run the checkpoint test from `docs/13-integration.md` §13.2; record ✅/⚠️/❌ in the acceptance matrix (§13.5) at the top of STATUS.md.
4. Contract mismatch: `docs/06-contracts.md` wins; if the doc must change, update doc + `shared/` together and announce.
5. From H20: only bug fixes; apply the cut list (§13.6) if needed; never cut S1, evidence links, validator, real action, rules-only fallback.
6. Record a backup demo video after C5 passes.
