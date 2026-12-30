# Hailstorm core (Julia)

The orchestrator from the council decision of 2026-12-17: plugins emit Observations, a router runs every
plugin with a budget and records what ran, tiers come only from `rules/tiers.pl` (ISO Prolog, run by
Scryer Prolog), and every run writes a custody ledger. Licence: AGPL-3.0-or-later.

## Needs
- Julia 1.12 (`julia --version`)
- Scryer Prolog on PATH (`cargo install` or build from https://github.com/mthom/scryer-prolog)
- For the tests: `dosfstools` and `mtools`; Python 3 (the ledger cross-check reads it with `recsort`)

```
cd core
julia --project=. -e 'using Pkg; Pkg.instantiate()'
```

## Use
```
julia -t 2 --project=. bin/hailstorm.jl rebuild IMAGE OUT     # OUT must be empty; IMAGE is never written
julia --project=. tools/view.jl OUT                             # Now vs Before view (Qt 6 / QML)
julia --project=. bin/hailstorm.jl verify-ledger OUT
```
OUT holds `SUMMARY.md`, `files.csv` (now path, earlier path, tier, rules), `missing.csv` (files gone now),
`findings.csv` (contradictions, ambiguities, cross-checks), `edges.csv`, `observations.jsonl`,
`coverage.csv` (Sources swept), `MANIFEST.sha256`, `case/custody.jsonl`.

## Test
```
julia -t 2 --project=. test/runtests.jl                    # AC1, AC3, AC9, AC10, AC12
tools/run_matrix.sh /tmp/gtm && julia -t 2 --project=. tools/score_matrix.jl /tmp/gtm   # AC2, AC4-AC8
julia -t 2 --project=. test/fuzz_fat.jl /tmp/gtm /tmp/fuzz.json                         # AC11
```
Results of 2026-12-17: `docs/specs/008-orchestrator-fat-rebuild/verification.md`.

## Scope today
FAT12/16/32 only. NTFS, exFAT, ext4 and APFS plug into the same contract next; the older engines
(recoverx, recsort, filehunter) keep working unchanged beside it.
