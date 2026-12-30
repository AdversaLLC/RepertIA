# Spec 008: orchestrator skeleton and folder-tree rebuild on FAT

Written 2026-12-17, before any code or measurement. Criteria are not loosened to pass;
an unmet one is reported failed with its cause.

## Decisions this rests on
- Owner, 2026-12-17: Hailstorm is AGPL-3.0, named Hailstorm, written in Julia; tier rules in
  ISO Prolog run by Scryer Prolog; recoverx (Rust) kept as a subprocess plugin.
- Council outcome (Project doc research/COUNCIL_ORCHESTRATOR-2026-12-17.md): plugins emit
  Observations only; tiers come from parser rules only; contradictions are findings; a coverage
  ledger records what ran; read-only by construction.

## Why FAT first
NTFS ground truth needs the owner's Windows VM images (not yet available). FAT images can be
made here with a real formatter (mkfs.fat) and a real FAT implementation (mtools), so the whole
orchestrator path can be built and measured now. NTFS plugs into the same contract next.

## Objective
`hailstorm rebuild IMAGE OUT` runs the orchestrator over a raw FAT12/16/32 image, writes every
Observation, a coverage ledger, the reconstructed "before" folder tree with a tier and a cited
rule per edge, contradictions as findings, and a custody ledger; the image is never written.

## Scope
In: plugin contract; router with dependency order and per-plugin time budget; coverage ledger;
FAT boot sector, FAT table, live directory tree, deleted directory entries (short and long
names), orphan directory clusters found by their "." and ".." entries; matching moved files to
their old entries; tier rules in Prolog via Scryer; JSON and CSV output; custody ledger;
ground-truth generator and evaluator for FAT flatten scenarios; recoverx as a subprocess
cross-check plugin; a read-only QML "Now vs Before" view.
Out (later slices): NTFS, exFAT, ext4, APFS; version history; fusion scores (no statistical
source exists yet); any write or restore path; Sorter mode.

## Acceptance criteria
| ID | Criterion | Check |
|---|---|---|
| AC1 | Every plugin gets a read-only handle, never a path to write; every emitted Observation has source (image SHA-256, offset, length), structure, parser id+version, integrity (pass/fail/not checked), identity key, ordering anchor or "none", assertion; the orchestrator rejects one missing a field | unit test with a plugin that omits a field |
| AC2 | The image is never written: SHA-256, size, mtime equal before and after every run | test |
| AC3 | Coverage ledger has one row per (region, plugin) with status ran-found, ran-empty, failed, skipped or not-checked; a plugin that throws or exceeds its budget yields a failed row and the run continues | test with a plugin that throws and one that sleeps past its budget |
| AC4 | Live tree equals mtools' own listing (path, size, first cluster) on every generated image: 100% | evaluator |
| AC5 | Every directory entry deleted by the scenario is observed with its first cluster and size; its long name is recovered where its LFN entries survive; the lost first character of the short name is recovered only when the LFN checksum makes it unique, else shown as unknown | evaluator |
| AC6 | Move-flatten scenario, folders removed, no later activity: edges at the record-backed tiers (Seen, Corroborated) have path precision >= 0.99 and false-parent rate <= 0.5%; recall is reported, not barred | evaluator |
| AC7 | Same with later activity (files created and deleted after the flatten): the AC6 precision bars still hold; recall reported per activity level | evaluator |
| AC8 | Copy-then-delete scenario (new clusters, no shared first cluster): a link to an old location is made only from a content-hash match of the old clusters, and its tier is never above Linked | evaluator |
| AC9 | Two deleted entries claiming the same first cluster from different folders produce a contradiction finding with both observations, and the edge tier is Unknown | planted test |
| AC10 | Tiers are assigned only by `rules/tiers.pl` through Scryer Prolog; Julia code assigns none; each edge carries the id of the rule that fired; two runs on the same image give byte-identical output | test |
| AC11 | Damaged images (cut, boot fields randomised, FAT and directory clusters randomised): zero orchestrator crashes or hangs; parser failures appear as failed ledger rows | fuzz test, fixed seed |
| AC12 | Custody ledger: every run appends hash-chained entries; verify fails on an edited, removed or reordered entry | test |
| AC13 | No regression: recsort 86/86, filehunter 17 pass 1 skip, recoverkit 2/2, cargo 16 pass 1 ignored | rerun |
| AC14 | The QML view loads a rebuild output and shows both trees with a tier per item; checked by an offscreen screenshot, not by a human | screenshot |

## Tiers (rule file decides; listed here as intent)
- Seen: one system-written record, integrity passed, identity consistent (e.g. a deleted entry
  whose first cluster and size equal a live file's, and no other entry claims that cluster).
- Corroborated: two independent byte locations agree (e.g. the old entry and an orphan directory
  cluster whose ".." links to the same parent).
- Linked: content-hash match between old clusters and a live file, without a shared first cluster.
- Inferred: derived without a record (not produced in this slice).
- Unknown: contradicted, or missing a needed record.

## Assumptions
- mtools behaves like a typical FAT driver when moving (new entry, old entry marked 0xE5) and
  removing folders (entry marked 0xE5, chain freed, clusters left as they were). Windows' own
  FAT driver is not checked here.
- A deleted folder's clusters are read as contiguous when its chain is gone: inferred, flagged.
