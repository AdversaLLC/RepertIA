# Spec 008 verification (2026-12-17)

Code: `core/` (Julia 1.12.2), rules `core/rules/tiers.pl` (rules_version 2026-12-17.2), Scryer Prolog @47f2c4e.
Evidence: `evidence/spec008/` (matrix_2026-12-17.csv, fat_fuzz_2026-12-17.json, unit_tests_2026-12-17.txt,
regression_2026-12-17.txt, view_fat16_move.png, view_fat32_move.png).
Ground truth: 36 images from `core/tools/run_matrix.sh` (mkfs.fat 4.2 + mtools 4.0.43; truth from mtools' own
`mshowfat`/`mdir`, never from Hailstorm's parser): FAT12 (2 MiB, 512 B clusters, 40 files), FAT16 (32 MiB, 2 KiB
clusters, 300 files), FAT32 (40 MiB, 512 B clusters, 600 files) x {move, move + 3 rounds of activity, move + 15
rounds, copy-then-delete} x seeds 1-3. Every scenario removes the emptied folders.

"Record-backed" = tier seen or corroborated. Precision = correct earlier folder (whole cluster chain equal to the
truth) among record-backed rows. False-parent rate = wrong record-backed rows / all files.

| ID | Result | Evidence |
|---|---|---|
| AC1 | **pass**: missing/invalid fields rejected; a plugin emitting one fails as a whole; a plugin writing through its handle fails (stream is read-only) | unit tests, AC1 set (6) |
| AC2 | **pass**: source SHA-256, size and mtime equal before and after on all 36 matrix images, all unit-test runs and 210 fuzz runs | matrix `AC2_unchanged`; SUMMARY.md per case |
| AC3 | **pass**: a throwing plugin and one past its budget give failed rows (crash file written); the other plugins still ran | unit tests, AC3 set (4) |
| AC4 | **pass**: live files equal mtools' listing (path and first cluster) on 36 of 36 images | matrix `AC4_live` |
| AC5 | **fail as written**. Deleted entries observed at all: FAT16 300/300; FAT12 39/40; FAT32 594/600 (seed 1, move and copy-delete). With their folder known: FAT16 300/300, FAT12 30/40, FAT32 280/600. Long names recovered for every deleted entry that had long-name slots and was found (e.g. 108/108, 133/133). First letters of deleted names without long-name slots stay "?" (not guessed) unless the live entry on the same cluster supplies them | count script in the verification run; matrix `AC5_longnames` |
| AC6 | **pass**: move scenario, 9 images, 2,820 files: record-backed precision 1.0 everywhere, false-parent rate 0.0. Recall: FAT16 1.000; FAT12 0.750-0.950; FAT32 0.415-0.467 (later clusters of deleted folders state no folder; their files are reported unknown, not guessed) | matrix |
| AC7 | **pass on precision** (bars hold: 0 false parents in 18 images). Recall after activity: FAT12 and FAT16 0.000 (mtools reuses the lowest free clusters, overwriting every freed folder); FAT32 unchanged at 0.415-0.467 (allocation follows the next-free hint). Windows' allocator: not checked | matrix |
| AC8 | **fail as written**: copy-then-delete should link only by content hash at tier linked, but mtools sometimes wrote the file back onto its own clusters with the same stamps; records cannot tell that from a move, so 399 rows came out seen. All 399 were correct (false-parent 0.0). Content-hash links: tier linked, recall FAT12 0-0.95, FAT16 0.383-0.873, FAT32 0.410-0.467 | matrix |
| AC9 | **pass**: a planted second deleted entry for the same file in another folder gives rule r02_contradicted, tier unknown, and a contradiction finding | unit tests, AC9 set (3) |
| AC10 | **pass**: all tiers come from `tiers.pl` via Scryer (each edge carries its rule id; no tier literal assigned in `rebuild.jl`); two runs give byte-identical observations, coverage, edges, files, missing and findings | unit tests, AC10 set (10) |
| AC11 | **pass**: 210 damaged images (6 bases x cut, boot fields, FAT table, folder area, random blocks x 7), seed 20261217: 0 crashes, 0 hangs. Spot checks confirm the damage reached the parsers (broken boot: no volume; scrambled FAT: live listing 300 -> 32). On a folder-area case scored against truth: 24 record-backed rows, all correct | fat_fuzz_2026-12-17.json |
| AC12 | **pass**: chain verifies; edited, removed and reordered entries each fail; the old Python `recsort.ledger_check` reads the Julia-written ledger with the same head hash | unit tests, AC12 set (5) |
| AC13 | **pass**: recsort 86/86, filehunter 17 passed 1 skipped (after installing its test-only sample writers: gguf, safetensors, h5py, onnx, py7zr, numpy, Pillow, pyzipper), recoverkit 2/2 (RECOVERX set), cargo 16 passed 1 ignored | regression_2026-12-17.txt |
| AC14 | **pass, by offscreen screenshot only**: the QML view shows Sources Swept and Now / Before with a tier badge per row, for a FAT16 and a FAT32 case | view_*.png |

## Not checked
- Windows' own FAT driver and allocator; real FAT volumes from cameras, phones or USB sticks.
- exFAT, NTFS, ext4, APFS (later slices; NTFS waits for the owner's VM images).
- A second ISO Prolog engine running the same rule file (planned cross-check; none installed).
- The view on a real display, with a human; keyboard use; dark theme.
- Plugin isolation beyond threads: an overrunning in-process plugin is abandoned, not killed (Julia cannot stop a running task). Parsers for hostile input should move to subprocess plugins.
- Large volumes: the biggest image here is 40 MiB.

## Limits stated in the output
- "?" in a name = a letter the disk no longer holds.
- Deleted folders' later clusters: read only as "fragments"; their folder is derived (tier linked) when a subfolder entry inside them points at a folder whose own ".." names the parent, else unknown.
- Contiguity of a deleted file's clusters (used for content hashes) is inferred and marked so.
