# recover-sort spec

Written 2026-12-13 before any code or measurement. Criteria are not loosened to pass;
an unmet one is reported failed with its cause.

## Objective
One command, `hailstorm recover-sort SOURCE OUT`, that takes a drive or image and leaves
recovered files sorted by true type, deduplicated, each verified, with a manifest.

## Design decision: a new front end over the engines, not an extension of filehunter
| Evidence (seen in the code) | Consequence |
|---|---|
| filehunter scans folders of existing files; it has no notion of an image, offsets or deleted entries | extending it would bolt a second input model onto it |
| recoverkit `recover_verify.py` already sorts, verifies and writes a manifest, but calls mmls, fls, tsk_recover, blkstat, hashdeep and ddrescue; none are present on a bare Debian install | cannot be the "one static binary plus Python" program |
| recoverx does imaging, undelete, carving, dedupe by SHA-256 and a per-file report, but no sorting, no manifest in the agreed form, no audit log | it is the engine, not the front end |
| filehunter `signatures.detect` and `integrity.check` identify and check 60+ types by content and are already tested | reuse by import, no copy |
So: `recsort/recsort.py`, Python standard library only, runs the recoverx binary and imports
filehunter's detection. recoverkit stays as the deeper pipeline for machines that have the apt tools.

## Output layout
```
OUT/case/audit.log      every external command, UTC time, exit code
OUT/case/case.json      source, image, hashes before and after, tool versions
OUT/image/              only when SOURCE is a device: image + map
OUT/raw/                recoverx output, untouched
OUT/sorted/<Category>/<type>/...   one hard link (or copy) per distinct file
OUT/manifest.csv        one row per recovered item, duplicates included
OUT/SUMMARY.md
```

## Acceptance criteria
| ID | Criterion | Check |
|---|---|---|
| AC1 | The source is never written: opened read-only; SHA-256, size and mtime identical before and after | test hashes the image before and after |
| AC2 | A device is imaged first and all work is done on the image; an image file is used as is | `--force-image` on a file exercises the imaging path; a real block device is not available here |
| AC3 | Every deleted or lost file planted in the test image is in `sorted/` byte-exact: GGUF, safetensors, HDF5, .py, .md, .txt, PNG, PDF, ZIP | test compares SHA-256 with ground truth |
| AC4 | Each file sits in the folder of its content type; a file whose name says one type and whose content is another is placed by content and flagged | PNG planted as REPORT.TXT |
| AC5 | Identical content is kept once in `sorted/`; every other occurrence has a manifest row naming the kept copy; nothing in `raw/` is removed | planted duplicate |
| AC6 | `manifest.csv` has one row per recovered item; every file in `sorted/` has exactly one kept row; each row's SHA-256 equals an independent re-hash of the file | test re-hashes |
| AC7 | Each row carries three checks with fixed values: `hash_check` (pass/fail; not checked only for a row with no recovered file), `source_check` (pass/fail/not checked), `structure` (complete/header-size/truncated/damaged/not checkable). `source_check` is pass only when the file's bytes equal the image bytes at the recorded extents | carved and FAT-undeleted rows must be pass |
| AC8 | `hailstorm verify OUT` re-runs the checks from the manifest alone and detects a file changed after recovery | test flips one byte, expects exit 1 and that row = fail |
| AC9 | `case/audit.log` has one line per external command: UTC ISO-8601 time, exit code, full argv | test parses it |
| AC10 | `SUMMARY.md` states source and image hashes, counts by type and method, and a check table using only pass / fail / not checked | test greps |
| AC11 | Runs with Python standard library and the bundled binary only | test runs with PATH=/usr/bin:/bin and asserts no other program is executed (from audit.log) |
| AC12 | Refuses (exit 2, nothing written to the source) when OUT is not empty, or OUT is the source, or OUT is inside a source directory | test |
| AC13 | No regression: cargo test, size_bench, text_bench, pdf_sizes, carve_text_models, rar_oracle, rar_damage, filehunter and recoverkit pytest keep their 2026-12-13 round-2 results | rerun |

## Non-goals
Fragmented-file reassembly. New carving formats. A GUI. NTFS source-extent checking
(no NTFS image can be built in this sandbox: `source_check` for NTFS rows is "not checked").

## Assumptions
- Scope is deleted and lost files, as `recoverx recover` defines it. Live files are out of scope (`recoverx undelete --all` lists them).
- Hard links are used inside OUT when the file system allows, else copies.
