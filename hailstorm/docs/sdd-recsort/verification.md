# recover-sort verification

Static binary `recoverx/bin/recoverx-linux-x86_64`, SHA-256
`25a1df9fc4c6557d6a702b8f0fcc94afb0f5a43a715bb53aafe65c92d07b439d`.
Raw output: `evidence/test_runs_2026-12-13e.txt`. Tests: `recsort/tests/test_recsort.py`.

Test image: a FAT16 volume built by hand in Python (17.6 MB, 4 KiB clusters): 1 live file,
8 deleted files with directory entries (one is a duplicate, one is a PNG named .TXT), and
6 lost files with no entry (GGUF, safetensors, HDF5, .py, .md, .txt).

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC1 | Source never written | pass | test_ac1: SHA-256, size, mtime equal before and after |
| AC2 | Device imaged first | pass for the imaging path on a file (`--force-image`); **not checked on a real block device** | test_ac2 |
| AC3 | Every planted deleted or lost file recovered byte-exact | pass, 14 of 14 (first run failed: see below) | test_ac3 |
| AC4 | Sorted by content; lying name placed by content and flagged | pass | test_ac4 |
| AC5 | Kept once, duplicates listed, nothing removed | pass | test_ac5 |
| AC6 | Manifest complete; hashes match an independent re-hash | pass | test_ac6 |
| AC7 | Three checks per row; source bytes equal the image at the recorded extents | pass for carved and FAT rows; extents equal the offsets the builder used | test_ac7 |
| AC8 | `verify` detects a changed file | pass (one flipped bit, exit 1, file named) | test_ac8 |
| AC9 | Audit log format | pass | test_ac9 |
| AC10 | SUMMARY content | pass | test_ac10 |
| AC11 | Only the bundled binary is executed | pass | test_ac11 |
| AC12 | Refusals | pass (non-empty OUT, OUT = source, folder as source) | test_ac12 |
| AC13 | No regression | pass: cargo 17/17, pdf_sizes 10/10, carve_text_models pass, rar_oracle 51/51, rar_damage 182 pass / 0 fail / 4 not checked, filehunter 17 pass 1 skipped, recoverkit 2/2, text_bench 6,875/6,906. size_bench unchanged: its two round-2 failures (6 text files on the stale image, stale text recall 98.83%) remain | test_runs_2026-12-13e.txt |

## Fault found by AC3 on the first run (seen, fixed)
recoverx looked for file starts at multiples of the cluster size counted from the start of
the volume. A FAT data area begins after the reserved sectors, the FATs and the root
directory; in the test volume that is byte 34,304, not a multiple of 4,096. Every lost
file sat off the grid and none of the 6 was carved. The grid is now anchored at the first
data cluster (`carve` takes an `origin`). Earlier FAT benches did not show it: inferred
cause is that their layouts happened to be aligned; not re-checked, because mkfs.vfat
cannot be installed here.

## Not checked
- A real Debian machine; a real block device; a failing drive.
- NTFS: no NTFS image can be built here. NTFS rows get `source_check = not checked` by design, and NTFS undelete was not re-run after this change (its code was not touched; the carve grid for NTFS still starts at the partition start, as before).
- FAT12, FAT32 and exFAT volumes; fragmented deleted files; long file names.
- E01/EWF or AFF evidence images: raw images and devices only.
- Images larger than 18 MB through recover-sort (the engine is benchmarked to 190 MiB separately).
- `/find-skills` search: it needs npm network access, which is off in this session.

## Known limits
- A deleted FAT file loses the first letter of its 8.3 name; it is shown as `_`.
- `structure` is `header-size` for GGUF, safetensors and HDF5: their size comes from the header and nothing proves the tail. The source check still proves the bytes equal the image.
- Plain text has no structure check.
- The audit log records external commands and step notes. Hashing and sorting are done inside the Python process and appear as notes, not commands.
