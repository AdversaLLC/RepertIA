# 007 verification: field report, first slice

Evidence: `evidence/test_runs_2026-12-14g.txt`, `evidence/fs_fuzz_2026-12-14g.txt`, `evidence/bench_2026-12-14g.txt`.
recoverx binary: `23267d6440d1ff157ccbe13d5b873d9bb78d0e4cde79570014926c6c0f5c5cb6` (was `f713a8c3...`).

| ID | Result | Evidence |
|---|---|---|
| C1 | pass | reproduced first on the old binary: `panicked at src/ntfs.rs:126:12: range end index 4 out of range for slice of length 0`. New binary: GAP line, PNG carved, exit 0 |
| C2 | pass | `recoverx/tests/fs_fuzz.py`, seed 20261214: 627 damaged images, 1,881 runs. Old binary: 113 crashes. New binary: 0 crashes, 0 hangs |
| C3 | pass | each run limited to 1 GiB. The first fixed build still had 5 aborts from allocations sized by damaged metadata (an MFT size and a FAT size); both are now bounded by the size of the source |
| C4 | pass | planted PNG carved in every image that still held it (0 missed). size_bench, text_bench, carve_text_models, rar_oracle identical to the previous binary; pdf_sizes all pass (one generated fixture differs by one byte between runs). cargo test 16 passed, 1 ignored |
| I1 | pass | test_i_types_by_content: 13 content types plus a FAT volume and a missing path; ext4 made by mkfs.ext4 |
| I2 | pass | NTFS fragment reports the MFT and mirror offsets as past the end; cut SWF, cut ext4 report the missing byte counts |
| I3 | pass | `.swf` that is NTFS, `.jpg` that is FAT, `.pdf` that is PNG flagged; correctly named files not flagged |
| I4 | pass | the field scenario rebuilt: 44 files named .swf, 14 identical: 31 to process, 13 listed as copies of the first; hashes and mtimes of all 44 unchanged |
| I5 | pass | screen table and CSV; a missing path is a row |
| K1 | pass | plain list and NSRL-style CSV; the two listed hashes land under `sorted/_known-system/`, every other file keeps its place; verify passes |
| K2 | pass | no hash set is in the tarball; RUN.md says so |
| Y1 | pass | good file parses; the report's mid-line fragment (`tected file" />`) is an error at line 1; NUL bytes and 5,000 nested brackets do not hang or kill the export; nothing compiled or imported |
| Y2 | pass for 3.11, 3.12, 3.13 (real .pyc from each interpreter in the sandbox). **3.14 not checked**: no 3.14 interpreter here |
| Y3 | pass | two code cells exported, markdown and empty cells skipped, a cut-off notebook is a failure row |
| R1 | pass | 86 of 86 recsort tests; filehunter 17 pass 1 skipped; recoverkit 2 of 2 |

## What the test images are, and are not
The NTFS images are synthetic: a boot sector and FILE records written by the test script. No real NTFS formatter was available.
They prove the parser survives damage of that shape. They do not prove correct recovery from a real damaged NTFS volume.
The owner's 44 original files were not available here; the scenario was rebuilt from the report's description.

## Not checked
- The owner's real fragments. Please rerun `hailstorm identify` and `carve` on them.
- Real NTFS images, exFAT images, panics inside per-file extraction on a volume that opens but has hostile records later (the guard covers opening and listing, not each file read).
- Python 3.14 bytecode. PyInstaller archives.
- A real NSRL set (tens of millions of rows; the loader keeps all hashes in memory).
- `identify` on block devices and on very large inputs (it hashes every input in full).
