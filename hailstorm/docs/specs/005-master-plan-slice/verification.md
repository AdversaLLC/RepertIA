# 005 verification

Evidence: `evidence/test_runs_2026-12-14e.txt`, `evidence/baseline_2026-12-14e.txt`, `evidence/bench_old_vs_new_2026-12-14e.txt`.
recoverx binary rebuilt for the filter: `f713a8c3aa7fde1d799ed63f3b0632dbf505b9c1181a8d54558eb68971e87ae3` (was `25a1df9f...`).

| ID | Result | Evidence |
|---|---|---|
| F1 | pass | test_f1_f2: `--only` (upper case, kind and extension), `--skip`, `--max-size` |
| F2 | pass | filtered hits equal the same hits of the unfiltered run by extents, SHA-256 and type; withheld count printed |
| F3 | pass | pdf_sizes, carve_text_models, size_bench, text_bench, rar_oracle: old and new binary outputs identical except the seconds column; cargo test 16 pass, 1 ignored, both |
| P1 | pass | test_p_python_exports |
| P2 | pass | versions for magic 3495, 3531 and this interpreter's own magic number |
| P3 | pass | members of a kept ZIP exported with the container named; `../../escape.py` stored as `escape.py`; a member failing its CRC and an unreadable archive are failure rows; the failed member is absent from the archive |
| P4 | pass | temporary name, fsync, rename; re-read check; stale temporary file removed on the next run. fsync itself is called, its effect on power loss is **not checked** |
| P5 | pass | unknown magic labelled; 3-byte .pyc is a failure row |
| B1 | pass for recover-sort. **Partly met for gather**: only the reserve is checked, because the total is not known before the search | test_b1_*, using a test-only flag that fakes the free space |
| B2 | pass | warning on a read-write source; `--require-readonly` refuses before anything is written |
| G1 | pass | every FAT undelete's lost first letter and every header-declared size appear; synthetic rows cover not-recovered, failed source check, truncated, cluster reuse |
| G2 | pass | report shows the gap count and reasons; viewed in Chromium, no console errors |
| M1 | pass | docs/CAPABILITY_MATRIX.md |
| R1 | pass | 72 of 72 recsort tests; filehunter 17 pass 1 skipped; recoverkit 2 of 2 |

## Baseline finding
The archived record said cargo "17 of 17"; a plain `cargo test` gives 16 passed, 1 ignored. The seventeenth test needs `RAR_FIXTURES` set to a folder of RAR samples. With it set and `--include-ignored`, the fresh run is 17 passed. Both figures are right; the archived one did not say it needed the fixtures.

## Not checked
- A real full disk (the space test fakes the free-space figure).
- Power loss during an export.
- Multi-gigabyte members, real zip64 sizes over 4 GiB.
- Python 3.13 and 3.14 magic ranges against real files from those versions (table entries, inferred).
- ZIP inside ZIP; tar and 7z containers.
- The filter on NTFS regions and on large images.
- The app has no button for pyexport; it is command line only.
