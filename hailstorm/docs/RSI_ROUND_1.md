# Self-improvement round 1 on recoverx carving (2026-12-13)

**What this is:** one manual pass of RSI-Anything's loop (propose → predict → select → evaluate → learn → retain) with a benchmark as the judge. **What it is not:** a run of the RSI-Anything framework. Its pipelines need GPUs, a 3B world model and a 7B policy model, and it ships only code-repair and GUI tasks; none of that ran here. No model predicted or proposed anything: the proposals and predictions below are Claude's, written before each measurement.

**Judge:** `recoverx/tests/text_bench.py`. A 190 MiB raw image of 9,017 real files from this machine (`/usr`, `/etc`): 6,906 text files and 2,111 binary files (programs, libraries, gzip, PNG, PDF), each at a 4 KiB boundary with zero slack, seeded order. Ground truth is the layout. Results come from `recovery_report.csv`.
- **recall** = text files carved byte-exact at their offset
- **junk** = carved text that does not start at a text file's offset
- **ext right** = files of a known type (py, md, sh, json, xml, html, c) given the right extension

## Rounds
| Step | Proposal | Prediction (made first) | Measured | Verdict |
|---|---|---|---|---|
| 0 | Baseline: text rule 16 bytes, no line minimum | Junk will be the problem, mostly inside programs | recall 5,484/6,906 (79.4%), junk 7, ext 2,632/3,073 (85.6%) | **Prediction wrong.** Junk is negligible; recall is the problem |
| 1 | Tighten the rule (64 B / 2 lines and stricter) | Junk down >80%, recall down a few % | junk 7 → 6; recall 79% → 60% | **Rejected** |
| 2 | Diagnose the 1,422 misses | — | 1,311 swallowed by one PDF hit; 39 under 16 B; 68 "other"; 2 no white space; 2 boundary merges | Root cause is in the PDF sizer (code that predates this session) |
| 3 | PDF end = last `%%EOF` whose `startxref N` points at `xref` or an `n g obj` object of that PDF; fall back to the first `%%EOF` | Recall ≈ 98%; all PDF variants byte-exact | recall 6,762/6,906 (97.9%); `tests/pdf_sizes.py` 10/10 (plain, 2 and 3 revisions, linearized, xref-stream, each followed by a text file mentioning `%%EOF`) | **Retained.** First try failed on revised PDFs (compressed bytes before `startxref` broke a UTF-8 check); fixed, then passed |
| 4 | Count duplicates from the report (the benchmark called deduplicated identical files misses) | The 68 → ~0 | recall 6,865/6,906 (99.4%) | **Retained** (a fix to the judge, not the carver) |
| 5 | Extension naming: decide code before Markdown; C preprocessor and Python block markers; ignore fenced code; stricter JSON shape | ext ≈ 95% | ext 3,632/3,780 (96.1%), up from 85.6% | **Retained** |
| 6 | Minified JSON (no white space) accepted when JSON-shaped | +2 files | included in step 4 figure | **Retained** |
| 7 | Lower the minimum size: 8 B, 1 B | More recall; junk may rise | 8 B: 6,874, junk 9. 1 B: 6,889, junk 9 | **8 B retained.** 1 B rejected for now: the benchmark has no stale or random free space, where tiny hits are the likeliest junk |

**Net change, same image:** recall 79.4% → 99.5% (6,874/6,906); extension accuracy 85.6% → 96.1%; junk 7 → 9 hits (24 KiB in 190 MiB); carve time ≈ 0.9 s.

## What was learned
1. The largest defect was not in the new code. The old PDF rule ("last `%%EOF` before the next `%PDF-`, within 512 MiB") lets any later file that mentions `%%EOF` extend the PDF; one 22,852-byte PDF was carved as 31,226,071 bytes. The 10/10 NTFS/FAT bench never showed it, probably because it has no later file mentioning `%%EOF` (inferred; the bench was not re-read).
2. Tightening rules without measuring would have cost 19 points of recall for one junk hit.
3. The judge itself had a bug (duplicates). Check the judge before trusting a miss.

## Still missed (32 files) and limits of this judge
- By subtraction from the step 2 breakdown (inferred, not re-classified at the final setting): about 30 files under 8 bytes, 1 file ending exactly on a 4 KiB boundary that merged with its neighbour, and the 1 file swallowed by that merge.
- Wrong extension, 148 files: the pre-fix confusion table was dominated by Python and C files named `.md` or `.txt`; the remaining 148 were not re-classified.
- The image has **zero slack and no stale data between files**. Junk on a real, used drive is **not checked**.
- Files are contiguous; fragmentation is **not checked**.
- One machine's `/usr` is not a user's documents; non-English and non-UTF-8 text are **not checked**.

## Next proposals (not run)
1. Add stale-data and random-fill gaps to the judge, then re-test the 1-byte and 8-byte minimums.
2. Apply the same "validate the end marker" idea to JPEG, ZIP and SQLite sizers and measure each on real files.
3. On the lab box (2× A2): write a `recovery` task for RSI-Anything with this benchmark as its feedback signal.
