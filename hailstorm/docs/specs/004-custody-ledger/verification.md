# 004 verification: custody ledger

Tests: `recsort/tests/test_ledger.py`. Raw output: `evidence/test_runs_2026-12-14d.txt`. recoverx binary unchanged (`25a1df9f...`).

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| L1 | Chain checks and seal equals the manifest hash, recover-sort and gather | pass | test_l1 on both cases |
| L2 | Edited, removed or reordered entry fails verify and names the entry | pass | test_l2, three kinds of damage, each reported at entry 2 |
| L3 | Edited manifest fails verify | pass | test_l3 |
| L4 | Examiner note adds an entry with the file hash, tag and note-text hash; note text itself is not in the ledger | pass | test_l4 |
| L5 | Case without a ledger still verifies, reported as not checked | pass | test_l5 |
| L6 | Report shows entry count and head hash | pass | test_l6 |
| L7 | Earlier tests | pass | 65 of 65 in recsort/tests |

## Limits, measured or stated
- Cutting the seal and everything after it off the end is caught ("no seal entry", test_truncated_tail). Cutting only entries after the seal is not caught by the ledger alone.
- Someone who rewrites the whole ledger and recomputes every hash is not caught. Write the head hash down outside the case folder (the report prints it).
- The ledger proves its records were not altered. It does not prove they are complete.

## Not checked
- Two processes writing at the same moment (a file lock is taken; no test races it).
- Very long ledgers: each append re-reads the file.
- Not viewed again in a browser for this change: the report gained one table row, checked by test_l6 only.
