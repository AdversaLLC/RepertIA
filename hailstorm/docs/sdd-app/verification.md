# Hailstorm app verification

Tests: `recsort/tests/test_app.py` (real server, real HTTP). Raw output: `evidence/test_runs_2026-12-14.txt`.
recoverx binary unchanged: `25a1df9fc4c6557d6a702b8f0fcc94afb0f5a43a715bb53aafe65c92d07b439d`.

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| B1 | Local only, token, Host check | pass | test_b1: bound to 127.0.0.1; no token, wrong token and foreign Host all refused; the page itself needs the key |
| B2 | Same result as the command line | pass | test_b2: status, hash, path, extents and all three checks equal row for row |
| B3 | Case view complete | pass | test_b3 |
| B4 | Preview is data, never content | pass | test_b4: text and hex as JSON; only PNG served as a picture in the test (JPEG, GIF, BMP, WebP share the code path, not exercised); PDF, ZIP, .py, .md forced to download; nosniff and sandbox headers; page has no innerHTML |
| B5 | Files only by case and row | pass | test_b5: 11 path tricks refused on both endpoints |
| B6 | Evidence untouched by a session | pass | test_b6: sorted/, raw/, image and manifest hashes equal after previewing and downloading every row, a note and a verify |
| B7 | Notes append-only | pass | test_b7 |
| B8 | Verify names a changed file | pass | test_b8, same answer as `hailstorm verify` |
| B9 | Bad input refused | pass | test_b9: 9 bad requests, no folder created |
| B10 | Earlier suites | pass for those re-run: recover-sort 13/13, cargo 17/17, filehunter 17 pass 1 skipped, recoverkit 2/2. The carving benchmarks were **not re-run**: the binary and their code did not change |

Looked at in a real browser (Chromium, Playwright): a case started from the form, a picture and a hex preview, light, dark and 700 px wide. No console errors after one fix (the case-name pattern was invalid in current browsers).

## Not checked
- Any browser other than Chromium. A screen reader. Keyboard-only use beyond row selection with Enter and Space.
- A case with more than 22 rows: the table draws the first 500 matches; 100,000-row manifests are loaded whole and were not timed.
- A long-running case (minutes to hours): progress is the log tail only, there is no percentage.
- A real drive, NTFS, or root-owned devices (the app must be started with rights to read the device).
- Two cases running at once.

## Known limits
- One user, one machine. Anyone who can read the terminal or the process list of this user can get the session key.
- Closing the app while a case runs leaves that case "interrupted"; it has to be started again under a new name.
- Notes are keyed by file hash, so duplicates share one note.
- Files over 256 MB are not served; open them from the case folder.
