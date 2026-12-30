# Hailstorm app v2 verification (drive picker, gather by kind)

Tests: `recsort/tests/test_collect.py`. Raw output: `evidence/test_runs_2026-12-14b.txt`.
The user's files in `finder/` are byte-identical to the uploads:
find_docs.py `472e2200...`, find_files.py `01def97e...`, find_py.py `79b5d8b8...`, test_find_docs.py `afcb1578...`.

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| C1 | Drive list | pass | test_c1, against a fake /proc/mounts and /sys/block: pseudo file systems, empty loop devices and RAM disks left out; sizes, model, partitions, read-only state reported |
| C2 | Each kind gets only its own; several kinds per case | pass | test_c2: 5 kinds at once; links not followed and listed; the archive naming rule from find_files.py still applies |
| C3 | Source untouched | **pass for files, fail for folder access times** | test_c3: file content, size, mode, modified, changed and access times equal before and after every kind. Measured separately: on a read-write mount, one gather run moved the access time of the 2 folders it listed |
| C4 | Case inside the source refused | pass | test_c4, exit 2, nothing created |
| C5 | hash_check and source_check; a changed source shows fail | pass | test_c5 |
| C6 | Typed by content | pass | test_c6: PNG named .txt reported as png and flagged |
| C7 | Verify a gathered case | pass | test_c7 |
| C8 | Progress to the end | pass | test_c8 |
| C9 | Through the app | pass | test_c9: 20 kinds and 6 presets served; gather, preview, verify; 7 bad requests refused |
| C10 | Mounted drive + recover uses its device | pass | test_c10 |
| C11 | Earlier app tests | pass | 9 of 9, plus recover-sort 13 of 13 |

Looked at in Chromium: New case screen for both jobs, the AI work preset, the folder browser, a finished gather case with a text preview, and a recovery started from the same screen. No console errors.

## C3 in plain words
Gathering does not change any file. On a drive mounted read-write, the operating system moves a
folder's "last accessed" time when the folder is listed, and the finder lists every folder. Mount the
drive read-only (or use a write blocker) and that cannot happen; the case then shows
`source is mounted read-only: pass`. On a read-write mount that line reads `not checked` and says why.
A read-only mount was not available in the sandbox, so "no change at all on a read-only mount" is inferred, not measured.

## Not checked
- `finder/test_find_docs.py` (the user's own tests): it imports `test_find_py.py`, which was not uploaded.
- Decompiling .pyc files: no decompiler is installed here, so only the copy path of the Python kind ran.
- Real removable drives in the drive list (the sandbox has virtual disks only); NTFS, exFAT or network mounts.
- A large drive: gathering reads every matching file twice more for the two checks, so it takes about three times the copy time. Not timed.
- Folders the user cannot read without root.
- Browsers other than Chromium.

## Known limits
- Gathering keeps every copy, including identical ones (they are noted "same content as ..."), because the finder is built to line versions up for comparison.
- A gathered case is a folder of copies; the finder's zip mode is still available from its own window (`python3 finder/find_docs.py`).
- The case folder must be outside the drive being read. Start with `--cases /other/drive/cases`.
