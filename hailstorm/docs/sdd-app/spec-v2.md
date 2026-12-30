# Hailstorm app, version 2: point at a drive, choose what to get

Written 2026-12-14 before the code. Adds to docs/sdd-app/spec.md; B1-B10 still hold.

## What the user asked
"Point it at a drive", "much more choices", "easy to use", and four files of their own
(find_py.py, find_files.py, find_docs.py, test_find_docs.py) to build on.

## Scope
1. Pick the source from a list: mounted drives and raw devices found on this machine,
   a folder browser, or a typed path.
2. Two jobs on one screen:
   - **Bring back deleted files** (device or image): the existing recover-sort.
   - **Gather files that are still there** (mounted folder): the user's find_docs / find_py
     engines, with all 20 kinds, several at once, presets, and own extensions.
3. A gathered case has the same manifest, checks, previews, notes and verify as a recovered one.
4. A progress bar for gathering.
The user's four files are used unchanged, by import, from `finder/`.

## Acceptance criteria
| ID | Criterion | Check |
|---|---|---|
| C1 | The drive list shows mounted file systems (mount point, device, type, read-only or read-write, size) and raw devices (path, size, model), and leaves out pseudo file systems | test with a fake /proc/mounts and /sys/block |
| C2 | Gathering copies every file of each chosen kind, and nothing else, into the case; several kinds in one case | test against a planted folder |
| C3 | The source is only read: a content and metadata snapshot of the source folder is equal before and after gathering every kind | test |
| C4 | The case folder may not be inside the source; refused before anything is written | test |
| C5 | Each gathered file has a manifest row with `hash_check` (copy re-hashed against the hash taken while copying) and `source_check` (source re-read and compared); a file changed on the source after copying shows `fail` | test |
| C6 | Files are typed by content: a PNG named .txt gathered under Text is reported as png and flagged | test |
| C7 | `verify` works on a gathered case and names a changed copy | test |
| C8 | Progress is reported while gathering and ends at 100% | test |
| C9 | Through the app: start a gather case, see it finish, preview a file, same guards as before (token, names, no path tricks) | test |
| C10 | Choosing a mounted drive and "bring back deleted" uses the device behind it, not the folder | test |
| C11 | B1-B9 tests still pass | rerun |
