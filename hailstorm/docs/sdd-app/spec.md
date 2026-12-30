# Hailstorm app spec

Written 2026-12-14 before any code. Reading taken of "build the best forensics app": one
local app in front of `recover-sort`, so a case can be started, watched, examined and
re-verified without the command line. Not a new engine.

## Scope
`hailstorm app` starts a local web app (Python standard library, no network access needed):
1. Cases: list cases in a folder, start a new one from a drive or image path, watch it run.
2. Examine: summary, filters by category / type / method / check result, search by name or hash.
3. Look at a file without trusting it: image preview, text preview, hex view, full manifest row.
4. Examiner notes and tags per file, kept as an append-only log with UTC times.
5. Re-verify a case and show what failed.

## Non-goals
Remote or multi-user access. Editing, moving or deleting recovered files. Timeline, registry
or memory analysis. E01 images. The older filehunter review UI and its two open gaps.

## Acceptance criteria
| ID | Criterion | Check |
|---|---|---|
| B1 | Listens on 127.0.0.1 only; every data request needs a per-run token; requests with a foreign Host header are refused | test |
| B2 | A case started through the app produces the same manifest as the command line for the same image | test compares SHA-256 sets |
| B3 | The case view returns every manifest row, the image hashes and the check table | test |
| B4 | Preview never executes or renders recovered content: text and hex are returned as data; only PNG, JPEG, GIF, BMP and WebP are shown as pictures; every file response carries `nosniff` and a restrictive Content-Security-Policy; the page builds the list with text nodes, never HTML from file names | test for headers and types; code review for the page |
| B5 | A file can be fetched only by case name and manifest row number; path tricks in either are refused | test |
| B6 | The app never changes anything under `sorted/`, `raw/` or the image: hashes of all three are equal before and after a session of previews, notes and verify | test |
| B7 | Notes are appended to `case/notes.jsonl` with a UTC time and never rewritten; the latest note per file is shown | test |
| B8 | Verify from the app reports the same result as `hailstorm verify` and names a changed file | test |
| B9 | Bad input is refused with a clear message: case name with path characters, existing case, missing source, folder as source | test |
| B10 | Earlier suites keep their results | rerun |
