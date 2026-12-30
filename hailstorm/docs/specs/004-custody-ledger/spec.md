# 004: tamper-evident custody ledger

Written 2026-12-14, before the code. Idea from agent-forensics-toolkit (MIT, gitee.com/wang-zhongli123/agent-forensics-toolkit):
an append-only, hash-chained custody record, and the statement that a hash proves integrity, not completeness.
Only its README was read. No code was opened or copied.

## Problem
`case/audit.log` and `case/notes.jsonl` are plain files. Anyone can edit or drop a line and nothing notices.
`verify` trusts `manifest.csv` as it finds it, so a row edited together with its file passes.

## What is built
`case/custody.jsonl`: one JSON object per line: `n`, `time`, `kind`, `text`, `prev`, `hash`.
`hash` = SHA-256 of `prev` + the canonical JSON of the other fields. The first `prev` is 64 zeros.
Every audit line and every examiner note adds an entry. When a run finishes, a `seal` entry records the SHA-256 of `manifest.csv`.
`audit.log` and `notes.jsonl` stay as they are.

## Acceptance criteria
| ID | Criterion |
|---|---|
| L1 | A recover-sort case and a gather case each end with a ledger whose chain checks, with a seal entry equal to the manifest's SHA-256 |
| L2 | `verify` fails (exit 1, a FAIL line naming the entry) when a ledger line is edited, removed from the middle, or reordered |
| L3 | `verify` fails when `manifest.csv` no longer matches the latest seal |
| L4 | Saving a note in the app adds a ledger entry holding the file's SHA-256, the tag and the SHA-256 of the note text; the chain still checks |
| L5 | A case made before this build (no ledger) still verifies; the result line says the ledger is not checked |
| L6 | The case report shows the ledger's entry count and head hash |
| L7 | All earlier tests still pass |

## Stated limits (not goals)
- The chain shows edits inside the ledger. It does not stop someone who rewrites the whole ledger, or cuts entries off its end, and recomputes.
  The defence is to record the head hash somewhere else (the printed report, a notebook). The report prints it for that reason.
- It proves the records were not altered. It does not prove they are complete.
