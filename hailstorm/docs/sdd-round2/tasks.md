# Round 2 tasks
| # | Task | Criteria | Status |
|---|---|---|---|
| T1 | size_bench.py with zero and stale images, truncated heads, swallow metric | all | done (baseline taken) |
| T2 | bench: second-parser intact check, trailing-zero rule, model fixtures, zip64 fixture | AC1 AC2 | done |
| T3 | `end_proven`, 7z CRC, zip64 locator, BMP checks | AC3 AC4 | done |
| T4 | carve loop: skip only proven ranges, overlap flags, `header-size` verify | AC3 AC4 | done |
| T5 | JPEG MPF size | AC1 AC2 | done |
| T6 | text: extra hit at strong file starts inside a run | AC5 | done |
| T7 | rebuild static binary, rerun every suite, record evidence | AC6 AC7 | done |
| T8 | package, docs, project docs | - | done |
| T9 | JPEG walk: a second start-of-image or another file's start inside scan data ends the walk (found mid-round) | AC3 | done |
| T10 | PNG end proven by chunk CRCs; GIF demoted if another file starts inside | AC3 | done |
| T11 | `--no-text-inner` switch | AC6 | done |
