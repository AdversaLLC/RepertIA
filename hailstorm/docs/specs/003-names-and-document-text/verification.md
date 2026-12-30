# 003 verification: names, document text, case report

Tests: `recsort/tests/test_naming.py`. Raw output: `evidence/test_runs_2026-12-14c.txt`. recoverx binary unchanged (`25a1df9f...`).

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| N1 | Titles from each listed type | pass | 18 generated files: PDF (plain, escaped, UTF-16 hex, none), Markdown (ATX, setext, none), HTML, docx, odt, xlsx without a title, GGUF with and without a name, safetensors, Python |
| N2 | Hostile titles give safe names | pass | 14 titles: path tricks, control characters, a leading dash, 500 characters, markup, a right-to-left override |
| N3 | Bounded, quiet on damage | pass | title beyond both 1 MiB windows not read; title in the tail found; oversized Office member not read; 6 damaged files and a missing file give no suggestion and no error |
| N4 | End to end; nothing renamed | pass | carved Markdown in the FAT16 image gets `Lost heading.md`; file names under sorted/ unchanged |
| N5 | App shows and finds the suggestion | pass | API test; in Chromium a search for "lost heading" returns the 1 carved file |
| N6 | Document text | pass for .docx and .pdf (generated with python-docx and reportlab, read by markitdown 0.1.7); file hash unchanged | test_n6 ran, not skipped, in this sandbox |
| N7 | Works without the reader | pass | test_n7 |
| N8 | Earlier tests | pass | 57 of 57 in recsort/tests |
| R1 (added during the build) | Printable case report built from manifest, case record and notes; hostile note text is escaped; token and case-name guards apply | pass | test_r1; viewed in Chromium |

R1 was not in the spec written before coding. It was added when the owner sent the ForensicAI repo mid-run; its criterion was written with its test, before the first run of that test.

## Not checked
- Titles in real-world PDFs with compressed object streams (stated non-goal: those give no suggestion).
- markitdown on hostile or damaged documents; .doc, .xls, .ppt, .epub, .rtf (same code path, no fixture).
- Whether markitdown makes any network request while converting a local file. Inferred not, from its purpose; not measured. It runs with a 45 s limit but not in a network sandbox.
- A large case in the report (the failed-check table is capped at 500 rows).
- GGUF names in files whose key/value block is larger than 1 MiB before `general.name`.

## Known limits
- A suggestion is a label. Two files can get the same suggestion.
- Python docstring first lines make long names; they are cut at 80 characters.
