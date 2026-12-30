# 003: names for carved files, and document text in the app

Written 2026-12-14 before the code. Checked against docs/constitution.md.

## Why
A carved file has no name; it is called by its offset (`000000116224.pdf`). Many files carry their
own title inside. And the app can only show a PDF or Office file as hex.

## What
1. `suggested_name` in the manifest for carved files, taken from the file's own content:
   PDF document title, Markdown first heading, HTML title, Office document title (docx, xlsx, pptx, odt),
   GGUF `general.name`, safetensors metadata title, Python module docstring first line.
   The file is not renamed (rule 3). The basis is recorded.
2. In the app, a "Document text" view for PDF and Office files, produced by the markitdown library
   when it is installed. Optional: without it the app works as before.

## Acceptance criteria
| ID | Criterion | Check |
|---|---|---|
| N1 | Each listed type yields the planted title as `<title>.<ext>`; a file with no title yields nothing | unit tests on generated files |
| N2 | Suggestions are safe file names: no path separators, no control characters, no leading dot or dash, at most 80 characters before the extension, whatever the title holds | unit test with hostile titles |
| N3 | Reading for a suggestion is bounded: at most 2 MiB per file, an Office member over 1 MiB is not read, a damaged file gives no suggestion and no error | unit test with a truncated PDF, a broken zip, an oversized member |
| N4 | End to end: a carved Markdown file in the test image gets its heading as suggestion; no file under `sorted/` or `raw/` is renamed | test on the FAT16 image |
| N5 | The app shows the suggestion and search finds it | test (API returns it) + browser look |
| N6 | Document text: for a .docx and a .pdf the app returns their text; the file's hash is unchanged; the conversion runs in a separate process with a time limit; text is returned as data | test (skipped, and reported not checked, if markitdown or a generator is missing) |
| N7 | Without markitdown the app starts, previews work, and the tab is not offered | test by hiding the module |
| N8 | All earlier tests keep passing | rerun |

## Non-goals
Renaming files. OCR. Guessing a name with a language model. Titles inside compressed PDF object streams.
