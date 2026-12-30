# Round 2 plan

## Baseline (binary 522148cd, `evidence/size_bench_baseline_2026-12-13.txt`)
| Finding | Evidence | Class |
|---|---|---|
| A header that declares its own size (WAV here) is believed without proof; when the header lies or the tail was overwritten, the hit covers later files and the carver skips them | zero image: 20 files lost, all under 5 WAV hits (two with lying headers, three truncated heads carved at full declared size) (count corrected 2026-12-13) | design fault, same class as the round-1 PDF fault |
| The same rule is used for BMP, SQLite, 7z, GGUF, safetensors, HDF5 | `structure.rs` sizers return a header field | inferred risk, largest for multi-GB model files |
| A stale text fragment directly before a text file is carved as one file | stale image: text 497/600, 95 files merged into a preceding fragment | limit of content carving |
| Two-image JPEG (MPO, also the container of Ultra HDR photos) cut at the first image | gen:jpeg-mpo-two-images 60951 -> 30322 | missing rule |
| Carved declared-size files are reported `complete` | report rows for truncated WAV heads | overclaim |
| 3 real files have zero bytes after their end marker; 3 test vectors are deliberately malformed | gif +9, jpeg +1; scipy early-eof WAVs, Go comment-truncated.zip | benchmark must classify, not the tool |

## Design
Alternatives for the declared-size fault:
| Option | Lost files | Cost | Verdict |
|---|---|---|---|
| A keep skipping the declared range | yes | none | rejected |
| B scan inside every hit | no | duplicates of files legitimately embedded in proven containers (zip stored entries) | rejected |
| C split rules into **proven end** (structure or CRC reaches the end) and **declared size**; skip only proven ranges; scan inside declared ones; flag overlaps in the report | no | duplicates only inside declared-size containers (AVI frames) | chosen |

Contracts
- `structure::end_proven(d, start, size, key) -> bool`: zip (central directory offset matches, or zip64 locator chain), png, jpeg, gif, pdf (xref-validated end), 7z (both header CRCs). Everything else is declared.
- `carve::Hit` gains `proven: bool` and `inside: Option<u64>`.
- Report: `verify` is `header-size` (not `complete`) for a carved declared-size file; `layout` says `size from header, end not proven` and how many other hits start inside.
- Text: at a cluster boundary inside a text run, a strong file-start pattern (measured: about half of real text files start with one; 0.25% of interior boundaries match) emits an extra hit from there. The long hit is kept whole. Nothing is split or dropped.
- JPEG: if an APP2 `MPF` index is present, size = end of the last indexed image, each offset checked for a JPEG start.
- 7z: reject a start header whose CRC fails.
- BMP: reserved fields zero, pixel offset inside the file, planes = 1, known bit depth.

Benchmark changes (independent of the tool)
- A fixture counts as intact only if a second parser agrees (Python `zipfile`, `wave`, `sqlite3`, PIL).
- Zero bytes after the end of a file cannot be told from slack by any carver: a carved size in `[n - trailing_zeros, n]` counts as exact and is listed.
- GGUF and safetensors fixtures added so interior junk in model files is measured.

## Spec amendment (2026-12-13, made after the baseline, flagged in the delivery)
AC3 as first written cannot hold for a file whose own header declares more bytes than it has: the 72-byte scipy WAV declares 17,708. AC3 becomes: **no truth file is lost under another hit** (every covered truth file is itself recovered byte-exact) **and every covering hit is flagged in the report**. Raw overlaps are still printed.

## Verification
size_bench (both images), then AC6/AC7 suites.
