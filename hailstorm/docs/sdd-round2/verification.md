# Round 2 verification

Static binary `recoverx/bin/recoverx-linux-x86_64`, SHA-256
`9ace4ade384cc7117734e4a07cb2cfb106c03b601b14f72b8c5b1854bacd982c`.
Raw output: `evidence/test_runs_2026-12-13d.txt`. Baseline: `evidence/size_bench_baseline_2026-12-13.txt`.
Mid-round run that exposed the JPEG fault: `evidence/size_bench_midround_2026-12-13.txt`.

Benchmark: 1,567 entries per image (600 text, 300 PNG, 200 PDF, 170 ZIP-family, 125 JPEG, 99 GIF,
55 RIFF, 8 SQLite, 4 7z, 3 BMP, 2 safetensors, 1 GGUF; 43 generated, the rest real files from this
machine). 28 entries are truncated heads. 7 are deliberately broken test vectors, set aside by a
second parser and listed, not scored.

| ID | Criterion | Result | Evidence |
|---|---|---|---|
| AC1 | Intact fixtures byte-exact, zero-slack image | **pass**: 932/932 non-text, 600/600 text | size_bench zero table. 3 of these are `exact*` (1 or 9 zero bytes after the end marker) |
| AC2 | Same, stale image | **pass** for non-text: 932/932 | size_bench stale table |
| AC3 (amended) | No truth file lost under another hit; covering hits flagged | zero image **pass** (0 lost, 0 unflagged). Stale image **fail**: 6 text files lost under text hits | size_bench "lost" lines |
| AC4 | A file whose tail was overwritten is never reported with a size reaching into later truth files | **fail as written for 4 of 28 heads** (3 WAV, 1 SQLite): their size is a header field, so they are carved at that size and it reaches into later files. Each is flagged `size from header - end not proven`, verify `header-size`, and no file under them is lost. The other 24 heads are not carved. 0 declared-size hits are called `complete` | size_bench truncated-heads columns |
| AC5 | Stale text recall within 1 point of zero-slack | **fail** by 0.17 point: 100.00% vs 98.83% (593/600). Baseline was 98.67% vs 82.83% | size_bench last lines |
| AC6 | No regression in earlier suites | **pass with one changed number**: cargo 17/17, pdf_sizes 10/10, carve_text_models pass, rar_oracle 51/51, rar_damage 182 pass / 0 fail / 4 not checked, filehunter 17 pass 1 skipped, recoverkit 2/2. text_bench recall 6,875/6,906 (was 6,874), extensions 3,633/3,781. **Junk hits 9 -> 81**: 72 are the new flagged inner-start hits on a clean image | test_runs_2026-12-13d.txt |
| AC7 | Carve time within 20% | **pass**: 0.9-1.0 s vs 0.9 s on the 190 MiB benchmark | text_bench secs |

## Unmet criteria: cause and why they were not forced
- AC4: a WAV, BMP, SQLite, GGUF, safetensors or HDF5 file has nothing at its end to check, so a truncated one cannot be told from a whole one by its bytes. The tool now says so in the report and keeps scanning inside the range.
- The 7 stale-image text failures are two cases no byte-level rule can settle:
  5 plain-text files with no recognisable first bytes that sit directly after a stale text
  fragment, and 1 file that ends exactly on a sector boundary and is followed by stale text
  (it counts once as lost and once as wrong size; its content-identical twin elsewhere is exact).
  In each case the bytes are recovered, inside a longer hit. They are not byte-exact files.
- Closing the gap would need a rule that splits text on weaker evidence, which would cut real
  files in two. Not done. The criteria stay as written.

## What changed, measured
| Measure | Baseline (522148cd) | Now (9ace4ade) |
|---|---|---|
| Files lost under another hit, zero-slack image | 20 | 0 |
| Files lost under another hit, stale image | 112 | 6 |
| Text byte-exact, stale image | 497/600 | 593/600 |
| Two-image JPEG (MPO / Ultra HDR container) | cut at first image | exact |
| Carved file with header-declared size reported `complete` | yes | no (`header-size`) |
| Junk hits on the clean 190 MiB text benchmark | 9 | 81 (72 flagged inner starts; `--no-text-inner` gives 9) |

## Not checked
- zip64 archive over 4 GiB (the locator rule is tested on a patched 66,000-entry archive that Python's zipfile accepts).
- Ultra HDR photos from a phone (the rule is tested on a PIL-written MPO; same container, inferred).
- AVI, lossy edge cases of camera JPEGs, HDF5 in this benchmark (HDF5 is covered by carve_text_models).
- Multi-GB model files: the GGUF and safetensors fixtures are under 1 MiB.
- A real used drive. Assumptions A1 and A2 in the spec are still assumptions.
- NTFS/FAT undelete bench (tools not installable here; undelete code untouched this round).

## Open items found, not built
- A truncated head of a proven type (ZIP, JPEG, PNG, GIF, PDF, 7z) is not carved at all: 24 of 24 here.
  The head clusters hold recoverable entries (ZIP local files, PDF objects). A "partial" hit class would fix that.
- `image.rs` 448 lines, `structure.rs` now about 680 lines: over the one-responsibility cue; not split this round.
