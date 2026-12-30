# Round 2 spec: size rules under adversarial neighbours and stale data

Written 2026-12-13 before any measurement. Criteria are not to be loosened to pass.

## Objective
Round 1 found that one wrong size rule (PDF) swallowed 1,311 files. Find out whether
the other size rules in `recoverx/src/structure.rs` have the same class of fault, and
measure carving on an image that looks like a used drive (stale data in slack and in
free clusters), which round 1 did not have.

## Scope
- Size rules: zip family, sqlite, jpeg, png, gif, bmp, riff (wav, webp), 7z, pdf.
- Text carving on stale-slack images.
- A benchmark (`tests/size_bench.py`) whose ground truth is the image layout.

## Non-goals
- Fragmented files. New formats. NTFS/FAT undelete. Changing the PDF rule again
  unless a criterion fails on it.

## Acceptance criteria
| ID | Criterion | Observable check |
|---|---|---|
| AC1 | Every intact fixture of a carved type is recovered byte-exact (offset and size) on the zero-slack image | size_bench, per type exact = total; every miss listed with a cause |
| AC2 | Same on the stale image (RAM slack zero, rest of cluster and free clusters hold middle fragments of other files) | size_bench stale mode |
| AC3 | No ground-truth file is swallowed: no carved hit that starts at offset A covers the start of a truth file at B > A | size_bench "swallowed" = 0 in both modes, including the truncated-head cases |
| AC4 | A file whose tail was overwritten (head clusters only) is never reported with a size reaching into later truth files | covered by AC3; reported separately as "truncated heads" |
| AC5 | Text recall on the stale image is within 1 point of the zero-slack image; junk and fragment hits are reported, not hidden | size_bench text rows |
| AC6 | No regression: cargo tests, text_bench, pdf_sizes, carve_text_models, rar_oracle, rar_damage keep their round-1 results | rerun, compare |
| AC7 | Carve time on the round-1 190 MiB benchmark is not more than 20% slower | text_bench secs, default rule |

## Assumptions (stated, not verified on a real drive)
- A1: modern systems zero-fill from end of file to end of sector, and leave the
  remaining sectors of the cluster untouched. Inferred from general file-system
  behaviour; not checked on the user's drives.
- A2: free clusters hold cluster-aligned middles of older files. Starts of older files
  in free clusters are real files, so the benchmark places them as truth, not as junk.

## Risks
- Generated fixtures are cleaner than camera or phone files. Real files from this
  machine (jpg, zip, jar, gif, wav, png, pdf) are included to offset that.
- No real zip64 archive over 4 GiB can be built here; that path stays not checked.
