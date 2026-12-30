# 007: field report, first slice (crash on damaged NTFS, input identification, known-file filter, Python checks)

Written 2026-12-14. Source: the owner's field report from real use on 44 files named .swf (all NTFS volume fragments).
The crash fix was started before this file was written, because the report gave the exact line; its criteria (C1-C4)
were fixed here before the first full run of the damaged-image test on the fixed binary.

## Acceptance criteria
| ID | Criterion |
|---|---|
| C1 | The reported case (NTFS boot sector, MFT and mirror past the end of the file) no longer ends `info`, `carve` or `recover`; a GAP line says the file tables are missing and the bytes are carved as raw data |
| C2 | Damaged-image test: NTFS-shaped, FAT16 and ext4 images cut at many offsets, with boot-sector fields and file-table bytes randomised and the MFT zeroed. No crash and no run over 60 s, for info, carve and recover |
| C3 | Each run stays under 1 GiB of memory: sizes read from damaged metadata do not decide how much is allocated |
| C4 | A planted PNG is still carved from every damaged image that still contains its bytes; the five carving benchmarks and cargo tests are unchanged |
| I1 | `hailstorm identify PATH...` names what each input is from its content, never its extension: NTFS, FAT, exFAT, ext2/3/4, MBR/GPT disk, ZIP, SWF, PDF, PNG, JPEG, GIF, 7z, RAR, gzip, SQLite, ELF, PE, text, or unknown |
| I2 | For a file-system input it reports completeness: the size the boot sector declares against the size present, and for NTFS whether the MFT and its mirror start inside the input |
| I3 | A name whose extension disagrees with the content is flagged |
| I4 | Byte-identical inputs are grouped by SHA-256; one is marked to process and the rest are listed as duplicates of it; nothing is deleted |
| I5 | Output is a table on screen and `--csv FILE`; unreadable inputs are rows, not crashes; inputs are opened read-only |
| K1 | `recover-sort --known FILE` takes a list of SHA-256 values (one per line, or a CSV with a SHA-256 column such as an NSRL export); kept files whose hash is in it are placed under `sorted/_known-system/` and marked in the manifest; all other files are unaffected |
| K2 | No hash set is bundled, and the docs say so |
| Y1 | `pyexport` records for each Python source file whether it parses (`syntax`: ok, error with line, or not checked with the reason), using `ast.parse` in a separate process with a time and memory limit; nothing is compiled to bytecode, imported or run |
| Y2 | Bytecode versions for Python 3.11, 3.12 and 3.13 are checked against real `.pyc` files made by those interpreters |
| Y3 | Code cells of Jupyter notebooks among the kept files are exported to the source archive, each named after its notebook and cell number |
| R1 | All earlier tests pass |

## Not in this slice
Header repair, truncated heads, fragmented carving, mid-line text trimming, names from EXIF/ID3, sorting by year,
triage report, SQLite case store, streaming carve output, multi-core, E01/AFF, PyInstaller archives, app buttons.
They are in the backlog with verdicts.
