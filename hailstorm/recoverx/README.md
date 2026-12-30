# recoverx

Recovers deleted and lost files from disk images and drives. It is **read-only** on the source and never writes to the disk it recovers from. It is one ~1.4 MB static Rust binary with two dependencies (`clap`, `sha2`).

```bash
cargo build --release            # binary: target/release/recoverx

recoverx info disk.img           # partitions, file systems, lost partitions, deleted-file counts
recoverx recover disk.img -o out # everything: undelete + carve free space, no duplicates
recoverx undelete disk.img -o out [--all]       # NTFS/FAT, with names and folders
recoverx carve disk.img -o out [--free-only] [--align N]
```

On Linux the source can be a device (`sudo recoverx recover /dev/sdb -o /mnt/other/out`). On Windows use `\\.\PhysicalDrive1` as Administrator. **Always save the output to a different disk**, and if the disk is failing, image it first (e.g. with `ddrescue`) and recover from the image.

What it does:
- **NTFS:** reads the MFT directly and recovers deleted files with their original names, folder paths and every fragment, including tiny files stored inside the MFT record. If the MFT is damaged it uses $MFTMirr. Each file's clusters are checked against `$Bitmap`, so the report shows how much has been overwritten.
- **FAT12/16/32:** recovers deleted files and folders. Long names are rebuilt, and the first letter that deletion erases is recovered via the LFN checksum, or guessed from sibling names (flagged as a guess). Fragmented files are rebuilt by trying three cluster layouts and keeping the one that verifies.
- **Lost partitions:** if the partition table or boot sector is gone, file systems are found by their boot sectors and superblocks, and NTFS volumes are rebuilt from their backup boot sector.
- **Carving** works with no file system at all: GGUF, safetensors, ZIP/Office/ODF/PyTorch, 7z, SQLite, PDF, JPEG, PNG, GIF, BMP, WAV/WebP/AVI. Sizes come from each format's structure, and headers are only accepted on cluster boundaries. Carving can be limited to free space.
- **Every recovered file** gets a SHA-256, is written once, and is checked structurally (complete / truncated / damaged). All of this goes into `recovery_report.csv`.

What is missing (ext4/exFAT/APFS undelete, NTFS-compressed files, PhotoRec's ~1,000 formats, JPEG brute-force reassembly).

Tests: `cargo test` (unit tests), and `python3 bench/bench.py`. The bench builds real NTFS/FAT32 file systems, deletes files and scores every tool; it needs ntfs-3g, mtools, testdisk and the Python packages gguf, safetensors, py7zr, pillow and numpy.

## New in checkpoint 2026-12-07 (builder #3)
```
recoverx rar FILE [--json] [--rebuild OUT.rar] [--extract DIR] [--strict] [--force]
recoverx image SRC OUT.img [--map OUT.map] [--block 65536] [--retries 1] [--force]
recoverx entropy SRC [--block 65536] [--csv blocks.csv]
```
- `rar`: RAR 1.5–5 walk with CRC-gated resync over damage, data-CRC verify of stored entries, rebuild from surviving blocks, salvage of verified stored files with a Hailstorm manifest. Exit: 0 ok, 2 invalid, 3 nothing/encrypted headers, 4 output refused, 5 damage found.
- `image`: two-pass bad-sector imaging, GNU ddrescue-format map, resumable, exact free-space check. Exit 5 if bad sectors remain.
- `entropy`: Shannon entropy + chi-square (Wilson–Hilferty z) per block → zero/low/structured/dense/compressed/random-like.

Tests: `RAR_FIXTURES=<rarfile>/test/files cargo test --release -- --include-ignored`, `python3 tests/carve_text_models.py target/release/recoverx /tmp/ctm`, `python3 tests/rar_oracle.py target/release/recoverx <fixtures>`, `python3 tests/rar_damage.py target/release/recoverx <fixtures> /tmp/rardmg`, `python3 tests/rar_bench.py target/release/recoverx <fixtures> 64 4`.
See `../docs/RESEARCH_JOURNAL.md` for the evidence, formulas and measurements.

## Round 2 (2026-12-13): proven ends and declared sizes
- `structure::end_proven` separates size rules that prove the end (ZIP offsets, PNG chunk CRCs, JPEG/GIF walks with no other file starting inside, PDF xref, 7z CRCs) from rules that read a number from the header. The carver skips only proven ranges.
- Report: `verify = header-size` and a `layout` note for carved declared-size files.
- JPEG: Multi-Picture Format index (MPO, Ultra HDR) gives the size of the whole file.
- Text: extra hit at a likely file start inside a longer text run (`--no-text-inner` to disable).
- Judge: `python3 tests/size_bench.py bin/recoverx-linux-x86_64 /tmp/sb` (needs Pillow, 7z; exits 1 while any criterion in docs/sdd-round2/spec.md fails).
