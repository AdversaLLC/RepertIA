# Capability matrix (2026-12-14, build with specs 005, 006 and 007)

States: **confirmed** (a test here reproduces it), **partial** (works with a stated hole), **inconclusive** (built, not measured here),
**unsupported** (not built), **unavailable** (cannot be done: overwritten bytes, TRIM, missing keys).
"Fresh" means rerun on 2026-12-14 in `evidence/test_runs_2026-12-14e.txt`. Everything was measured in a sandbox on generated images, never on a real drive.

## Commands
| Command | Code | Tests (fresh) | State | Limits |
|---|---|---|---|---|
| `app` | recsort/app.py, app.html | test_app 9, test_collect 10, test_naming, test_ledger, test_slice005; Chromium session | confirmed | one browser tried; no screen-reader pass; large manifests not measured |
| `recover-sort` | recsort/recsort.py | test_recsort 13 on a hand-built FAT16 image | partial | NTFS, exFAT, FAT12/32, real devices, failing drives: inconclusive; not resumable after the imaging step |
| `verify` | recsort.verify | test_recsort, test_ledger 8 | confirmed | a wholesale ledger rewrite is not caught |
| `collect` (gather) | recsort/collect.py + finder/ | test_collect 10 | partial | moves folder access times on a read-write mount; total size not known before the search |
| `pyexport` | recsort/pyexport.py | test_slice005 (2) | confirmed for loose files and one level of ZIP | ZIP inside ZIP, tar, wheels with odd layouts: unsupported; bytecode version is inferred from the magic number |
| `carve` | recoverx carve.rs, structure.rs | cargo 16 pass, 17 with RAR_FIXTURES set; size_bench, text_bench, pdf_sizes, carve_text_models | partial | contiguous files only; truncated heads of ZIP, JPEG, PNG, GIF, PDF, 7z not carved; each hit is read whole into memory before writing |
| `carve --only/--skip/--max-size` | main.rs Filter | test_slice005 f1_f2 | confirmed | filters what is written, not what is scanned: no speed gain |
| `recover` (undelete + carve) | main.rs, ntfs.rs, fat.rs | via test_recsort (FAT16) | partial | NTFS undelete path has no image-based test here: inconclusive |
| `image` | cmd_image.rs | recoverkit 2 (injected bad ranges) | partial | resume map exists; never run on a faulty device: inconclusive |
| `agent`, `pull`, `new-key` | recsort/remote.py | test_remote 10, loopback only | partial | authenticated, not encrypted; never run between two machines or on a real device; bad ranges are whole 1 MiB chunks |
| `identify` | recsort/identify.py | test_slice007 (2) | confirmed for 20 content types | NTFS images in the tests are synthetic; not run on block devices; hashes each input in full |
| `recover-sort --known` | recsort.load_known | test_slice007 k | partial | whole-file hashes only: carved fragments of stock files are not caught; no hash set bundled |
| damaged file-system metadata | ntfs.rs, fat.rs, main.rs `guarded` | fs_fuzz.py: 627 images, 1,881 runs, 0 crashes | confirmed for opening and listing | synthetic NTFS; per-file extraction on a hostile volume is not guarded |
| `rar` | cmd_rar.rs, rar/ | rar_oracle 51 of 51 | confirmed for structure and stored entries | compressed-entry extraction: unsupported |
| `entropy`, `info` | cmd_entropy.rs, part.rs | cargo unit tests | inconclusive | no benchmark |
| `find`, `review`, `snapshot`, `compare` | filehunter/ | filehunter 17 pass, 1 skipped | partial | review UI gaps 1 and 2 open |
| `pipeline` | recoverkit/recover_verify.py | recoverkit 2 | inconclusive | needs ddrescue, sleuthkit, hashdeep; not installed here |

## Sources
| Source | State |
|---|---|
| Raw image file, FAT16 | confirmed |
| NTFS (MFT, run lists) | inconclusive: code exists, no NTFS image could be built in the sandbox |
| FAT12, FAT32, exFAT | inconclusive / exFAT unsupported |
| ext, XFS, Btrfs, APFS, HFS+, ZFS, ReFS | unsupported (carving still works on the raw bytes) |
| E01, AFF4, QCOW2, VHD, VMDK, split images | unsupported |
| RAID, LVM, Storage Spaces | unsupported |
| Encrypted volumes | unsupported here; decrypt read-only with a lawful key first |
| Overwritten or TRIM-erased data | unavailable |

## Content
| Content | State |
|---|---|
| GGUF, safetensors detection and declared size | partial: size is header-declared, reported as not proven; tensor-level completeness not checked |
| PyTorch ZIP, ONNX, HDF5 detection | partial: detection only; never unpickled |
| LoRA / adapter association, sharded checkpoints | unsupported |
| Python source and bytecode export | confirmed (see pyexport) |
| Repository roots | unsupported |
| Chat exports, character cards, keyword index with context | unsupported |
| Media decode validation | partial: structure walk for PNG, JPEG, GIF; no full decode |
| PDF and Office text view | confirmed for .docx and .pdf with markitdown installed; other types inconclusive |

## Reliability
| Property | State |
|---|---|
| Source unchanged by a run (hash before and after) | confirmed on image files; devices not re-hashed |
| Disk-space check before a run | confirmed for recover-sort; gather checks the reserve only (partial) |
| Atomic publish | confirmed for pyexport archives only |
| Resume after a crash | unsupported beyond imaging |
| SQLite case store, job leases, cancel, pause | unsupported |
| Shared read scheduler, per-device budgets | unsupported |
| Gap register | confirmed for recover-sort |
| Custody ledger | confirmed; external anchoring unsupported |
| Hostile-input limits | partial: caps in naming, pyexport, preview; no sandbox, no memory limit on carving |
