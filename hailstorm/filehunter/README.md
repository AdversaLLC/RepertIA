# filehunter

Finds files by **what they contain, not what they're called**, and never counts or copies the same file twice. It's built mainly for AI model files (GGUF and others), but it also handles code, documents, images, archives and media.

- **Names don't matter.** Each file is identified from its bytes. This finds:
  - Ollama blobs, which are GGUF files named `sha256-…` with no extension
  - `model.bin` files that are really safetensors
  - `.part` downloads
  - files that were renamed or lost their extension

  Wrong names are flagged as `[misnamed]`.
- **No duplicates.** Exact duplicates are found by size, then the first and last 64 KB, then a full SHA-256. Unique files are never read in full, so scanning 40 GB models stays fast. Hard links count as one file. Hashes are cached, so a re-run doesn't hash the same models again.
- **You choose the file types** from an interactive checklist, or with `--types` in scripts.
- **It never changes your files.** It only reads and reports. `--collect` copies one copy of each distinct file into a folder you choose. If that folder already holds the same bytes under any name, the file is skipped, so running it again adds nothing.
- **Python 3.8+ standard library only.** It runs on Windows, macOS and Linux.

## Quick start

```bash
python hunt.py                       # interactive: pick folders, tick types, optional collect
python hunt.py --list-types          # every detectable type

# all AI models on every drive, with duplicates report
python hunt.py --all-drives --types ai --min-size 1M

# gather one copy of every GGUF + safetensors into ~/Models, fixing bad extensions
python hunt.py ~ /mnt/data --types gguf,safetensors --collect ~/Models --fix-extensions --verify

# your list: models, python, md, txt, pdf, jpeg, doc, zip, 7z, ots
python hunt.py D:\ --types ai,py,md,txt,pdf,jpg,doc,zip,7z,ots
```

Windows: double-click `hunt.bat` (or `find-ai-models.bat`). Run it **as Administrator** to include protected folders.
Linux/macOS: `./find-ai-models.sh`. Use `sudo` to include other users' folders.

Each run writes a report folder:
- `files.csv` / `files.json`: every match with its type, size, SHA-256 and status (`unique` / `original` / `duplicate` / `hardlink`)
- `duplicates.csv`: duplicates only, each pointing to the copy that was kept. Preference goes to a copy outside the Recycle Bin/Trash, then the oldest, then the shortest path.
- `summary.txt`: counts and the space that duplicates waste

## Review recovered files (v3): sort out the mess recovery tools leave

Recovery tools hand you thousands of files named `f0012345.jpg`, many of them duplicates, icons or files you still have. The review stage reconciles them with what is on your drive now, and lets you act on them in one interactive page:

```bash
recoverx recover disk.img -o recovered            # or the output folder of PhotoRec, Recuva, etc.
python hunt.py --review recovered --against D:\ --ui
python hunt.py --ui --session filehunter-review-20261206-0800   # reopen a saved review
```

- **Compared with the drive:** every recovered file is classed as
  - *already on the drive* (identical bytes; hidden by default)
  - *changed*: an older or different version of a live file, with a line diff and **Revert** (the current file is backed up first) or **Keep both**
  - *deleted*: **Restore**, back to its original folder when the recovery tool knew it
  - *duplicate* of another recovered file (hidden)
- **Photos vs icons:** camera EXIF (make, model, exposure, date), pixel size, icon and screen sizes, colour count (with Pillow) and the source folder decide between photo, screenshot, icon, thumbnail and graphic. Every verdict lists its reasons.
- **Which project a file came from:** each file's git blob ID is looked up in the full history of every local repository. You get the exact repo, path and GitHub remote, even for a file that was deleted from the repo long ago. Files git never saw are matched by name, imports and similarity, labelled as "heuristic" with a confidence.
- **Repair** (into a new copy, never in place): trim cluster padding exactly, rebuild ZIP/DOCX/XLSX/ODF from intact entries when the central directory is gone, close truncated JPEGs, keep CRC-valid PNG chunks, fix PDF endings, copy readable SQLite rows into a fresh database.
- **Encrypted files and volumes** (BitLocker, LUKS, possible VeraCrypt, encrypted ZIP/7z/Office/PDF) are identified, with the exact read-only command to open each. Encrypted ZIPs open in place with your password. Without the key, nothing can be carved inside encrypted data, and the tool says so.
- **Everything is undoable:** actions copy and never move or delete originals. Anything overwritten is backed up first, and `actions.jsonl` records every step for **Undo**.
- **The UI** is a local page (127.0.0.1 only, random per-run token, files served by review ID only). Screenshots are in `docs/`.

## Recovery and forensics features (v2)

```bash
python hunt.py --partitions disk.img           # MBR/GPT partitions + file system of each (NTFS, ext4, APFS, ...)
python hunt.py --carve disk.img --out found    # recover files from a raw image, device or any big blob
python hunt.py --carve /dev/sdb                # list only (zero storage): offset+size of every file found
python hunt.py D:\ --types all --check all     # flag truncated / damaged / never-finished files
python hunt.py ~ --known nsrl.txt --alert watch.txt      # ignore known files, flag watched hashes
python hunt.py ~ --types all --reference ~/Models --quarantine ~/dupes   # move duplicates out, reversibly
python hunt.py --undo-quarantine ~/dupes
python hunt.py ~ --types images --similar-images --empty-folders
```

- **Carving** recovers files that have no file-system entry any more (deleted, formatted, or from a damaged disk). It looks for file headers at sector-aligned offsets and parses each format to find its true end. The supported formats are GGUF, safetensors, ZIP (including docx/xlsx/ODF/.ots/PyTorch), 7z, SQLite, PDF, JPEG, PNG, GIF, BMP, WAV/WebP/AVI. Each result is named by its location, `offset+size`, the notation libcarvpath uses. Identical recoveries are written once. The tests delete files from a real ext4 disk image and get every one back byte-for-byte.
  - **Limits:** a file stored in pieces (fragmented) can't be rebuilt from signatures alone. Data that was overwritten after the delete is gone. Stop using a drive before recovering from it, and carve an *image* of it, not the live disk.
- **Integrity** (`--check`, on for model files by default) reports:
  - GGUF/safetensors files that are shorter than their header says (`TRUNCATED: 70%`)
  - models whose last block is all zeros (space was reserved for a download that never finished)
  - zip-based files, JPEG/PNG/GIF, 7z, SQLite and PDF files that are cut short
- **Zero-filled files** are listed as their own type. **Unidentified files** get an entropy reading: 8 bits/byte means encrypted or compressed.
- **Hash sets:** `--known` / `--alert` read any list of MD5, SHA-1 or SHA-256 hashes (sha256sum output, NSRL-style CSV, plain lists). Every run also writes `hashes.sha256`, which you can check later with `sha256sum -c`.
- **Reference folders** (`--reference`) always provide the kept copy. `--quarantine` *moves* exact duplicates after re-hashing both copies, and keeps a manifest, so `--undo-quarantine` can put everything back. Nothing is ever deleted.

See STUDY.md for which tool each idea came from.

## What it recognises

| Group | Types |
|---|---|
| AI models | GGUF (architecture, name, quant type such as Q4_K_M, shard number, and **truncated-download detection**), legacy GGML/GGJT, safetensors (tensor count and dtypes), PyTorch (zip and pre-1.6 formats), pickle/joblib, ONNX, TFLite, Keras 3, HDF5/.h5, .npy/.npz |
| Code & text | Python, Jupyter, Markdown, JSON, HTML/XML/SVG, plain text (UTF-8/16, legacy 8-bit) |
| Documents | PDF, .doc/.xls/.ppt, .docx/.xlsx/.pptx, ODF .odt/.ods/**.ots**/.ott/.odp/.otp/.odg, EPUB, RTF |
| Images | JPEG, PNG, GIF, WebP, BMP, TIFF, HEIC/AVIF |
| Archives | ZIP, 7z, RAR, gzip, bzip2, xz, zstd, tar, JAR, APK |
| Audio & video | MP4/MOV, MKV/WebM, MP3, WAV, FLAC, Ogg |

To add a format, add a line to `_T` in `filehunter/signatures.py` and a check in `_detect()`.

## Limits

No tool can promise to find every file. These are the limits:

1. **Deleted files.** Normal scanning sees only files that still have a folder entry (the Recycle Bin/Trash included). For deleted files, use `--carve` on an image of the drive. It can't rebuild fragmented or overwritten files, and it doesn't read file-system records, so the original names and folders are not recovered. Tools like DMDE/R-Linux/TestDisk rebuild those from NTFS/ext4 metadata.
2. **Permissions.** Folders you can't read are counted and reported, not skipped silently. Run as Administrator or with sudo to include them.
3. **Text sub-types are a best guess.** Markdown, Python and plain text have no signature bytes. The content is scored, and the extension breaks ties. ONNX files with no `.onnx` extension are also a heuristic match.
4. **Files inside archives aren't opened.** A model zipped inside a `.7z` is reported as a 7z file.
5. **Cloud placeholders** (OneDrive/Dropbox "online-only" files on Windows) are listed but not opened, because opening them downloads them. Add `--include-cloud-placeholders` to open them anyway.
6. **Pickle-based models** (`.pt`, `.bin`, `.pkl`, `.joblib`) are detected and never loaded. Only load ones from sources you trust.

## Tests

```bash
pip install gguf safetensors onnx h5py py7zr numpy pillow   # only needed for the tests
python tests/test_filehunter.py
```

The tests build real files with the official libraries: a GGUF written by `gguf-py`, files from the `safetensors` library, an ONNX model from `onnx`, and others. They save them under wrong names or none, add duplicates and a hard link, and check that every file is identified, that duplicates are grouped correctly, and that collecting twice copies nothing new.
