# Hailstorm: run it on Debian (Linux x86_64)

Build 2026-12-13. `recoverx` is one static binary (no libraries needed). filehunter needs only Python 3.8+.

## Install
```
tar xzf hailstorm-linux-x86_64-2026-12-13.tar.gz
cd hailstorm
./hailstorm doctor
sudo apt install gddrescue sleuthkit hashdeep testdisk foremost   # optional, only for `pipeline`
```

## The app (easiest)
```
./hailstorm app --cases /big/disk/cases     # opens http://127.0.0.1:8787/?t=... in your browser
sudo ./hailstorm app --no-open --cases /big/disk/cases   # needed to read a raw device; open the printed address yourself
```
Press **New case**, then:
1. Choose the job: **Bring back deleted files** (a drive or image) or **Gather files that are still there** (a mounted drive or folder).
2. Pick the drive from the list, or Browse, or type a path.
3. For gathering, tick the kinds you want. Presets: Documents, AI work, Code, Media, Containers, Everything. 20 kinds, plus your own extensions.
4. Start. Gathering shows a progress bar.

When it finishes you get the file list with three checks per file, a preview (picture, text or hex), notes and tags, and Verify again.
Carved files have no name left, so the list shows a suggested one taken from the file's own title (`≈ Quarterly Report.pdf`); search finds it, and the file itself is never renamed.
PDF and Office files get a **Document text** tab if the `markitdown` Python package is installed (`pip install markitdown`); without it everything else still works.
Every step, command and note is also written to `case/custody.jsonl`, where each entry carries the hash of the one before it. **Verify again** fails if an entry was edited, removed or reordered, or if `manifest.csv` changed after the run. Write the head hash from the report somewhere outside the case folder: that is what defeats a wholesale rewrite.
**Case report** opens a printable page with the checks and every file you tagged or noted; use the browser's Print to save it as a PDF.
Keep the cases folder on a different drive from the one you are reading. For evidence, mount the source read-only: on a read-write mount, listing folders moves their access times.

Gathering from the command line: `./hailstorm collect /media/you/drive /big/disk/case2 --kinds "AI work"` (or `--kinds md,pdf,models`).
Your original finder window still works on its own: `python3 finder/find_docs.py`.

## Recover and sort from the command line
```
lsblk                                                       # find the drive, e.g. /dev/sdb
sudo ./hailstorm recover-sort /dev/sdb /big/disk/case1      # or give an image file instead of a device
./hailstorm verify /big/disk/case1                          # later: re-check every file against the manifest
```
A device is copied to `case1/image/source.img` first and all work is done on that copy. An image file is read in place and never written.
The output folder must be empty and on a different drive from the source.

What you get in `case1/`:
- `sorted/<Category>/<type>/...` one copy of each distinct file, placed by what its content is, not by its name
- `manifest.csv` one row per recovered item: SHA-256, where it sat on the image, three checks, and which copy a duplicate matches
- `SUMMARY.md` counts, checks (pass / fail / not checked), and the list of files not fully verified
- `case/audit.log` every command with its UTC time; `raw/` the engine's untouched output

The three checks per file: `hash_check` (file equals its recorded hash), `source_check` (file equals the bytes on the image at the recorded place), `structure` (see the `verify` note under Limits).

## Step by step, if you want control
```
sudo ./hailstorm image /dev/sdb /big/disk/case1.img    # copies it, skips bad sectors, resumable
./hailstorm info /big/disk/case1.img                   # partitions and deleted-file counts
./hailstorm recover /big/disk/case1.img /big/disk/case1-out
```
`recover` undeletes NTFS/FAT files with names, then carves free space, and skips duplicates.

## What it finds
- **By structure, exact size:** GGUF, safetensors, HDF5/Keras (.h5), ZIP family (docx/xlsx/odt/ots/PyTorch .pt), 7z, SQLite, PDF, JPEG, PNG, GIF, RIFF (wav/avi/webp), BMP.
- **Text, by content:** .py, .md, .txt, .sh, .json, .xml, .html, .c, .rs, .js. The extension is chosen from what the text looks like; anything unclear is saved as .txt.
- **Deleted NTFS/FAT files** keep their original names and extensions whatever the type.

## Sort, dedupe and review what came back
```
./hailstorm find /big/disk/case1-out --types ai,py,md,txt --report-dir report
./hailstorm review /big/disk/case1-out --against /home/me     # local web UI on 127.0.0.1
```

## Other commands
```
./hailstorm rar broken.rar --rebuild fixed.rar     # damaged RAR: rebuild from what survived
./hailstorm entropy case1.img --csv map.csv        # where is text / compressed / random-like data
./hailstorm snapshot ~/projects snap.json          # record a folder now ...
./hailstorm compare ~/projects snap.json           # ... and see what changed later
./hailstorm pipeline /dev/sdb OUT                  # full verified pipeline with manifest (needs the apt tools)
```

## Limits to know
- Carving recovers files stored in one piece. A fragmented deleted file is only recovered whole when its NTFS/FAT record survives.
- Text carving default: 8 bytes minimum (`--text-min`, `--text-lines` on `carve`). Measured on 9,017 real files: 99.5% of text files carved byte-exact, 96% given the right extension (docs/RSI_ROUND_1.md).
- Text carving stops at the first non-text byte. Two text files back to back come out as one long file; when the second one starts with something recognisable (`#!`, `/*`, `import`, `{`, ...) it is also saved on its own, marked `likely file start inside the text hit at offset N` in the report. `--no-text-inner` on `carve` turns that off. Text in an encoding other than UTF-8/ASCII is skipped.
- On a used drive, old text left in free space is carved too. Measured on a simulated used drive: 98.8% of text files byte-exact, 143 leftover fragments also saved (docs/sdd-round2/verification.md).
- `verify` column: `complete` means the file's own structure or checksums prove its end. `header-size` means the size is a number read from the header (WAV, AVI, BMP, SQLite, GGUF, safetensors, HDF5) and nothing proves the tail; the carver keeps looking inside such a range, and the `layout` column says how many other files start there.
- A file whose tail was overwritten is not carved if its type has a provable end (ZIP, JPEG, PNG, GIF, PDF, 7z).
- ONNX and pickle models have no reliable signature and are not carved (they are still recovered by undelete).
- Compressed RAR entries are listed and kept in rebuilds, not extracted.
- ext4, exFAT, APFS and btrfs: carving only, no undelete with names.
- `recover-sort` reads raw images and devices only (no E01/AFF yet). NTFS files get `source_check = not checked`. Tested on a hand-built FAT16 image only.
- Not tested on a physically failing drive; bad-sector handling is tested with simulated read errors only.

## Added 2026-12-14 (spec 005)
- `./hailstorm carve SOURCE OUT --only gguf,safetensors` writes only those kinds. `--skip text` and `--max-size BYTES` also work. The scan is the same; only what is written changes.
- `./hailstorm pyexport CASE` writes `CASE/exports/python-source.zip` and `python-bytecode.zip`, never mixed, each with a MANIFEST.csv. Python inside kept ZIP archives is included. Decompiled files are listed in `python-derived.csv`, failures in `python-failures.csv`.
- recover-sort refuses to start if the destination cannot hold the worst case plus 1 GiB. `--no-space-check` overrides.
- `./hailstorm collect ... --require-readonly` refuses a read-write source.
- Every recover-sort case writes `gaps.csv`: what is missing or weak, and why. The case report shows it.
- `docs/CAPABILITY_MATRIX.md` says what is confirmed, partial, inconclusive, unsupported or unavailable.

## Copy a drive from another machine (spec 006)
On either machine, once:  `./hailstorm new-key hail.key`  then copy `hail.key` to the other machine by a channel you trust.
On the machine with the drive:  `sudo ./hailstorm agent /dev/sdb --key-file hail.key --listen 0.0.0.0:7979 --allow 192.168.1.50`
On the recovery station:  `./hailstorm pull 192.168.1.20:7979 /cases/drive.img --key-file hail.key`  then  `./hailstorm recover-sort /cases/drive.img /cases/case1`
The agent only reads. Both ends prove they hold the key; every block is checked on arrival; an interrupted pull resumes with the same command; the finished image is hashed and compared with the agent's hash.
The traffic is **not encrypted**. On a network you do not trust, leave the agent on 127.0.0.1 and reach it through SSH:  `ssh -L 7979:127.0.0.1:7979 user@machine`.

## Added 2026-12-14 (spec 007, from the field report)
- `./hailstorm identify FOLDER_OR_FILES --csv inputs.csv` says what each input really is from its bytes, what is missing (for example "MFT starts past the end"), which names disagree with the content, and which inputs are identical copies. Run it first.
- The carver no longer stops on a damaged or cut-off NTFS or FAT volume. It prints a `GAP:` line and carves the bytes as raw data.
- `./hailstorm recover-sort SOURCE OUT --known hashes.txt` sets stock files aside under `sorted/_known-system/`. The list is one SHA-256 per line, or a CSV with a SHA-256 column (an NSRL export). **No hash list is included**: bring NSRL or hash a clean install yourself. It matches whole files only.
- `pyexport` now records whether each Python file parses (a cut-off fragment shows as an error), and exports the code cells of Jupyter notebooks.
