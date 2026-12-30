# Project memory

Short, dated, factual. Newest first. Update it when a decision is made or a test result changes.

## 2026-12-29

### Decisions (owner)
- Base: RepertIA 3.0.8 (`main` at `f247496`). This fork detaches and becomes its own project. Not yet done: new
  name, detaching the fork on GitHub.
- Goal: one tool for forensic recovery and for sorting and tidying files, databases, graphs and vaults outside
  forensics; AI model files are first-class.
- Recode direction: Just.jl at the heart; Rust, Julia, Scryer Prolog, Julog, with SWI-Prolog as glue. Conversion by
  just-code-better (first project). Julia for fast prototyping.
- Method: plan first, review, nothing done until tested. Three streams of researcher, porter, supervisor.
- Research by comparison with the material already here; the web only where a better forensic algorithm may exist.
- Researchers look for the method inside each upload and how it bends to this tool, not just what the repository is.
- Function first; interface just as important.

### Done and tested
- Branch `hailstorm/esame-recuperati` (`f51e366`): examination of carved files (`src/forense_recuperati.py`,
  `src/custodian/`). Test: `tools/prova_esame_recuperati.py`, 58 checks pass.
- Real data: the five Kairos model files from the uploads (theia3, clearscope3, clearscope5, cadets3, optc; about
  2.0 GB) are all reported as `pytorch`, AI model, structure `complete`, read by header and zip directory only.
- Code graph: `tools/codegraph.py` (tree-sitter) built over RepertIA, the uploads, Just.jl and craft-anything.

### Hailstorm builds (found and tested 2026-12-29)
- 2026-12-17 build rebuilt from the bundle: 214 of 215 files match its own `MANIFEST.sha256`; missing
  `docs/EXPERIENCE.md`. The original tarball was not in the bundle.
- 2026-12-14 build tarball found intact; SHA-256 starts `56409037` as recorded (spec 007).
- Tests on the rebuilt 12-17 tree: recsort 86 passed; Julia core 28 of 28; recoverx `cargo test` 16 passed and
  1 ignored; recoverkit 2 passed (with `RECOVERX` set); filehunter 17 passed and 1 skipped (after installing
  gguf, safetensors, pyzipper, onnx, py7zr, h5py). `finder/test_find_docs.py` cannot run: it imports
  `test_find_py`, which the build does not contain.
- Real run: `hailstorm recover-sort` on a FAT16 image with two deleted files kept both (hash and source checks
  pass), `verify` found 0 problems, the image was unchanged.
- `caine_python_recovery.sh` v2.0.0 on the same kind of image: both deleted files recovered byte-identical,
  notebook valid, carving completed, image unchanged. Not tested on NTFS, ext4 or real devices.
- The engines are on top of the base in the local clone only: `hailstorm/` (the rebuilt 12-17 tree) and
  `tools/caine_python_recovery.sh`, committed on `hailstorm/dev` but NOT pushed (the push was blocked as a
  possible leak of sensitive information; the owner decides). Tests were rerun in place. RepertIA does not call
  them yet.

### Set up, not yet used
- Julia 1.12.0 in the build sandbox; Just.jl 0.1.1 installs and precompiles (needs `scryer-prolog` and `swipl` on
  the path to answer questions).
- Scryer Prolog built from source; SWI-Prolog installed. Hayabusa 4.6.1 built from the upload and starts, but
  refuses to process logs without its `rules/config` folder, which is a separate repository.
- BMad Deep Recon configured; no report written yet.

### Name (2026-12-30)
- Just-in-Time File Recovery, own repository `AdversaLLC/just-in-time-file-recovery`, not a fork. Clone-spec studies, handoff
  prompts and master plan stay out of it.

### First build slice (2026-12-30, local commit, not pushed)
- Sprint items 4, 5 and 6 done; item 2 partly (structure checks that need Pillow, zipfile, olefile or a JSON/XML parser are
  still Python only); item 3 started with one rule. Numbers and failures: the change log entry of this date.
- No supervisor has rerun this work and the owner has not seen it: by the sprint's own definition it is not "done" yet.
- Just.jl: run with `LC_ALL=C.UTF-8`; its suite stops at the first failing part, so run swi, scryer, learning, adapter one by one.
- just-code-better's code is in the proof package (`work/just-code-better`), not on GitHub.

### Not checked
- NTFS, real or failing media, bulk_extractor, RepertIA's acceptance test, the portable report.

### Facts about the material
- just-code-better (`aa63124`) holds only a README. Its first working code will be written here.
- Just.jl (`754706a`): 8 source files, 1,070 lines; runs each question on SWI-Prolog and Scryer and checks they agree.
- craft-anything (`6e11ce4`): Rust, about 346,000 lines; studies an app and has an agent rebuild it clean-room.
- Uploads unpack to 7,719 files. The two PIDSMaker zips are identical. The two Marquez copies differ in 76 files.
- The earlier Hailstorm engines were found in the knowledge bundle (four zips, 25,300 files). See below.
- `julog-beta3.tar.gz` is JULog, a Java logging library from 2002. It is not Julog.jl.
- The Just.jl proof package (2026-12-28): 122 of 122 file hashes match and the list's fingerprint matches the
  statement. `STATEMENT.txt.asc` is not in the zip, so the signature was not checked. Its `work/just-code-better`
  folder holds more than the GitHub repository (skills, tests, a package); not yet read.

### More uploads (2026-12-29, 13:16)
- `rea-main.zip`: REA (Reverse Engineer Anything), MIT, npm name `rea-agents`. Not installed.
- `trusty-memory-main.zip`: a Rust memory daemon under the Elastic License 2.0, which is not open source. Ideas only.
- `cascade-router.zip`: a 3-page paper on sending each prompt to the cheapest model that can handle it, chosen by
  a small classifier in under 5 ms. Not code.
- `recoverx.zip`, `recoverkit_1.zip` and the autoship zip are the 2026-12-07 versions already recorded; the
  12-17 tree is newer.

### Open questions for the owner
- LivinGrimoire: use the pattern only (its licence restricts earning money from its code)?
- Superdesign for the interface sends design context to superdesign.dev and needs your login. Use it, and when?
