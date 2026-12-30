# Third-party code and sources

## Code copied into Hailstorm
None. `recover-sort` is built from Hailstorm's own engines and the Python standard library.
No licence choice for Hailstorm was forced by this build, so the question was not asked.

| Source URL | Commit | Licence | What was changed |
|---|---|---|---|
| (none) | | | |

## The project owner's own files
`finder/find_py.py`, `find_files.py`, `find_docs.py`, `test_find_docs.py` were supplied by the project owner on 2026-12-14 and are included unchanged (hashes in docs/sdd-app/verification-v2.md). `recsort/collect.py` imports them.

## Libraries linked into the recoverx binary
Rust crates from crates.io, as listed in `recoverx/Cargo.lock` (clap, sha2, libc and their
dependencies). Their licences were not re-read in this run: **not checked**.

## Repos reviewed on 2026-12-13 (from the 70-link list)
Licence column: `read` = licence text or README statement fetched; `API` = GitHub's detected
licence field; `not resolved` = GitHub reports "Other" and the file was not read.
Only the README or metadata was read for each; **no source file of any repo was opened**.

| Repo | Licence | How known | What it offers | Verdict |
|---|---|---|---|---|
| sleuthkit/sleuthkit (and jonstewart fork) | mixed: IBM Public License and Common Public License for the file-system tools, GPL for some tools, MIT/BSD utilities | read (README) | file-system parsing, undelete with names on many file systems | LINK: use as an external tool, as recoverkit already does. Copying would bring CPL/GPL terms |
| jonstewart/fsrip | Apache-2.0 | read (README) | prints file-system metadata and per-file data runs as JSON through TSK | LEARN: same idea as the new `extents` column; needs TSK, so not used |
| jonstewart/bulk_extractor, be13_api (forks of simsong) | not resolved | API says Other | scans raw data for features without a file system | LINK later as an optional external tool; licence must be read first |
| jonstewart/liblightgrep | GPL-3.0 | API | multi-pattern regular-expression search over binary data | SKIP for now: would speed signature scanning, but GPL-3 would bind the whole program |
| jonstewart/libewf (fork) | LGPL-3.0 | read (COPYING) | reads E01/EWF evidence images | LINK later (dynamic link or the `ewfmount` tool). Gap: recover-sort reads raw images only |
| forensicxlab/EWF | GPL-3.0 | API | Rust EWF parser | LEARN only unless Hailstorm becomes GPL |
| jonstewart/afflib | not resolved | API says Other | AFF evidence images | SKIP: format rarely met; licence not read |
| jonstewart/hash-rs | Apache-2.0 | API | file hashing and matching in Rust | SKIP: recoverx already hashes with the sha2 crate |
| jonstewart/hasher (fork) | none detected | API | OpenSSL and ssdeep wrapper | SKIP: no licence means no permission to reuse |
| jonstewart/Sifter | Apache-2.0 | API | indexed search and clustering UI | SKIP: outside recover and sort |
| jonstewart/extractous (fork) | Apache-2.0 | API | text extraction from documents | SKIP now; candidate for the review stage |
| Rurik/PE_Carver | Apache-2.0 per README; no licence file seen | read (README) | carves Windows executables using PE headers | LEARN later: a PE size rule is a possible new carving type |
| dfxml-working-group/dfxml_schema | not resolved | API says Other | XML schema for exchanging forensic results | LEARN later: possible export format for the manifest |
| zlib-ng/zlib-ng | Zlib | API | fast inflate/deflate | SKIP: not needed until compressed RAR or ZIP repair is built |

## Not relevant to recover and sort (one line each, licence not read)
- Event-log and registry parsers: evtx, hayabusa, r-winreg, RustyReg, Rejistry (both), msuhanov/regf, winprefetch, Java_IDX_Parser. Artefact analysis, a later stage.
- Malware and datasets: Noriben, konig, BETH_Dataset_Analysis, binarypig. Triage is a separate team's job.
- Build, test and editor tooling: bazel, tupstub, scope, Catch2, Bear, vim-cppman, scons.tmbundle (both), SublimeConfig, ghostty-config, tilde-slash, boost-svn.
- Networking and web plumbing: wspipe, longpoll, easywsclient, websocketd, websocketpp, libtins, algo.
- Big-data and storage: sleuthkit-hadoop, parquet-rs, rocksdb, storehaus, zstd.
- Other: lightgrep-java, texas_pete (both), pstrip (both), picarus, pdf2htmlEX, gason, amx, llvm-fnmatch, Will_it_Python, OpenLV, housing-insights, neveragaindottech.github.io, documentation, dfrws-2013 (a paper), one-tab help page.

## Repos reviewed on 2026-12-14 (second list, 19 links)
Licence from GitHub's detected licence field unless noted. Only repository metadata or README was read; no source file was opened; nothing was copied.

| Repo | Licence | What was taken | How |
|---|---|---|---|
| microsoft/markitdown | MIT | Office and PDF files shown as text in the app | LINK: optional library, imported if installed, run in a separate process. Not bundled |
| realspqrk/autorename-pdf | MIT | the idea of naming a file from its content | LEARN: `recsort/naming.py` is our own code, standard library |
| diganto-deb/local_file_organizer | none | the same idea | LEARN only: no licence means no reuse of code |
| github/spec-kit | MIT | constitution plus numbered spec folders | LEARN: layout only; `docs/constitution.md` is our text |
| cybersecurity26/ForensicAI | MIT (README and sidebar) | the idea of a printable case report with re-verifiable hashes | LEARN: our report is built from the manifest and notes, no AI. Its log parsing, IOC lookups and AI chat need network keys and are outside recover and sort |
| google-research/harness2 | Apache-2.0 (per press coverage; repo not opened) | the habit of writing lessons down with their evidence after each round | LEARN: `docs/EXPERIENCE.md`. The framework itself was not run: no network in the sandbox, and real runs need model credentials |
| ai-forensics.github.io/toolkit | none stated | nothing | It lists interpretability tools (sparse autoencoders, CLIP maps). Nothing on file recovery or model-file forensics |
| baidu/Unlimited-OCR | MIT | nothing yet | Candidate for text inside recovered pictures; needs a model download |
| D4Vinci/Scrapling (BSD-3), CloakHQ/CloakBrowser (MIT), Panniantong/Agent-Reach (MIT) | | nothing | Web scraping and bot-detection evasion: not this project |
| promptfoo/promptfoo (MIT), sapientinc/HRM (Apache-2.0), PKU-DAIR/AutoSci (MIT), semantica-agi/semantica (MIT), forloopcodes/contextplus (MIT) | | nothing | AI evaluation, research and code-search tools |
| kunchenguid/no-mistakes (MIT) | | nothing | Guards `git push`; Hailstorm is not in a git repository here |
| codecrafters-io/build-your-own-x (none), VoltAgent/awesome-claude-design (MIT), diganto-deb/Data-Analysis (none) | | nothing | Reading lists and unrelated notebooks |

## Repos reviewed on 2026-12-14 (third list, 10 gitee links)
Only each repository's front page was read. No source file was opened; nothing was copied. Licence as the page states it.

| Repo | Licence | What was taken | How |
|---|---|---|---|
| wang-zhongli123/agent-forensics-toolkit | MIT | append-only hash-chained custody record; "a hash proves integrity, not completeness" | LEARN: `case/custody.jsonl`, our own code (spec 004) |
| mirrors/Detect-It-Easy | MIT (mirror metadata) | nothing yet | Candidate optional tool (`diec`) as a second opinion on file type and packers; needs installing, so not wired in |
| mirrors_alphaSeclab/awesome-forensics | not specified | two leads to read: RecuperaBit (NTFS reconstruction), fatcat (FAT repair) | Reading list only; their licences not yet checked |
| mirrors_gladiopeace/binary-tools | MIT (the collection) | nothing | Prebuilt, stripped, UPX-packed binaries of other projects: unverifiable provenance, wrong for an evidence tool. Confirms our choice to ship one static binary built from our source |
| mirrors_dfir-orc/dfir-orc | LGPL-2.1+ | nothing | Windows live-artefact collection; LGPL code needs the owner's licence decision first |
| person-ai/tron-harness | AGPL-3.0 | nothing | Multi-agent work platform; AGPL, and not this project |
| fs0crety/CyberScan | GPL-3.0 | nothing | Network scanner and packet decoder (Python 2); not recovery |
| MitchellSorin/Claude-Red | MIT | nothing | Offensive-security skill pack; outside recover and sort |
| zmh/ModelGate | Apache-2.0 | nothing | LLM gateway for companies; Hailstorm calls no model |
| reeyork/linux_security_forensics | not read | - | The page could not be fetched (site error) |

## Commercial tools looked at on 2026-12-14 (static inventory only; notes in the Project doc research/TRIAGE_NOTES-2026-12-14.md)
| File | What was taken | How |
|---|---|---|
| R-Studio Agent 9.5 installer (genuine, signed) | the idea of a small agent that serves a drive to the recovery station | LEARN, from its own user-facing strings and public description only. Its licence forbids reverse engineering; no code was disassembled. Our protocol, code and checks are our own (spec 006) |
| UFS Explorer RAID Recovery installer (genuine, signed) | nothing | payload not opened |
| r-studio_rportable_rec.exe (unsigned licence patcher) | nothing | triage note only; not analysed, not run |

## 2026-12-17: licence chosen, Julia core (spec 008)
Hailstorm is now licensed **AGPL-3.0-or-later** (owner's decision, 2026-12-17). `LICENSE` holds the
FSF text (SHA-256 e9df4c4e...1679c), copied from the AI File Sorter repository's own `LICENSE`.

| Source | Licence | What was taken | How |
|---|---|---|---|
| hyperfield/ai-file-sorter (zip `ai-file-sorter-main`, code 2.1.2) | AGPL-3.0; name and icon are trademarks (TRADEMARKS.md) | the LICENSE text; the idea of review-before-apply and of a desktop sorter as the front end | LEARN so far. No source file copied yet. Its name, icon and logos must not be used in Hailstorm (its TRADEMARKS.md) |
| QML.jl 0.13.2 | MIT | Qt 6 QML bridge for the Julia front end | LINK (Julia package) |
| Qt 6 (pulled in by QML.jl as Julia binary packages) | LGPL-3.0 (Qt open-source licence) | GUI toolkit | LINK, dynamic; compatible with AGPL-3.0 |
| CxxWrap.jl | MIT | dependency of QML.jl | LINK |
| JSON3.jl 1.14.4 | MIT | JSON reading | LINK |
| SHA.jl 0.7.0 | MIT (Julia standard library) | SHA-256 | LINK |
| Scryer Prolog @47f2c4e (2026-11-15) | BSD-3-Clause | ISO Prolog engine that runs `core/rules/tiers.pl` | separate process; built from source; not bundled |
| dosfstools 4.2 (mkfs.fat), mtools 4.0.43 | GPL-3.0 | ground-truth image building in tests only | external tools, not shipped |
