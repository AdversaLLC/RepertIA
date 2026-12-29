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

### Set up, not yet used
- Julia 1.12.0 in the build sandbox; Just.jl 0.1.1 installs and precompiles (needs `scryer-prolog` and `swipl` on
  the path to answer questions).
- Scryer Prolog and Hayabusa 4.6.1 were building from source when this was written. SWI-Prolog: not installed.
- BMad Deep Recon configured; no report written yet.

### Not checked
- A real RepertIA case with PhotoRec; RepertIA's acceptance test.
- The examination results in the interface, the reports and the agent tools.
- Just.jl's own test suite.

### Facts about the material
- just-code-better (`aa63124`) holds only a README. Its first working code will be written here.
- Just.jl (`754706a`): 8 source files, 1,070 lines; runs each question on SWI-Prolog and Scryer and checks they agree.
- craft-anything (`6e11ce4`): Rust, about 346,000 lines; studies an app and has an agent rebuild it clean-room.
- Uploads unpack to 7,719 files. The two PIDSMaker zips are identical. The two Marquez copies differ in 76 files.
- Still missing: the earlier Hailstorm engines (recoverx, filehunter, recoverkit, recsort).

### Open questions for the owner
- New project name?
- LivinGrimoire: use the pattern only (its licence restricts earning money from its code)?
- Superdesign for the interface sends design context to superdesign.dev and needs your login. Use it, and when?
