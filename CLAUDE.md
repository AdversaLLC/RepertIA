# Working rules for this repository

Just-in-Time File Recovery (short name in the program: JustInTime), built on RepertIA 3.0.8 by silvexe
(AGPL-3.0-or-later). The name RepertIA stays with its maintainer; keep his copyright and credits.
State and decisions are in [MEMORY.md](MEMORY.md). Read it before starting.

## Rules that never bend

1. The source (image, device, recovered folder) is never written to. Work on copies; outputs go under the case folder.
2. Model files are never loaded: no `pickle.load`, no `torch.load`. Read headers and structure only.
3. Nothing is done until it is tested. Every functional change ships with a test that was actually run, and the
   change log says how it was tested and what was not tested.
4. Every check reports pass, fail or not checked. Every research claim is marked seen, inferred or unknown.
5. No data from real cases in the repository, issues, tests or screenshots.
6. Function first. The interface matters just as much and comes second, not never.

## How we build (owner's direction, 2026-12-29)

- **Just.jl is the heart.** A rule says what is true; a Prolog engine answers; any faster version is a translation
  that must agree with the rule. When they disagree, the rule wins and the disagreement is reported.
- **Each language where it fits.** Rust for byte-level engines and speed. Julia for orchestration and fast
  prototyping. Scryer Prolog and Julog for rules. SWI-Prolog as glue.
- **just-code-better** is the conversion method, and this is its first project: convert existing code to Julia and
  Just.jl, run the old and the new on the same inputs, and record every difference. A conversion with untested
  inputs is not finished.

## How we work

- Plan first: a short list of steps, each with the check that proves it.
- Smallest thing that solves the problem. No speculative features, no abstraction for one use.
- Surgical changes: touch only what the task needs; match the surrounding style.
- Three streams, each with a researcher, a porter and a supervisor. The supervisor reruns the tests and signs off
  only on what passed.
- Spend few tokens: query the code graph before opening files (`python3 tools/codegraph.py`), slice files instead
  of reading them whole, batch shell probes, cap every output.

## Conventions kept from RepertIA

- Program texts are Italian in the sources and are the keys of `src/lingua_en.json`; run
  `python3 tools/lingua_controlla.py` after adding a text.
- `CHANGELOG.md` and `CHANGELOG.en.md` both get an entry: what changed, how it was tested, what was not tested.
- `python3 tools/controlla_pubblicazione.py .` must not report new sensitive data.

## Tests that exist

- `python3 tools/prova_esame_recuperati.py` (examination of recovered files, 97 checks).
- `python3 tools/confronto_julia.py [folders]` (Python against Julia, no difference allowed) and `python3 tools/confronto_regole.py`
  (Just.jl rules against Python on both Prolog engines). Need `julia`, `swipl`, `scryer-prolog` on the path.
- Hailstorm engines, from `hailstorm/`: `(cd recsort && python3 -m pytest -q)` 86; `(cd filehunter && python3 -m pytest -q)`
  17 and 1 skipped; `(cd recoverkit && RECOVERX=../recoverx/bin/recoverx-linux-x86_64 python3 -m pytest -q)` 2;
  `(cd core && julia --project=. -e 'include("test/runtests.jl")')` 28; `(cd recoverx && cargo test)` 16.
  `sha256sum -c MANIFEST.sha256` must still say 185 OK afterwards.
- RepertIA's acceptance test (`src/forense_collaudo.py`) needs pytsk3, PhotoRec and the test images; not yet run here.

## Using other people's code

Not legal advice; the owner decides.
- Apache-2.0 and MIT sources (PIDSMaker, Orthrus, Marquez, trace-file-lineage, autoship, craft-anything): code may
  be reused with its notices kept.
- Hayabusa 4.6.1: the licence file in the upload is the Reciprocal Public License 1.5. Run it as an external tool;
  do not copy its code until the licence question is settled.
- Kairos and k-way-mergesort: no licence file found. Ideas only.
- LivinGrimoire: its licence bars earning money from it without the author's written approval. Use the pattern
  (one line adds a skill), not its code.
- academic-research-skills: Creative Commons. For writing the paper, not for code.
- REA (rea-agents): MIT; a tool to use, and its code may be reused with its notice.
- trusty-memory: Elastic License 2.0, not open source. Ideas only.
