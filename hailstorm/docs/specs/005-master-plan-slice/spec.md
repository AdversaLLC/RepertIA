# 005: master-plan slice (carve filter, Python exports, disk budget, gap register, capability matrix)

Written 2026-12-14 before the code. Source: the owner's HAILSTORM-MASTER-PLAN.md (tickets 3, 5, 6 and Stage 1) and
backlog items b and k of the one-shot prompt. Licence slot: undecided, so no third-party code. Nothing installed.

## Acceptance criteria
| ID | Criterion |
|---|---|
| F1 | `recoverx carve --only a,b` writes only hits whose kind or extension is listed; `--skip a,b` writes all others; `--max-size N` writes no hit larger than N bytes |
| F2 | Filtering changes what is written, never what is found: the hits written with `--only X` are byte-identical to the X hits of an unfiltered run, and the count of hits withheld is printed |
| F3 | An unfiltered run gives the same report as the baseline binary on the benchmark images (no regression in size_bench, text_bench, pdf_sizes, rar_oracle, cargo test) |
| P1 | `hailstorm pyexport CASE` writes `exports/python-source.zip` and `exports/python-bytecode.zip` from the case's kept files; a source file is never in the bytecode archive or the reverse; decompiled output goes to neither (it is listed in `python-derived.csv`) |
| P2 | Each archive has a `MANIFEST.csv` member: archive name, original path, case path, SHA-256, size, and for bytecode the magic number and Python version, read from the 16-byte header without importing or unmarshalling anything |
| P3 | Python files inside kept ZIP archives are found and exported, with the container named in the manifest; members are streamed with a size cap and a count cap; a damaged archive is a row in `python-failures.csv`, not a crash |
| P4 | Archives are written to a temporary name, flushed, fsynced and renamed; after writing, every member is re-read and its CRC and SHA-256 checked against the manifest; ZIP64 is enabled |
| P5 | An unknown bytecode magic is exported and labelled `unknown`; a `.pyc` shorter than 16 bytes is a failure row |
| B1 | recover-sort and gather refuse to start (exit 2, nothing written to the output but the refusal) when the destination has less free space than the estimate plus a reserve; `--no-space-check` overrides; the estimate and free space are printed and logged |
| B2 | Gather on a source that is mounted read-write prints a warning, records it in case.json checks as `not checked`-level advice, and `--require-readonly` turns it into a refusal |
| G1 | Every recover-sort case writes `gaps.csv`: one row per thing known to be missing or weak, with the reason and the evidence column it came from (overwritten percentage, failed source check, truncated or damaged structure, header-declared size, engine rows with no output file) |
| G2 | The case report shows the gap count and links nothing as recovered that is in gaps as `not recovered` |
| M1 | `docs/CAPABILITY_MATRIX.md` lists every `hailstorm` command with its code path, its tests, and its limits, and each state uses: confirmed, partial, inconclusive, unsupported, unavailable |
| R1 | All earlier tests pass |

## Not in this slice (listed in the backlog table with reasons)
SQLite case store and resumable jobs, read scheduler, streaming carve output, truncated-head carving, new file systems,
chat and card indexing, media validation, model and LoRA completeness checks beyond what exists.
