# Hailstorm constitution

The rules every change is checked against. They are the project owner's standing rules,
gathered from the handoff documents into one place (layout borrowed from github/spec-kit, MIT;
the words are ours). A spec that conflicts with a rule here is wrong, not the rule.

1. **Accuracy first.** A smaller true claim beats a larger unproven one.
2. **The source is never written.** Image first; work on copies; mount read-only for evidence.
3. **Nothing is deleted.** Duplicates are listed, not removed. Recovered files are never renamed or edited; suggestions are labels.
4. **Every check says pass, fail, or not checked.** Every claim about another tool says seen, inferred, or unknown.
5. **Criteria before measurement.** Acceptance criteria are written first and are not loosened to pass. A change to one is recorded with its reason.
6. **Recovered content is hostile until shown otherwise.** It is never executed, never loaded as a model, never rendered as a web page.
7. **Built from understanding.** Other tools are studied for their method; code is reused only under its licence, with a row in THIRD_PARTY.md. No feature reverse-engineering of cracked or pirated binaries.
8. **Malware and code-similarity findings are notes for another team.**
9. **Simplest thing that fully works.** Standard library before a dependency; a dependency before a framework.
10. **Each run leaves a trail:** manifest row per file, audit log with UTC times, evidence file for every test run.

## Where specs live
`docs/specs/NNN-short-name/{spec.md, plan.md, tasks.md, verification.md}`. Earlier work predates this layout:
`docs/sdd-round2/` (001), `docs/sdd-recsort/` (002), `docs/sdd-app/` (app v1 and v2).
