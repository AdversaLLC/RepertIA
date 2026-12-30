# Skills checked for this run (2026-12-13)

`/find-skills` (the skills.sh search) was **not run**: it needs `npx` with network access, which is off here. Nothing was installed.

| Installed skill | Used for | Or not used, and why |
|---|---|---|
| sdd-loop | spec first, criteria before measurement, verification table | used |
| context-compact-v2 | adding the findings to the Project graph | used |
| hailstorm | | not used: it describes running the lab; this run built a new command. It should gain a line for `recover-sort` |
| hashdeep-verification | | not used: hashdeep is not installed and the program must run without it; SHA-256 is done with Python's hashlib |
| tsk-* (mmls, fls, recover, fsstat, ...) | | not used: The Sleuth Kit is not installed; recoverkit's `pipeline` command is the path that uses it |
| bulk-extractor, foremost, scalpel, magicrescue, testdisk-photorec | | not used: tools not installed; comparing their output with ours stays an open benchmark |
| ewf-tools, afflib-aff4, forensic-image-mounting | | not used: only raw images are supported so far |
| ddrescue, dc3dd, dcfldd, guymager | | not used: imaging is done by `recoverx image` |
| forensic-reporting | | not used: SUMMARY.md follows the form already agreed in the handoff |
| drive-code-crawler, gleaner, codebase-navigator | | not used: no source code of the listed repos was copied or opened |
