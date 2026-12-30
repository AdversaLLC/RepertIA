#!/usr/bin/env python3
"""hailstorm collect: gather files that are still on a mounted drive or folder, by kind.

    collect.py SOURCE_FOLDER OUT --kinds md,pdf,models [--custom log,cfg]

The finding and copying is done by the user's own find_docs.py / find_py.py (in finder/),
unchanged. This wraps them into a case with the same layout as recover-sort:
OUT/collected/..., OUT/manifest.csv, OUT/SUMMARY.md, OUT/case/{case.json,audit.log,progress.json}.
The source is only read. Spec: docs/sdd-app/spec-v2.md.

Exit codes: 0 all checks pass, 1 at least one check failed, 2 refused to run."""
import argparse, csv, json, os, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "finder"))
sys.path.insert(0, HERE)
import find_docs, find_py  # noqa: E402  (the user's files)
import recsort  # noqa: E402
from recsort import COLUMNS, Audit, refuse, sha256_file, space_check, utc  # noqa: E402
from filehunter.signatures import TYPES, detect, real_ext  # noqa: E402
from filehunter import integrity  # noqa: E402

KINDS = find_docs.KINDS
PRESETS = {
    "Documents": ["md", "txt", "pdf", "word", "excel", "powerpoint", "office", "email"],
    "AI work": ["exports", "models", "python", "md"],
    "Code": ["python", "code", "data", "db"],
    "Media": ["pictures", "video", "audio"],
    "Containers": ["archives", "images"],
    "Everything": [k for k in KINDS if k != "custom"],
}


def sha256_source(path, chunk=4 << 20):
    """Hash a file on the source the way the user's copier reads it: read-only, access time left alone where allowed."""
    import hashlib
    h = hashlib.sha256()
    with find_py.open_readonly(path) as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def write_progress(out, **state):
    p = os.path.join(out, "case", "progress.json")
    with open(p + ".tmp", "w") as f:
        json.dump(state, f)
    os.replace(p + ".tmp", p)


def check_paths(source, out):
    if not os.path.isdir(source):
        refuse(f"the place to look in is not a folder: {source}")
    rs, ro = os.path.realpath(source), os.path.realpath(out)
    if ro == rs or ro.startswith(rs.rstrip(os.sep) + os.sep):
        refuse("the case folder is inside the source. Save somewhere else, so nothing is written to the drive being read.")
    if os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out)):
        refuse(f"output folder is not empty: {out}")


def gather_kind(source, dest, kind, custom, on_event):
    """Run the user's engine for one kind. Returns (output folder, manifest rows, problems)."""
    if kind == "python":                       # find_py also decompiles .pyc/.pyo when tools are installed
        r = find_py.collect([source], dest, "copy", quiet=True)
    else:
        r = find_docs.collect(source, dest, kind, "copy", on_event, custom_exts=custom)
    with open(os.path.join(r["output"], "manifest.csv"), newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return r["output"], rows, r["problems"]


def collect_case(source, out, kinds, custom=(), require_readonly=False, no_space_check=False, assume_free=None):
    source, out = os.path.abspath(os.path.expanduser(source)), os.path.abspath(os.path.expanduser(out))
    kinds = list(dict.fromkeys(kinds))
    unknown = [k for k in kinds if k not in KINDS]
    if unknown or not kinds:
        refuse(f"unknown kind {', '.join(unknown) or '(none)'}; choose from {', '.join(KINDS)}")
    custom = list(find_py.clean_exts(custom))
    if "custom" in kinds and not custom:
        refuse("type the extensions to look for, for example: log, cfg")
    check_paths(source, out)
    mount, state = find_py.mount_info(source)
    if state != "ro":
        msg = (f"{mount or 'the source'} is mounted read-write (or its state is unknown). Reading it moves folder access times. "
               "For evidence, remount it read-only or use a write blocker.")
        if require_readonly:
            refuse(msg + " Not started (--require-readonly).")
        print("WARNING: " + msg, file=sys.stderr)
    # the total is not known before the search, so only the reserve can be checked up front
    space = space_check(out, 0, "size of the matching files is not known before the search; reserve only", no_space_check, assume_free)
    os.makedirs(os.path.join(out, "case"))
    audit = Audit(os.path.join(out, "case", "audit.log"))
    audit.note(f"start collect source={source} out={out} kinds={','.join(kinds)}" + (f" custom={','.join(custom)}" if custom else ""))
    audit.note(space)
    case = {"mode": "collect", "source": source, "started": utc(), "kinds": kinds, "custom": custom,
            "mount": mount, "mount_state": state, "checks": []}
    case["checks"].append(("source is mounted read-only", "pass" if state == "ro" else "not checked",
                           f"{mount} is read-only" if state == "ro" else
                           f"{mount or 'the source'} is mounted read-write (or its state is unknown). This run only read it; for evidence use a read-only mount or a write blocker."))
    dest = os.path.join(out, "collected")
    os.makedirs(dest)
    rows, problems, first = [], [], {}
    for n, kind in enumerate(kinds):
        label = KINDS[kind][1]

        def on_event(ev, n=n, label=label):
            if ev.get("phase") == "search":
                write_progress(out, phase="search", label=f"Looking for {label}", step=n + 1, steps=len(kinds), done=0, total=0,
                               note=f"{ev['folders']} folders looked at, {ev['found']} found")
            else:
                write_progress(out, phase="copy", label=f"Copying {label}", step=n + 1, steps=len(kinds), done=ev["bytes"], total=ev["total"],
                               note=f"{ev['files']} of {ev['of']} files")

        write_progress(out, phase="search", label=f"Looking for {label}", step=n + 1, steps=len(kinds), done=0, total=0, note="")
        folder, mrows, probs = gather_kind(source, dest, kind, custom, on_event)
        audit.note(f"kind={kind} engine={'find_py' if kind == 'python' else 'find_docs'} copied={len(mrows)} problems={len(probs)} into {os.path.relpath(folder, out)}")
        problems += [(kind, p, why) for p, why in probs]
        listed = set()
        for i, r in enumerate(mrows):
            write_progress(out, phase="check", label=f"Checking {label}", step=n + 1, steps=len(kinds), done=i, total=len(mrows), note="re-reading each copy and its source")
            path = os.path.join(folder, r["saved_as"])
            listed.add(r["saved_as"])
            m = {c: "" for c in COLUMNS}
            m.update(status="kept", sorted_path=os.path.relpath(path, out), raw_path=path, original_path=r["original_path"], method="collect", category=label)
            notes = []
            sha = r.get("sha256", "")
            if "INCOMPLETE" in (sha, r.get("kind", "")) or not sha:
                m.update(sha256="", size="", type="", hash_check="fail", source_check="not checked", structure="truncated",
                         notes="the source could not be read to the end; this copy is incomplete")
                rows.append(m)
                continue
            size = os.path.getsize(path)
            typ, note = detect(path, size)
            m.update(sha256=sha, size=str(size), type=typ, hash_check="pass" if sha256_file(path) == sha else "fail")
            try:
                m["source_check"] = "pass" if sha256_source(r["original_path"]) == sha else "fail"
                if m["source_check"] == "fail":
                    notes.append("the file on the source no longer matches the copy (changed since it was copied, or misread)")
            except OSError as e:
                m["source_check"] = "not checked"
                notes.append(f"source could not be re-read: {e.strerror or e}")
            status, why = integrity.check(path, typ, note, size)
            m["structure"] = {"ok": "complete", "truncated": "truncated", "damaged": "damaged"}.get(status, "not checkable")
            if why:
                notes.append(why)
            exts, named = TYPES.get(typ, TYPES["unknown"]).exts, real_ext(r["original_path"])
            if exts and named and named not in exts and typ not in ("unknown", "txt", "empty"):
                notes.append(f"name says {named} but the content is {typ}")
            if sha in first:
                m["duplicate_of"] = ""
                notes.append(f"same content as {first[sha]}")
            first.setdefault(sha, m["sorted_path"])
            m["notes"] = "; ".join(notes)
            rows.append(m)
        if kind == "python":                   # code the decompilers produced: derived files, not copies
            for name in sorted(os.listdir(folder)):
                if name not in listed and ".decompiled-" in name:
                    path = os.path.join(folder, name)
                    m = {c: "" for c in COLUMNS}
                    m.update(status="kept", sorted_path=os.path.relpath(path, out), raw_path=path, method="decompile", category=label, type="python",
                             size=str(os.path.getsize(path)), sha256=sha256_file(path), hash_check="pass", source_check="not checked", structure="not checkable",
                             notes="reconstructed by a decompiler from a compiled file; not an original. See decompile_log.csv beside it")
                    rows.append(m)
    with open(os.path.join(out, "manifest.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, COLUMNS)
        w.writeheader()
        w.writerows(rows)
    for name, col in (("copy matches the hash taken while copying", "hash_check"), ("source re-read and equal to the copy", "source_check")):
        c = Counter(m[col] for m in rows)
        res = "fail" if c["fail"] else ("pass" if c["pass"] and not c["not checked"] else ("not checked" if not c["pass"] else "pass"))
        case["checks"].append((name, res, f"{c['pass']} pass, {c['fail']} fail, {c['not checked']} not checked"))
    links = [x for x in problems if x[2] == find_py.LINK_SKIPPED]
    unread = [x for x in problems if x[2] != find_py.LINK_SKIPPED]
    detail = ("no problems" if not problems else
              f"{len(unread)} files or folders could not be read" + (f"; {len(links)} symbolic links were not followed" if links else "") + ": see case/problems.txt")
    case["checks"].append(("every matching file could be read", "fail" if unread else "pass", detail))
    if problems:
        with open(os.path.join(out, "case", "problems.txt"), "w") as f:
            f.writelines(f"{k}\t{p}\t{why}\n" for k, p, why in problems)
    case["finished"] = utc()
    with open(os.path.join(out, "case", "case.json"), "w") as f:
        json.dump(case, f, indent=1)
    write_summary(out, case, rows)
    write_progress(out, phase="done", label="Done", step=len(kinds), steps=len(kinds), done=1, total=1, note=f"{len(rows)} files")
    failed = any(res == "fail" for _, res, _ in case["checks"])
    audit.note(f"finished: {len(rows)} files, result={'FAIL' if failed else 'ok'}")
    audit.seal(out)
    print(f"{len(rows)} files gathered in {dest}\nmanifest: {os.path.join(out, 'manifest.csv')}")
    return 1 if failed else 0


def write_summary(out, case, rows):
    by = Counter((m["category"], m["type"]) for m in rows)
    weak = [m for m in rows if m["hash_check"] != "pass" or m["source_check"] != "pass" or m["structure"] in ("truncated", "damaged")]
    L = ["# Gathering summary", "", f"- Source folder: `{case['source']}` (mount `{case['mount']}`, {case['mount_state'] or 'state unknown'})",
         f"- Kinds: {', '.join(case['kinds'])}" + (f" (own extensions: {', '.join(case['custom'])})" if case["custom"] else ""),
         f"- Started {case['started']}, finished {case['finished']}", "", f"**{len(rows)} files gathered.** The source was only read.", "",
         "## Checks", "", "| check | result | detail |", "|---|---|---|"]
    L += [f"| {c} | {r} | {d} |" for c, r, d in case["checks"]]
    L += ["", "## Files by kind and content type", "", "| kind | content type | files |", "|---|---|---|"]
    L += [f"| {c} | {t} | {n} |" for (c, t), n in sorted(by.items())]
    L += ["", f"## Files with a failed or missing check ({len(weak)})", ""]
    L += [f"- `{m['sorted_path']}`: hash {m['hash_check']}, source {m['source_check']}, structure {m['structure']}" + (f" ({m['notes']})" if m["notes"] else "") for m in weak[:200]] or ["- none"]
    with open(os.path.join(out, "SUMMARY.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source")
    ap.add_argument("out")
    ap.add_argument("--kinds", required=True, help="commas: " + ", ".join(KINDS) + "; or a preset: " + ", ".join(PRESETS))
    ap.add_argument("--custom", default="", help="extensions for the 'custom' kind, e.g. log,cfg")
    ap.add_argument("--require-readonly", action="store_true", help="refuse to start unless the source is mounted read-only")
    ap.add_argument("--no-space-check", action="store_true", help="start even if the destination has less than the reserve free")
    ap.add_argument("--assume-free-bytes", type=int, help=argparse.SUPPRESS)
    a = ap.parse_args()
    kinds = PRESETS.get(a.kinds) or [k for k in a.kinds.replace(" ", "").split(",") if k]
    sys.exit(collect_case(a.source, a.out, kinds, [e for e in a.custom.replace(" ", ",").split(",") if e],
                          a.require_readonly, a.no_space_check, a.assume_free_bytes))


if __name__ == "__main__":
    main()
