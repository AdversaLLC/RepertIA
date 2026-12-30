#!/usr/bin/env python3
"""hailstorm recover-sort: recover deleted and lost files from a drive or image,
sort them by true type, dedupe, verify each one, and write a manifest.

    recsort.py SOURCE OUT [--force-image] [--recoverx PATH]
    recsort.py --verify OUT

The source is never written. A device is imaged first; an image file is used as is.
Python standard library only; the work is done by the bundled recoverx binary and
filehunter's content detection. Spec: docs/sdd-recsort/spec.md.

Exit codes: 0 all checks pass, 1 at least one check failed, 2 refused to run."""
import argparse, csv, datetime, fcntl, hashlib, json, os, shlex, shutil, stat, subprocess, sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "filehunter"))
from filehunter.signatures import TYPES, detect, real_ext  # noqa: E402
from filehunter import integrity  # noqa: E402
sys.path.insert(0, HERE)
import naming  # noqa: E402

DEFAULT_RX = os.path.join(HERE, "..", "recoverx", "bin", "recoverx-linux-x86_64")
COLUMNS = ["status", "sorted_path", "raw_path", "sha256", "size", "type", "category", "method", "partition",
           "original_path", "extents", "hash_check", "source_check", "structure", "duplicate_of", "notes", "suggested_name"]
STRUCTURE = {"complete": "complete", "header-size": "header-size", "truncated": "truncated", "damaged": "damaged"}


def utc():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path, chunk=4 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def sha256_extents(image, extents, chunk=4 << 20):
    """SHA-256 of the image bytes at "offset+length;offset+length". None if the text is not usable."""
    try:
        ranges = [tuple(int(x) for x in e.split("+")) for e in extents.split(";") if e]
    except ValueError:
        return None
    if not ranges or any(len(r) != 2 for r in ranges):
        return None
    h = hashlib.sha256()
    with open(image, "rb") as f:
        for off, n in ranges:
            f.seek(off)
            while n > 0:
                b = f.read(min(chunk, n))
                if not b:
                    return None  # extent runs past the end of the image
                h.update(b)
                n -= len(b)
    return h.hexdigest()


ZERO = "0" * 64


def _entry_hash(e):
    body = json.dumps({k: e[k] for k in ("n", "time", "kind", "text")}, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256((e["prev"] + body).encode()).hexdigest()


def ledger_check(case_dir):
    """Walk case/custody.jsonl. Returns (entries, head hash, problems, latest sealed manifest hash); entries is None if there is no ledger."""
    path = os.path.join(case_dir, "custody.jsonl")
    if not os.path.isfile(path):
        return None, "", [], ""
    prev, n, problems, seal = ZERO, 0, [], ""
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            try:
                e = json.loads(line)
                ok = e["n"] == n + 1 and e["prev"] == prev and e["hash"] == _entry_hash(e)
            except (ValueError, KeyError, TypeError):
                e, ok = None, False
            if not ok:
                problems.append(f"entry {lineno} does not follow from the one before it (edited, removed or reordered)")
                break
            n, prev = e["n"], e["hash"]
            if e["kind"] == "seal":
                seal = e["text"].rsplit("=", 1)[-1]
    return n, prev, problems, seal


def ledger_add(case_dir, kind, text):
    """Append one hash-chained entry to case/custody.jsonl. If the chain is already broken the entry chains from the last good one,
    so the break stays visible to ledger_check."""
    path = os.path.join(case_dir, "custody.jsonl")
    with open(path, "a+", encoding="utf-8") as f:
        fcntl.flock(f, fcntl.LOCK_EX)          # the app and a verify run can both write: one at a time
        f.seek(0)
        lines = f.read().splitlines()
        n, prev = 0, ZERO
        try:
            last = json.loads(lines[-1]) if lines else None
            if last:
                n, prev = int(last["n"]), str(last["hash"])
        except (ValueError, KeyError, TypeError):
            n = len(lines)                     # unreadable tail: keep counting, prev stays ZERO, the check will fail there
        e = {"n": n + 1, "time": utc(), "kind": kind, "text": text, "prev": prev}
        e["hash"] = _entry_hash(e)
        f.write(json.dumps(e, ensure_ascii=True) + "\n")
    return e


class Audit:
    """case/audit.log: one line per external command and per step, UTC time first. Each line also goes into the custody ledger."""

    def __init__(self, path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.path = path

    def note(self, text):
        with open(self.path, "a") as f:
            f.write(f"{utc()} note {text}\n")
        ledger_add(os.path.dirname(self.path), "note", text)

    def run(self, argv):
        start = utc()
        p = subprocess.run(argv, capture_output=True, text=True)
        line = f"cmd rc={p.returncode} end={utc()} argv={shlex.join(argv)}"
        with open(self.path, "a") as f:
            f.write(f"{start} {line}\n")
        ledger_add(os.path.dirname(self.path), "cmd", f"start={start} {line}")
        return p

    def seal(self, out):
        """Record the manifest's SHA-256 so a later edit of the manifest shows."""
        ledger_add(os.path.dirname(self.path), "seal", "manifest.csv sha256=" + sha256_file(os.path.join(out, "manifest.csv")))


def refuse(msg):
    print(f"refused: {msg}", file=sys.stderr)
    sys.exit(2)


def check_paths(source, out):
    if not os.path.exists(source):
        refuse(f"source does not exist: {source}")
    st = os.stat(source)
    if stat.S_ISDIR(st.st_mode):
        refuse("source is a folder. Give a drive (e.g. /dev/sdb) or an image file; use `hailstorm find` for folders.")
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISBLK(st.st_mode)):
        refuse("source must be an image file or a block device")
    rs, ro = os.path.realpath(source), os.path.realpath(out)
    if rs == ro:
        refuse("the output is the source")
    if os.path.exists(out) and (not os.path.isdir(out) or os.listdir(out)):
        refuse(f"output folder is not empty: {out}")
    return stat.S_ISBLK(st.st_mode)


RESERVE = 1 << 30


def source_size(path):
    """Bytes in an image file or a block device."""
    st = os.stat(path)
    if stat.S_ISBLK(st.st_mode):
        with open(path, "rb") as f:
            return f.seek(0, os.SEEK_END)
    return st.st_size


def space_check(out, need, what, skip=False, free=None):
    """Refuse before writing anything when the destination cannot hold the worst case plus a reserve."""
    probe = out
    while not os.path.isdir(probe):
        probe = os.path.dirname(probe) or "."
    free = shutil.disk_usage(probe).free if free is None else free
    line = f"space: need up to {need:,} bytes ({what}) plus a {RESERVE:,} byte reserve; {free:,} free at {probe}"
    if free < need + RESERVE and not skip:
        refuse(line + ". Not started. Choose a larger destination, or pass --no-space-check to run anyway.")
    return line + (" (check skipped by --no-space-check)" if skip and free < need + RESERVE else "")


GAP_COLUMNS = ["state", "what", "reason", "evidence", "sorted_path", "original_path", "extents", "sha256"]


def gaps_of(rows):
    """One row per thing known to be missing or weak. States: unavailable (not recovered), partial, inconclusive."""
    out = []

    def add(m, state, what, reason, evidence):
        out.append(dict(state=state, what=what, reason=reason, evidence=evidence, sorted_path=m["sorted_path"],
                        original_path=m["original_path"], extents=m["extents"], sha256=m["sha256"]))
    for m in rows:
        if m["status"] == "not recovered":
            add(m, "unavailable", "file not recovered", m["notes"] or "the engine found a record but produced no file", "manifest status")
            continue
        if m["status"] != "kept":
            continue
        if m["hash_check"] == "fail":
            add(m, "inconclusive", "file content", "the kept copy does not match the hash recorded at recovery", "hash_check")
        if m["source_check"] == "fail":
            add(m, "inconclusive", "file content", "the image bytes at the recorded extents do not equal the file", "source_check")
        if m["structure"] in ("truncated", "damaged"):
            add(m, "partial", "file content", f"structure check says {m['structure']}", "structure")
        if m["structure"] == "header-size":
            add(m, "inconclusive", "file end", "size comes from the file's own header; the end is not proven", "structure")
        for n in m["notes"].split("; "):
            if "% of its clusters are now used by other files" in n:
                add(m, "partial", "file content", n, "notes (cluster reuse)")
            elif n == "first letter unknown" or n.endswith("first letter unknown"):
                add(m, "partial", "file name", "FAT deletion overwrote the first character of the name", "notes (layout)")
            elif "other hits start inside this range" in n:
                add(m, "inconclusive", "file end", n, "notes (layout)")
    return out


def load_known(path):
    """SHA-256 values from a plain list (one per line) or a CSV with a SHA-256 column (an NSRL export, a hashdeep file)."""
    known, col = set(), None
    hexd = set("0123456789abcdef")
    with open(path, newline="", errors="replace") as f:
        for i, row in enumerate(csv.reader(f)):
            if not row or row[0].startswith(("#", "%")):
                continue
            if col is None:
                heads = [c.strip().strip('"').lower().replace("-", "").replace("_", "") for c in row]
                col = heads.index("sha256") if "sha256" in heads else next((k for k, c in enumerate(row) if len(c.strip()) == 64 and set(c.strip().lower()) <= hexd), None)
                if "sha256" in heads:
                    continue
                if col is None:
                    if i > 20:
                        break
                    continue
            if col < len(row):
                v = row[col].strip().strip('"').lower()
                if len(v) == 64 and set(v) <= hexd:
                    known.add(v)
    return known


def place(sorted_root, row, typ, taken, known=False):
    """Destination under sorted/ for one kept file: Category/type/<where it came from>/<name>."""
    t = TYPES.get(typ, TYPES["unknown"])
    folder = os.path.join(t.category.replace(" & ", "_and_").replace(" ", "_"), typ)
    if known:
        folder = os.path.join("_known-system", folder)
    raw_ext = os.path.splitext(row["output"])[1]
    if row["method"] == "carve":
        off = row["extents"].split("+")[0] or "0"
        name = f"{int(off):012d}{t.ext or raw_ext}"
        rel = os.path.join(folder, "carved", name)
    else:
        parts = [p for p in row["path"].replace("\\", "/").split("/") if p not in ("", ".", "..")]
        rel = os.path.join(folder, row["partition"] or "disk", *parts) if parts else os.path.join(folder, "unnamed")
    dest, n = os.path.join(sorted_root, rel), 2
    while dest in taken or os.path.exists(dest):
        stem, ext = os.path.splitext(os.path.join(sorted_root, rel))
        dest, n = f"{stem} ({n}){ext}", n + 1
    taken.add(dest)
    return dest


def link_or_copy(src, dest):
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    try:
        os.link(src, dest)
    except OSError:
        shutil.copy2(src, dest)


def structure_of(row, path, typ, note, size):
    """recoverx's verdict where it has one; filehunter's structure check otherwise."""
    if row["verify"] in STRUCTURE:
        return STRUCTURE[row["verify"]], ""
    status, msg = integrity.check(path, typ, note, size)
    if status == "ok":
        return "complete", ""
    if status in ("truncated", "damaged"):
        return status, msg
    return "not checkable", msg if status == "suspect" else ""


def recover_sort(source, out, rx, force_image, no_space_check=False, assume_free=None, known_file=None):
    is_dev = check_paths(source, out)
    if not os.path.isfile(rx):
        refuse(f"recoverx binary not found: {rx}")
    known = set()
    if known_file:
        if not os.path.isfile(known_file):
            refuse(f"known-file list not found: {known_file}")
        known = load_known(known_file)
        if not known:
            refuse(f"no SHA-256 values found in {known_file}")
    size = source_size(source)
    imaging = is_dev or force_image
    space = space_check(out, size * (2 if imaging else 1), "an image of the source plus recovered files" if imaging else "recovered files, at most the size of the source",
                        no_space_check, assume_free)
    print(space)
    os.makedirs(out, exist_ok=True)
    audit = Audit(os.path.join(out, "case", "audit.log"))
    audit.note(f"start recover-sort source={source} out={out}")
    audit.note(space)
    if known:
        audit.note(f"known-file list {known_file}: {len(known)} SHA-256 values, sha256 of the list {sha256_file(known_file)}")
    case = {"source": os.path.abspath(source), "started": utc(), "recoverx": rx,
            "recoverx_version": audit.run([rx, "--version"]).stdout.strip(), "checks": []}

    # 1. image first when the source is a device
    image = source
    if is_dev or force_image:
        image = os.path.join(out, "image", "source.img")
        os.makedirs(os.path.dirname(image))
        p = audit.run([rx, "image", source, image, "--map", image + ".map"])
        if p.returncode != 0:
            audit.note("imaging failed")
            print(p.stdout + p.stderr, file=sys.stderr)
            refuse("imaging failed; nothing was recovered")
        case["checks"].append(("image made before any recovery", "pass", os.path.relpath(image, out)))
        os.chmod(image, 0o444)
    case["image"] = os.path.abspath(image)
    before = os.stat(image)
    case["image_size"] = before.st_size
    case["image_sha256_before"] = sha256_file(image)
    audit.note(f"image sha256 before = {case['image_sha256_before']}")

    # 2. recover (undelete + carve); recoverx skips byte-identical duplicates itself
    raw = os.path.join(out, "raw")
    p = audit.run([rx, "recover", image, "-o", raw])
    if p.returncode != 0:
        print(p.stdout + p.stderr, file=sys.stderr)
        refuse("recoverx recover failed")
    with open(os.path.join(raw, "recovery_report.csv"), newline="") as f:
        report = list(csv.DictReader(f))

    # 3. sort by true type, 4. verify, 5. dedupe bookkeeping
    sorted_root = os.path.join(out, "sorted")
    rows, kept_by_sha, taken = [], {}, set()
    for r in report:
        r.setdefault("extents", "")
        m = {c: "" for c in COLUMNS}
        m.update(method=r["method"], partition=r["partition"], sha256=r["sha256"], size=r["size"], extents=r["extents"],
                 original_path=r["path"] if r["method"] != "carve" else "", raw_path=r["output"])
        notes = [r["layout"]] if r["layout"] else []
        if r["status"] == "recovered":
            path, size = r["output"], int(r["size"])
            typ, note = detect(path, size)
            is_known = r["sha256"] in known
            dest = place(sorted_root, r, typ, taken, is_known)
            if is_known:
                notes.append("SHA-256 is in the known-file list: a stock file, set aside under _known-system")
            link_or_copy(path, dest)
            m.update(status="kept", sorted_path=os.path.relpath(dest, out), type=typ,
                     category=TYPES.get(typ, TYPES["unknown"]).category)
            m["hash_check"] = "pass" if sha256_file(dest) == r["sha256"] else "fail"
            m["structure"], why = structure_of(r, dest, typ, note, size)
            if why:
                notes.append(why)
            exts = TYPES.get(typ, TYPES["unknown"]).exts
            named = real_ext(r["path"])
            if r["method"] != "carve" and exts and named and named not in exts:
                notes.append(f"name says {named} but the content is {typ}: placed by content")
            if r["method"] == "carve":            # a carved file has no name left: offer one from its own content (the file is not renamed)
                m["suggested_name"], basis = naming.suggest(dest, typ, os.path.splitext(dest)[1])
                if basis:
                    notes.append(f"suggested name from its {basis}")
            if r["overwritten_pct"] not in ("", "0"):
                notes.append(f"{r['overwritten_pct']}% of its clusters are now used by other files")
            kept_by_sha[r["sha256"]] = m
        elif r["status"] == "duplicate":
            k = kept_by_sha.get(r["sha256"])
            m.update(status="duplicate", duplicate_of=k["sorted_path"] if k else "", type=k["type"] if k else "",
                     category=k["category"] if k else "", hash_check=k["hash_check"] if k else "not checked",
                     structure=k["structure"] if k else "not checkable")
            notes.append("same bytes as the kept copy; not stored twice")
        else:
            m.update(status="not recovered", hash_check="not checked", structure="not checkable")
        if m["extents"] and m["sha256"]:
            got = sha256_extents(image, m["extents"])
            m["source_check"] = "pass" if got == m["sha256"] else "fail"
        else:
            m["source_check"] = "not checked"
            if m["status"] != "not recovered":
                notes.append("no source extents recorded for this method")
        m["notes"] = "; ".join(notes)
        rows.append(m)

    with open(os.path.join(out, "manifest.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, COLUMNS)
        w.writeheader()
        w.writerows(rows)
    gaps = gaps_of(rows)
    with open(os.path.join(out, "gaps.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, GAP_COLUMNS)
        w.writeheader()
        w.writerows(gaps)
    case["gaps"] = dict(Counter(g["state"] for g in gaps))

    # 6. the source must be untouched
    after = os.stat(image)
    case["image_sha256_after"] = sha256_file(image)
    same = (case["image_sha256_after"] == case["image_sha256_before"] and after.st_size == before.st_size
            and after.st_mtime_ns == before.st_mtime_ns)
    case["checks"].append(("image unchanged by the run (SHA-256, size, mtime)", "pass" if same else "fail",
                           case["image_sha256_after"]))
    if is_dev:
        case["checks"].append(("device not written", "not checked", "the device is only read; its content is not re-hashed"))
    kept = [m for m in rows if m["status"] == "kept"]
    for name, col in (("recovered file matches its recorded SHA-256", "hash_check"),
                      ("recovered bytes equal the image at the recorded extents", "source_check")):
        c = Counter(m[col] for m in kept)
        res = "fail" if c["fail"] else ("pass" if c["pass"] and not c["not checked"] else ("not checked" if not c["pass"] else "pass"))
        case["checks"].append((name, res, f"{c['pass']} pass, {c['fail']} fail, {c['not checked']} not checked"))
    case["finished"] = utc()
    with open(os.path.join(out, "case", "case.json"), "w") as f:
        json.dump(case, f, indent=1)
    write_summary(out, case, rows)
    failed = any(res == "fail" for _, res, _ in case["checks"])
    audit.note(f"finished: {len(kept)} kept, {sum(m['status'] == 'duplicate' for m in rows)} duplicates, "
               f"result={'FAIL' if failed else 'ok'}")
    audit.seal(out)
    print(f"{len(kept)} files kept in {sorted_root}\nmanifest: {os.path.join(out, 'manifest.csv')}\n"
          f"summary:  {os.path.join(out, 'SUMMARY.md')}")
    return 1 if failed else 0


def write_summary(out, case, rows):
    kept = [m for m in rows if m["status"] == "kept"]
    by_type = Counter((m["category"], m["type"]) for m in kept)
    by_method = Counter(m["method"] for m in kept)
    by_struct = Counter(m["structure"] for m in kept)
    weak = [m for m in kept if m["hash_check"] != "pass" or m["source_check"] != "pass" or m["structure"] != "complete"]
    L = ["# Recovery summary", "",
         f"- Source: `{case['source']}`",
         f"- Image worked on: `{case['image']}` ({case['image_size']:,} bytes)",
         f"- Image SHA-256 before: `{case['image_sha256_before']}`",
         f"- Image SHA-256 after:  `{case['image_sha256_after']}`",
         f"- Started {case['started']}, finished {case['finished']}, {case['recoverx_version']}", "",
         f"**{len(rows)} recovered items: {len(kept)} distinct files kept, "
         f"{sum(m['status'] == 'duplicate' for m in rows)} duplicates listed and not stored twice, "
         f"{sum(m['status'] == 'not recovered' for m in rows)} not recovered.**", "",
         "## Checks", "", "| check | result | detail |", "|---|---|---|"]
    L += [f"| {c} | {r} | {d} |" for c, r, d in case["checks"]]
    L += ["", "## Kept files by type", "", "| category | type | files |", "|---|---|---|"]
    L += [f"| {c} | {t} | {n} |" for (c, t), n in sorted(by_type.items())]
    L += ["", "## Kept files by method", "", "| method | files |", "|---|---|"]
    L += [f"| {k} | {n} |" for k, n in sorted(by_method.items())]
    L += ["", "## Structure check", "", "| result | files | meaning |", "|---|---|---|"]
    meaning = {"complete": "the file's own structure or checksums prove it is whole",
               "header-size": "size read from the file's header; nothing proves the tail",
               "truncated": "shorter than its structure says", "damaged": "structure is broken",
               "not checkable": "this type has no structure to check (plain text, unknown data)"}
    L += [f"| {k} | {n} | {meaning.get(k, '')} |" for k, n in sorted(by_struct.items())]
    L += ["", f"## Files not fully verified ({len(weak)})", ""]
    L += [f"- `{m['sorted_path']}`: hash {m['hash_check']}, source {m['source_check']}, structure {m['structure']}"
          + (f" ({m['notes']})" if m["notes"] else "") for m in weak[:200]] or ["- none"]
    if len(weak) > 200:
        L.append(f"- ... {len(weak) - 200} more: see manifest.csv")
    with open(os.path.join(out, "SUMMARY.md"), "w") as f:
        f.write("\n".join(L) + "\n")


def verify(out):
    """Re-run hash and source checks from manifest.csv and case.json alone."""
    man, casef = os.path.join(out, "manifest.csv"), os.path.join(out, "case", "case.json")
    if not (os.path.isfile(man) and os.path.isfile(casef)):
        refuse(f"not a recover-sort output folder: {out}")
    case = json.load(open(casef))
    entries, head, lproblems, seal = ledger_check(os.path.join(out, "case"))   # before this verify adds its own entries
    audit = Audit(os.path.join(out, "case", "audit.log"))
    image, bad, n = case.get("image"), [], 0
    if entries is None:
        ledger_line = "custody ledger: not checked (this case was made before the ledger existed)"
    else:
        bad += [("custody ledger", x) for x in lproblems]
        if not lproblems and not seal:
            bad.append(("custody ledger", "no seal entry: the run did not finish, or the end of the ledger was cut off"))
        elif not lproblems and seal != sha256_file(man):
            bad.append(("manifest.csv", "differs from the SHA-256 sealed in the custody ledger when the run finished"))
        ledger_line = f"custody ledger: {entries} entries, head {head}" + ("" if not any(a in ("custody ledger", "manifest.csv") for a, _ in bad) else " (FAIL)")
    audit.note("start verify")
    if case.get("mode") == "collect":          # a gathered case has no image: only the copies are re-checked
        image_ok = False
    else:
        image_ok = os.path.isfile(image) and sha256_file(image) == case["image_sha256_after"]
        if not image_ok:
            bad.append(("image", "missing or its SHA-256 differs from the one recorded at recovery"))
    with open(man, newline="") as f:
        for m in csv.DictReader(f):
            if m["status"] != "kept":
                continue
            n += 1
            p = os.path.join(out, m["sorted_path"])
            if not os.path.isfile(p):
                bad.append((m["sorted_path"], "file is missing"))
            elif sha256_file(p) != m["sha256"]:
                bad.append((m["sorted_path"], "content differs from the manifest SHA-256"))
            elif image_ok and m["source_check"] == "pass" and sha256_extents(image, m["extents"]) != m["sha256"]:
                bad.append((m["sorted_path"], "image bytes at the recorded extents no longer match"))
    stamp = utc()
    with open(os.path.join(out, "case", f"verify-{stamp.replace(':', '')}.txt"), "w") as f:
        f.write(f"{stamp} verified {n} kept files: {len(bad)} problems\n" + "".join(f"FAIL {a}: {b}\n" for a, b in bad))
    audit.note(f"verify finished: {n} files, {len(bad)} problems")
    for a, b in bad:
        print(f"FAIL {a}: {b}")
    print(ledger_line)
    print(f"{n} kept files checked, {len(bad)} problems")
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("source", nargs="?")
    ap.add_argument("out", nargs="?")
    ap.add_argument("--verify", metavar="OUT", help="re-check an earlier output folder against its manifest")
    ap.add_argument("--force-image", action="store_true", help="image the source first even if it is a file")
    ap.add_argument("--recoverx", default=DEFAULT_RX)
    ap.add_argument("--no-space-check", action="store_true", help="start even if the destination looks too small")
    ap.add_argument("--known", help="file of SHA-256 values of stock files (one per line, or a CSV with a SHA-256 column); matches go under sorted/_known-system/")
    ap.add_argument("--assume-free-bytes", type=int, help=argparse.SUPPRESS)   # tests only: pretend the destination has this much free
    a = ap.parse_args()
    if a.verify:
        sys.exit(verify(a.verify))
    if not (a.source and a.out):
        ap.error("SOURCE and OUT are required")
    sys.exit(recover_sort(a.source, a.out, os.path.abspath(a.recoverx), a.force_image, a.no_space_check, a.assume_free_bytes, a.known))


if __name__ == "__main__":
    main()
