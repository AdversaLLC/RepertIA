#!/usr/bin/env python3
"""hailstorm pyexport CASE: put a case's Python into two archives, source and compiled, never mixed.

  CASE/exports/python-source.zip     .py .pyw .pyi  (loose files and members of kept ZIP archives)
  CASE/exports/python-bytecode.zip   .pyc .pyo      (same two places)
  CASE/exports/python-derived.csv    decompiler output: listed, exported to neither archive
  CASE/exports/python-failures.csv   what could not be read, and why

Each archive carries MANIFEST.csv. Nothing is imported, unmarshalled or run: a bytecode file's version is read
from the first bytes of its header and reported as inferred. Members are streamed. Archives are written under a
temporary name, synced, renamed, then re-read and checked (CRC and SHA-256). Exit 0 ok, 1 a check failed, 2 refused.
"""
import argparse, csv, hashlib, io, json, os, struct, subprocess, sys, zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from recsort import ledger_add, refuse, sha256_file, utc  # noqa: E402

SOURCE_EXT, BYTE_EXT = (".py", ".pyw", ".pyi"), (".pyc", ".pyo")
MEMBER_CAP = 64 << 20          # one archive member larger than this is not read
MEMBERS_PER_ZIP = 200_000      # a ZIP listing more members than this is not walked
CHUNK = 1 << 20
FIELDS = ["archive_name", "kind", "original_path", "case_path", "container", "sha256", "size", "magic", "python_version", "version_basis", "syntax"]
SYNTAX_CAP = 2 << 20          # source larger than this is not parsed
NOTEBOOK_CAP = 32 << 20
# CPython bytecode magic numbers by release, as ranges (the number moves during each development cycle).
MAGIC_RANGES = [(3250, 3310, "3.4"), (3320, 3351, "3.5"), (3360, 3379, "3.6"), (3390, 3399, "3.7"), (3400, 3419, "3.8"),
                (3420, 3429, "3.9"), (3430, 3449, "3.10"), (3450, 3499, "3.11"), (3500, 3549, "3.12"), (3550, 3599, "3.13"),
                (3600, 3649, "3.14")]
PY2 = {62211: "2.7", 62161: "2.6", 62131: "2.5"}


def bytecode_version(head):
    """(magic, version, basis) from the first 16 bytes. No code object is read."""
    if len(head) < 16:
        return "", "", "too short to be a bytecode file (under 16 bytes)"
    magic = struct.unpack("<H", head[:2])[0]
    if head[2:4] != b"\r\n":
        return str(magic), "unknown", "bytes 2-3 are not CR LF: not a CPython bytecode header"
    if magic in PY2:
        return str(magic), PY2[magic], "inferred from the magic number"
    for lo, hi, v in MAGIC_RANGES:
        if lo <= magic <= hi:
            return str(magic), v, "inferred from the magic number range"
    return str(magic), "unknown", "magic number not in the table"


CHECKER = r'''
import ast, json, resource, sys, zipfile
resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
sys.setrecursionlimit(2000)
out = {}
with zipfile.ZipFile(sys.argv[1]) as z:
    for name in json.load(sys.stdin):
        try:
            ast.parse(z.read(name))                      # parse only: nothing is compiled to bytecode, imported or run
            out[name] = "ok"
        except SyntaxError as e:
            out[name] = "error at line %s: %s" % (e.lineno, (e.msg or "")[:80])
        except (ValueError, RecursionError, MemoryError, OverflowError) as e:
            out[name] = "not checked: " + type(e).__name__
print(json.dumps(out))
'''


def syntax_check(zip_path, rows):
    """Fill row['syntax'] for source members by parsing them with this interpreter's grammar, in a separate limited process."""
    names = []
    for r in rows:
        if r["kind"] != "source" or r["archive_name"].lower().endswith(".pyi"):
            r["syntax"] = "not checked: stub file" if r["kind"] == "source" else ""
        elif int(r["size"]) > SYNTAX_CAP:
            r["syntax"] = "not checked: over 2 MiB"
        else:
            names.append(r["archive_name"])
    verdict, why = {}, "the checker did not finish"
    if names:
        try:
            p = subprocess.run([sys.executable, "-I", "-c", CHECKER, zip_path], input=json.dumps(names), capture_output=True, text=True, timeout=300)
            verdict = json.loads(p.stdout) if p.returncode == 0 else {}
        except (subprocess.TimeoutExpired, ValueError):
            why = "the checker ran out of time"
    here = f"{sys.version_info.major}.{sys.version_info.minor}"
    for r in rows:
        if r["archive_name"] in names:
            v = verdict.get(r["archive_name"], "not checked: " + why)
            r["syntax"] = (v + f" (Python {here} grammar)") if not v.startswith("not checked") else v


def notebook_cells(data):
    """Code cells of a Jupyter notebook, as (number, source bytes). Raises ValueError if it is not a notebook."""
    nb = json.loads(data)
    if not isinstance(nb, dict) or not isinstance(nb.get("cells"), list):
        raise ValueError("no cells list")
    for i, c in enumerate(nb["cells"], 1):
        if isinstance(c, dict) and c.get("cell_type") == "code":
            src = c.get("source", "")
            src = "".join(x for x in src if isinstance(x, str)) if isinstance(src, list) else src if isinstance(src, str) else ""
            if src.strip():
                yield i, src.encode("utf-8", "replace")


def safe_arc(name):
    parts = [p for p in name.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    parts = ["".join(c if c.isprintable() and c not in ':*?"<>|' else "_" for c in p)[:200] for p in parts]
    return "/".join(parts) or "unnamed"


class Writer:
    """One output archive, written to NAME.tmp and published by rename."""

    def __init__(self, path):
        self.path, self.tmp = path, path + ".tmp"
        self.f = open(self.tmp, "wb")
        self.z = zipfile.ZipFile(self.f, "w", zipfile.ZIP_DEFLATED, allowZip64=True)
        self.rows, self.names = [], set()

    def add(self, arc, stream, row, cap=None):
        """Stream one member in. Returns False (and writes nothing lasting) if it is over the cap."""
        arc, n = safe_arc(arc), 2
        base = arc
        while arc in self.names or arc == "MANIFEST.csv":
            stem, ext = os.path.splitext(base)
            arc, n = f"{stem}~{n}{ext}", n + 1
        h, size, head = hashlib.sha256(), 0, b""
        with self.z.open(zipfile.ZipInfo(arc, date_time=(1980, 1, 1, 0, 0, 0)), "w", force_zip64=True) as w:
            while True:
                b = stream.read(CHUNK)
                if not b:
                    break
                size += len(b)
                if cap is not None and size > cap:
                    raise OverflowError(f"member is larger than the {cap >> 20} MiB limit")
                if len(head) < 16:
                    head += b[:16 - len(head)]
                h.update(b)
                w.write(b)
        self.names.add(arc)
        row = dict(row, archive_name=arc, sha256=h.hexdigest(), size=size)
        if row["kind"] == "bytecode":
            row["magic"], row["python_version"], row["version_basis"] = bytecode_version(head)
        self.rows.append(row)
        return row

    def close(self):
        buf = io.StringIO()
        w = csv.DictWriter(buf, FIELDS)
        w.writeheader()
        w.writerows({k: r.get(k, "") for k in FIELDS} for r in self.rows)
        self.z.writestr("MANIFEST.csv", buf.getvalue())
        self.z.close()
        self.f.flush()
        os.fsync(self.f.fileno())
        self.f.close()
        os.replace(self.tmp, self.path)
        d = os.open(os.path.dirname(self.path), os.O_RDONLY)
        try:
            os.fsync(d)
        finally:
            os.close(d)

    def verify(self):
        """Re-read the published archive: every member's CRC and SHA-256 against the manifest."""
        bad = []
        with zipfile.ZipFile(self.path) as z:
            names = set(z.namelist()) - {"MANIFEST.csv"}
            if names != {r["archive_name"] for r in self.rows}:
                bad.append("member list differs from the manifest")
            for r in self.rows:
                h = hashlib.sha256()
                try:
                    with z.open(r["archive_name"]) as f:      # zipfile checks the CRC as it reads to the end
                        for b in iter(lambda: f.read(CHUNK), b""):
                            h.update(b)
                except (zipfile.BadZipFile, KeyError, OSError) as e:
                    bad.append(f"{r['archive_name']}: {e}")
                    continue
                if h.hexdigest() != r["sha256"]:
                    bad.append(f"{r['archive_name']}: SHA-256 differs from the manifest")
        return bad


def kind_of(name):
    low = name.lower()
    return "source" if low.endswith(SOURCE_EXT) else "bytecode" if low.endswith(BYTE_EXT) else ""


def export(case_dir):
    case_dir = os.path.abspath(case_dir)
    man = os.path.join(case_dir, "manifest.csv")
    if not os.path.isfile(man):
        refuse(f"not a case folder (no manifest.csv): {case_dir}")
    out = os.path.join(case_dir, "exports")
    os.makedirs(out, exist_ok=True)
    for stale in ("python-source.zip.tmp", "python-bytecode.zip.tmp"):          # left by an interrupted run
        if os.path.exists(os.path.join(out, stale)):
            os.remove(os.path.join(out, stale))
    src, byt = Writer(os.path.join(out, "python-source.zip")), Writer(os.path.join(out, "python-bytecode.zip"))
    target = {"source": src, "bytecode": byt}
    derived, failures = [], []
    with open(man, newline="") as f:
        rows = [m for m in csv.DictReader(f) if m["status"] == "kept"]
    for m in rows:
        path = os.path.join(case_dir, m["sorted_path"])
        base = {"original_path": m["original_path"], "case_path": m["sorted_path"], "container": ""}
        if m["method"] == "decompile":
            derived.append((m["sorted_path"], m["sha256"], "decompiler output: generated, not an original"))
            continue
        k = kind_of(m["sorted_path"]) or kind_of(m["original_path"])
        if not k and m["type"] == "python":
            k = "source"
        if k:
            try:
                with open(path, "rb") as fh:
                    row = target[k].add(m["sorted_path"], fh, dict(base, kind=k))
                if row["sha256"] != m["sha256"]:
                    failures.append((m["sorted_path"], "", "content no longer matches the case manifest SHA-256 (exported as found)"))
                if k == "bytecode" and not row["magic"]:
                    failures.append((m["sorted_path"], "", row["version_basis"]))
            except OSError as e:
                failures.append((m["sorted_path"], "", f"cannot read: {e}"))
            continue
        if m["sorted_path"].lower().endswith(".ipynb") or m["original_path"].lower().endswith(".ipynb"):
            try:
                if os.path.getsize(path) > NOTEBOOK_CAP:
                    raise ValueError("notebook is over 32 MiB")
                with open(path, "rb") as fh:
                    cells = list(notebook_cells(fh.read()))
                for n, code in cells:
                    src.add(f"{m['sorted_path']}!/cell-{n:04d}.py", io.BytesIO(code), dict(base, kind="source", container=m["sorted_path"], original_path=f"code cell {n}"))
            except (OSError, ValueError, RecursionError) as e:
                failures.append((m["sorted_path"], "", f"notebook could not be read: {type(e).__name__}: {e}"))
            continue
        if m["type"] != "zip" and not m["sorted_path"].lower().endswith((".zip", ".whl", ".egg")):
            continue
        try:                                                                      # Python inside a kept ZIP archive
            with zipfile.ZipFile(path) as z:
                infos = z.infolist()
                if len(infos) > MEMBERS_PER_ZIP:
                    failures.append((m["sorted_path"], "", f"archive lists {len(infos)} members; over the {MEMBERS_PER_ZIP} limit, not walked"))
                    continue
                for zi in infos:
                    k = "" if zi.is_dir() else kind_of(zi.filename)
                    if not k:
                        continue
                    if zi.flag_bits & 1:
                        failures.append((m["sorted_path"], zi.filename, "member is encrypted"))
                        continue
                    if zi.file_size > MEMBER_CAP:
                        failures.append((m["sorted_path"], zi.filename, f"member declares {zi.file_size} bytes; over the {MEMBER_CAP >> 20} MiB limit"))
                        continue
                    w = target[k]
                    before = len(w.rows)
                    try:
                        with z.open(zi) as fh:
                            w.add(m["sorted_path"] + "!/" + zi.filename, fh,
                                  dict(base, kind=k, container=m["sorted_path"], original_path=zi.filename), cap=MEMBER_CAP)
                    except Exception as e:                                        # damaged member: the partial entry must not be listed
                        del w.rows[before:]
                        failures.append((m["sorted_path"], zi.filename, f"member could not be read: {type(e).__name__}: {e}"))
        except (zipfile.BadZipFile, OSError, ValueError, NotImplementedError) as e:
            failures.append((m["sorted_path"], "", f"archive could not be opened: {type(e).__name__}: {e}"))
    problems = []
    for w in (src, byt):
        # a member that failed mid-stream may have left a partial entry in the archive: drop any name not in the manifest
        w.close()
        listed = {r["archive_name"] for r in w.rows} | {"MANIFEST.csv"}
        with zipfile.ZipFile(w.path) as z:
            extra = [n for n in z.namelist() if n not in listed]
        if extra:
            tmp = w.path + ".tmp"
            with zipfile.ZipFile(w.path) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
                for zi in zin.infolist():
                    if zi.filename in listed:
                        with zin.open(zi) as a, zout.open(zipfile.ZipInfo(zi.filename, date_time=zi.date_time), "w", force_zip64=True) as b:
                            for chunk in iter(lambda: a.read(CHUNK), b""):
                                b.write(chunk)
            with open(tmp, "rb") as f:
                os.fsync(f.fileno())
            os.replace(tmp, w.path)
        if w is src and w.rows:
            syntax_check(w.path, w.rows)
            tmp = w.path + ".tmp"                                                  # rewrite once so MANIFEST.csv inside carries the syntax column
            buf = io.StringIO()
            cw = csv.DictWriter(buf, FIELDS)
            cw.writeheader()
            cw.writerows({k: r.get(k, "") for k in FIELDS} for r in w.rows)
            with zipfile.ZipFile(w.path) as zin, zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as zout:
                for zi in zin.infolist():
                    if zi.filename == "MANIFEST.csv":
                        continue
                    with zin.open(zi) as a, zout.open(zipfile.ZipInfo(zi.filename, date_time=zi.date_time), "w", force_zip64=True) as b:
                        for chunk in iter(lambda: a.read(CHUNK), b""):
                            b.write(chunk)
                zout.writestr("MANIFEST.csv", buf.getvalue())
            with open(tmp, "rb") as f:
                os.fsync(f.fileno())
            os.replace(tmp, w.path)
        problems += [f"{os.path.basename(w.path)}: {x}" for x in w.verify()]
    for name, head, data in (("python-derived.csv", ["case_path", "sha256", "why"], derived),
                             ("python-failures.csv", ["case_path", "member", "why"], failures)):
        with open(os.path.join(out, name), "w", newline="") as f:
            cw = csv.writer(f)
            cw.writerow(head)
            cw.writerows(data)
    bad_syntax = sum(1 for r in src.rows if r.get("syntax", "").startswith("error"))
    inside = sum(1 for w in (src, byt) for r in w.rows if r["container"])
    ledger_add(os.path.join(case_dir, "case"), "export",
               f"pyexport source={len(src.rows)} sha256={sha256_file(src.path)} bytecode={len(byt.rows)} sha256={sha256_file(byt.path)} "
               f"failures={len(failures)} derived={len(derived)}")
    print(f"{utc()} python source: {len(src.rows)} files -> {src.path}\npython bytecode: {len(byt.rows)} files -> {byt.path}\n"
          f"{inside} of these came from inside kept ZIP archives; {len(derived)} decompiled files listed, not exported; {len(failures)} failures (python-failures.csv)\n"
          f"syntax: {sum(1 for r in src.rows if r.get('syntax', '').startswith('ok'))} parse, {bad_syntax} do not (cut off or not Python), "
          f"{sum(1 for r in src.rows if r.get('syntax', '').startswith('not checked'))} not checked")
    for p in problems:
        print("FAIL " + p)
    print("archive check: " + ("FAIL" if problems else "pass (every member re-read; CRC and SHA-256 match the manifest)"))
    return 1 if problems else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("case")
    sys.exit(export(ap.parse_args().case))
