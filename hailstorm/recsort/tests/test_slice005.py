"""Spec 005 (docs/specs/005-master-plan-slice/spec.md): carve filter, Python exports, disk budget, gap register."""
import csv, hashlib, importlib.util, io, os, pathlib, struct, subprocess, sys, zipfile

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RX = os.environ.get("RECOVERX") or str(ROOT / "recoverx" / "bin" / "recoverx-linux-x86_64")
RECSORT, COLLECT, PYEXPORT = (str(HERE.parent / n) for n in ("recsort.py", "collect.py", "pyexport.py"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(*argv):
    p = subprocess.run([str(a) for a in argv], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def report(d):
    with open(d / "recovery_report.csv", newline="") as f:
        return [r for r in csv.DictReader(f) if r["method"] == "carve"]


@pytest.fixture(scope="module")
def img(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("s5")
    fx = load("fx_s5", HERE / "test_recsort.py")
    image = tmp / "drive.img"
    fx.build_image(image, tmp)
    return tmp, image


# ---------- F: carve filter
def test_f1_f2_filter_changes_what_is_written_not_what_is_found(img):
    tmp, image = img
    assert run(RX, "carve", image, "-o", tmp / "all")[0] == 0
    full = report(tmp / "all")
    key = lambda r: (r["extents"], r["sha256"], r["type"])
    kinds = sorted({r["path"].split("/")[0] for r in full})
    assert len(kinds) >= 3, kinds
    pick = [k for k in kinds if k != "text"][:2]
    rc, out = run(RX, "carve", image, "-o", tmp / "only", "--only", ",".join(pick).upper())     # case-insensitive
    got = report(tmp / "only")
    want = [r for r in full if r["path"].split("/")[0] in pick]
    assert rc == 0 and sorted(map(key, got)) == sorted(map(key, want)) and len(got) > 0
    assert f"{len(full) - len(got)} hits found but not written" in out
    rc, out = run(RX, "carve", image, "-o", tmp / "skip", "--skip", ",".join(pick))
    assert sorted(map(key, report(tmp / "skip"))) == sorted(map(key, [r for r in full if r["path"].split("/")[0] not in pick]))
    sizes = sorted(int(r["size"]) for r in full)
    cap = sizes[len(sizes) // 2]
    capped = report(tmp / "cap") if run(RX, "carve", image, "-o", tmp / "cap", "--max-size", cap)[0] == 0 else None
    assert sorted(map(key, capped)) == sorted(map(key, [r for r in full if int(r["size"]) <= cap])) and len(capped) < len(full)
    ext = run(RX, "carve", image, "-o", tmp / "ext", "--only", ".md")                           # an extension works as well as a kind
    assert all(r["path"].endswith(".md") for r in report(tmp / "ext")) and len(report(tmp / "ext")) >= 1


# ---------- B: budget and read-only
def test_b1_refuses_before_writing(img, tmp_path):
    tmp, image = img
    out = tmp_path / "case"
    rc, text = run(sys.executable, RECSORT, image, out, "--recoverx", RX, "--assume-free-bytes", 1000)
    assert rc == 2 and "Not started" in text and "1,000 free" in text and not out.exists()
    rc, text = run(sys.executable, RECSORT, image, out, "--recoverx", RX, "--assume-free-bytes", 1000, "--no-space-check")
    assert rc == 0 and "check skipped by --no-space-check" in text
    assert "space: need up to" in (out / "case" / "audit.log").read_text()
    rs = load("rs_s5", RECSORT)
    assert rs.source_size(str(image)) == image.stat().st_size
    with pytest.raises(SystemExit):
        rs.space_check(str(tmp_path / "x"), 10, "t", free=rs.RESERVE + 9)
    assert "need up to 10 bytes" in rs.space_check(str(tmp_path / "x"), 10, "t", free=rs.RESERVE + 10)


def test_b1_b2_gather(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("x\n")
    rc, text = run(sys.executable, COLLECT, src, tmp_path / "o1", "--kinds", "txt", "--assume-free-bytes", 5)
    assert rc == 2 and "Not started" in text and not (tmp_path / "o1").exists()
    rc, text = run(sys.executable, COLLECT, src, tmp_path / "o2", "--kinds", "txt", "--require-readonly")
    assert rc == 2 and "--require-readonly" in text and not (tmp_path / "o2").exists()      # the sandbox disk is read-write
    rc, text = run(sys.executable, COLLECT, src, tmp_path / "o3", "--kinds", "txt")
    assert rc == 0 and "WARNING:" in text and "read-write" in text


# ---------- G: gaps
def test_g1_gap_register(img, tmp_path):
    tmp, image = img
    out = tmp_path / "case"
    assert run(sys.executable, RECSORT, image, out, "--recoverx", RX)[0] == 0
    with open(out / "gaps.csv", newline="") as f:
        gaps = list(csv.DictReader(f))
    with open(out / "manifest.csv", newline="") as f:
        rows = list(csv.DictReader(f))
    assert gaps and {g["state"] for g in gaps} <= {"unavailable", "partial", "inconclusive"}
    names = [g for g in gaps if g["what"] == "file name"]
    undeleted = [m for m in rows if m["method"] == "fat-undelete" and m["status"] == "kept"]
    assert len(names) == len(undeleted) > 0                       # every FAT undelete lost its first letter: each is a recorded gap
    declared = [m for m in rows if m["status"] == "kept" and m["structure"] == "header-size"]
    assert len([g for g in gaps if g["evidence"] == "structure" and g["what"] == "file end"]) == len(declared)
    assert all(g["reason"] and g["evidence"] for g in gaps)
    rs = load("rs_g", RECSORT)
    blank = {c: "" for c in rs.COLUMNS}
    synth = [dict(blank, status="not recovered", original_path="/a", notes="clusters reused"),
             dict(blank, status="kept", sorted_path="s/b", hash_check="pass", source_check="fail", structure="truncated",
                  notes="40% of its clusters are now used by other files"),
             dict(blank, status="kept", sorted_path="s/c", hash_check="pass", source_check="pass", structure="complete", notes=""),
             dict(blank, status="duplicate")]
    g = rs.gaps_of(synth)
    assert [(x["state"], x["evidence"]) for x in g] == [("unavailable", "manifest status"), ("inconclusive", "source_check"),
                                                        ("partial", "structure"), ("partial", "notes (cluster reuse)")]


def test_g2_report_shows_gaps(img, tmp_path):
    import threading, time
    tmp, image = img
    app = load("app_s5", HERE.parent / "app.py")
    srv, url, token = app.serve(str(tmp_path / "cases"), 0, RX)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    cl = load("app_tests_s5", HERE / "test_app.py").Client(srv.server_address[1], token)
    assert cl.json("POST", "/api/cases", {"name": "rec", "source": str(image)})[0] == 200
    for _ in range(300):
        if cl.json("GET", "/api/case?name=rec")[1]["state"] != "running":
            break
        time.sleep(0.05)
    page = cl.call("GET", "/report?name=rec")[2].decode()
    with open(tmp_path / "cases" / "rec" / "gaps.csv", newline="") as f:
        n = len(list(csv.DictReader(f)))
    srv.shutdown()
    assert f"Gaps: what is missing or weak ({n})" in page and "FAT deletion overwrote the first character" in page


# ---------- P: Python exports
def pyc(magic, body=b"\xe3" + b"\0" * 40):
    return struct.pack("<H", magic) + b"\r\n" + b"\0" * 12 + body


def make_case(d):
    """A hand-made case folder: loose source and bytecode, ZIPs holding both, a damaged ZIP, a decompiled file."""
    import importlib.util as u
    files = {
        "sorted/Code/python/a.py": b"print('a')\n",
        "sorted/Code/python/stub.pyi": b"x: int\n",
        "sorted/Code/pyc/mod.cpython-311.pyc": pyc(3495),
        "sorted/Code/pyc/this.pyc": u.MAGIC_NUMBER + b"\0" * 12 + b"\xe3" + b"\0" * 20,
        "sorted/Code/pyc/odd.pyc": pyc(4242),
        "sorted/Code/pyc/short.pyc": b"\x01\x02\x03",
        "sorted/Code/python/decompiled/mod.py": b"# decompiled\n",
        "sorted/Docs/txt/readme.txt": b"hello\n",
        "sorted/Code/python/carved/000000001000.txt": b"import os\n",          # carved Python: typed by content, no .py name
    }
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("pkg/__init__.py", "x = 1\n")
        z.writestr("pkg/__pycache__/m.cpython-312.pyc", pyc(3531))
        z.writestr("pkg/data.bin", b"\0" * 10)
        z.writestr("../../escape.py", "evil = 1\n")
    files["sorted/Archives/zip/proj.zip"] = b.getvalue()
    good = io.BytesIO()
    with zipfile.ZipFile(good, "w", zipfile.ZIP_STORED) as z:
        z.writestr("ok.py", "ok = 1\n")
        z.writestr("broken.py", "y = 2\n" * 50)
    raw = bytearray(good.getvalue())
    i = raw.find(b"y = 2\ny = 2")
    raw[i + 20] ^= 0xFF                                                         # flip one byte of a stored member: CRC fails
    files["sorted/Archives/zip/damaged.zip"] = bytes(raw)
    files["sorted/Archives/zip/notzip.zip"] = b"PK\x03\x04 truncated"
    rs = load("rs_case", RECSORT)
    rows = []
    for rel, data in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        m = {c: "" for c in rs.COLUMNS}
        typ = "zip" if rel.endswith(".zip") else "python" if "/python/" in rel else "pyc" if rel.endswith(".pyc") else "txt"
        m.update(status="kept", sorted_path=rel, sha256=hashlib.sha256(data).hexdigest(), size=str(len(data)), type=typ,
                 method="decompile" if "/decompiled/" in rel else "carve" if "/carved/" in rel else "fat-undelete",
                 original_path="" if "/carved/" in rel else "/orig/" + os.path.basename(rel))
        rows.append(m)
    with open(d / "manifest.csv", "w", newline="") as f:
        w = csv.DictWriter(f, rs.COLUMNS)
        w.writeheader()
        w.writerows(rows)
    (d / "case").mkdir()
    return files


def members(zpath):
    with zipfile.ZipFile(zpath) as z:
        assert z.testzip() is None
        man = list(csv.DictReader(io.StringIO(z.read("MANIFEST.csv").decode())))
        return {n: z.read(n) for n in z.namelist() if n != "MANIFEST.csv"}, man


def test_p_python_exports(tmp_path):
    import importlib.util as u
    d = tmp_path / "case"
    d.mkdir()
    files = make_case(d)
    before = {rel: hashlib.sha256((d / rel).read_bytes()).hexdigest() for rel in files}
    rc, out = run(sys.executable, PYEXPORT, d)
    assert rc == 0 and "archive check: pass" in out, out
    src, sman = members(d / "exports" / "python-source.zip")
    byt, bman = members(d / "exports" / "python-bytecode.zip")
    # P1: never mixed; decompiled output in neither
    assert all(n.lower().endswith((".py", ".pyi", ".txt")) for n in src) and all(n.lower().endswith(".pyc") for n in byt)
    assert not any("decompiled" in n for n in list(src) + list(byt))
    derived = (d / "exports" / "python-derived.csv").read_text()
    assert "decompiled/mod.py" in derived
    assert src["sorted/Code/python/a.py"] == b"print('a')\n" and "sorted/Code/python/carved/000000001000.txt" in src
    assert "sorted/Docs/txt/readme.txt" not in src
    # P2: manifest rows, hashes, versions read from the header only
    by = {r["archive_name"]: r for r in sman + bman}
    assert len(by) == len(src) + len(byt)
    for n, data in {**src, **byt}.items():
        assert by[n]["sha256"] == hashlib.sha256(data).hexdigest() and int(by[n]["size"]) == len(data)
    assert by["sorted/Code/pyc/mod.cpython-311.pyc"]["python_version"] == "3.11" and by["sorted/Code/pyc/mod.cpython-311.pyc"]["magic"] == "3495"
    here = f"{sys.version_info.major}.{sys.version_info.minor}"
    assert by["sorted/Code/pyc/this.pyc"]["python_version"] == here            # the table agrees with this interpreter's own magic number
    assert by["sorted/Code/pyc/this.pyc"]["magic"] == str(struct.unpack("<H", u.MAGIC_NUMBER[:2])[0])
    # P3: inside ZIPs, container named, traversal names made safe, damaged archives are rows not crashes
    inner = "sorted/Archives/zip/proj.zip!/pkg/__init__.py"
    assert src[inner] == b"x = 1\n" and by[inner]["container"] == "sorted/Archives/zip/proj.zip" and by[inner]["original_path"] == "pkg/__init__.py"
    assert by["sorted/Archives/zip/proj.zip!/pkg/__pycache__/m.cpython-312.pyc"]["python_version"] == "3.12"
    assert "sorted/Archives/zip/proj.zip!/escape.py" in src and not any(".." in n.split("/") or n.startswith("/") for n in list(src) + list(byt))
    assert not any(n.endswith("data.bin") for n in list(src) + list(byt))
    fails = (d / "exports" / "python-failures.csv").read_text()
    assert "notzip.zip" in fails and "could not be opened" in fails
    assert "damaged.zip,broken.py" in fails and "sorted/Archives/zip/damaged.zip!/ok.py" in src
    assert not any(n.endswith("broken.py") for n in src)                       # the member that failed its CRC is not presented as recovered
    # P5: unknown magic exported and labelled; too-short file is a failure row
    assert by["sorted/Code/pyc/odd.pyc"]["python_version"] == "unknown" and "short.pyc" in fails and "under 16 bytes" in fails
    # P4: published by rename, nothing temporary left, the case's own files untouched, export recorded in the ledger
    assert sorted(os.listdir(d / "exports")) == ["python-bytecode.zip", "python-derived.csv", "python-failures.csv", "python-source.zip"]
    assert before == {rel: hashlib.sha256((d / rel).read_bytes()).hexdigest() for rel in files}
    assert "pyexport source=" in (d / "case" / "custody.jsonl").read_text()
    # a leftover temporary file from an interrupted run does not block or pollute the next run
    (d / "exports" / "python-source.zip.tmp").write_bytes(b"half written")
    assert run(sys.executable, PYEXPORT, d)[0] == 0 and not (d / "exports" / "python-source.zip.tmp").exists()
    # the checker itself catches a changed archive
    px = load("px", PYEXPORT)
    w = px.Writer(str(tmp_path / "t.zip"))
    w.add("a.py", io.BytesIO(b"one\n"), {"kind": "source", "original_path": "", "case_path": "", "container": ""})
    w.close()
    assert w.verify() == []
    w.rows[0]["sha256"] = "0" * 64
    assert w.verify() and "SHA-256 differs" in w.verify()[0]
    assert run(sys.executable, PYEXPORT, tmp_path / "nope")[0] == 2


def test_p_member_cap(tmp_path, monkeypatch):
    px = load("px_cap", PYEXPORT)
    w = px.Writer(str(tmp_path / "c.zip"))
    with pytest.raises(OverflowError):
        w.add("big.py", io.BytesIO(b"x" * 5000), {"kind": "source", "original_path": "", "case_path": "", "container": ""}, cap=1000)
    assert px.bytecode_version(b"\x01")[2].startswith("too short")
    assert px.bytecode_version(struct.pack("<H", 62211) + b"\r\n" + b"\0" * 12)[1] == "2.7"
    assert px.bytecode_version(b"\xa7\x0dXX" + b"\0" * 12)[1] == "unknown"
