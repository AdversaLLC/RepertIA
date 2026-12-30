"""Spec 007 (docs/specs/007-field-report/spec.md): identify, known-file filter, Python syntax and notebooks, real bytecode versions."""
import csv, hashlib, importlib.util, io, json, os, pathlib, shutil, struct, subprocess, sys, zipfile

import pytest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
RX = os.environ.get("RECOVERX") or str(ROOT / "recoverx" / "bin" / "recoverx-linux-x86_64")
IDENTIFY, RECSORT, PYEXPORT = (str(HERE.parent / n) for n in ("identify.py", "recsort.py", "pyexport.py"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def run(*argv):
    p = subprocess.run([str(a) for a in argv], capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


def ntfs_boot(mft_lcn, mirr, total_sectors, spc=8):
    b = bytearray(512)
    b[0:3], b[3:11] = b"\xeb\x52\x90", b"NTFS    "
    struct.pack_into("<H", b, 11, 512)
    b[13] = spc
    struct.pack_into("<Q", b, 0x28, total_sectors)
    struct.pack_into("<Q", b, 0x30, mft_lcn)
    struct.pack_into("<Q", b, 0x38, mirr)
    b[0x40] = 0xF6
    b[510:512] = b"\x55\xaa"
    return bytes(b)


def test_i_field_scenario_44_swf_that_are_ntfs_fragments(tmp_path):
    """The owner's case: 44 files named .swf, all NTFS volume fragments, 14 of them byte-identical."""
    d = tmp_path / "in"
    d.mkdir()
    for i in range(31):                                    # 30 distinct fragments + the first of the identical group
        (d / f"f{i:02d}.swf").write_bytes(ntfs_boot(786432, 786440, 8_000_000) + os.urandom(2048) + bytes([i]))
    same = (d / "f30.swf").read_bytes()
    for i in range(31, 44):                                # 13 more copies: 14 identical in all
        (d / f"f{i:02d}.swf").write_bytes(same)
    before = {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in d.iterdir()}
    out = tmp_path / "id.csv"
    rc, text = run(sys.executable, IDENTIFY, d, "--csv", out)
    rows = list(csv.DictReader(open(out, newline="")))
    assert rc == 0 and len(rows) == 44
    assert all(r["type"] == "NTFS fragment" and r["complete"] == "no" for r in rows)
    assert all("MFT (starts at byte 3,221,225,472, past the end)" in r["missing"] and "MFT mirror" in r["missing"] for r in rows)
    assert all("named .swf but the content is NTFS fragment" == r["name_mismatch"] for r in rows)
    assert sum(r["process"] == "yes" for r in rows) == 31 and sum(bool(r["duplicate_of"]) for r in rows) == 13
    assert {r["duplicate_of"] for r in rows if r["duplicate_of"]} == {str(d / "f30.swf")}
    assert "31 to process; 13 are byte-identical copies" in text and "44 have a name that disagrees" in text
    assert before == {p.name: (hashlib.sha256(p.read_bytes()).hexdigest(), p.stat().st_mtime_ns) for p in d.iterdir()}   # nothing changed or deleted
    # and the carver now runs on such a fragment without help
    rc, text = run(RX, "carve", d / "f00.swf", "-o", tmp_path / "carved")
    assert rc == 0 and "GAP: NTFS volume at byte 0" in text and "panicked" not in text


def test_i_types_by_content(tmp_path):
    idm = load("idm", IDENTIFY)
    fx = load("fx7", HERE / "test_recsort.py")
    fat = tmp_path / "holiday.jpg"                           # a FAT16 volume with a picture's name
    fx.build_image(fat, tmp_path)
    whole = ntfs_boot(4, 2, 2048) + bytes(2048 * 512 - 512)
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as zf:
        zf.writestr("a.txt", "x")
    samples = {
        "vol.img": (whole, "NTFS volume", "yes"),
        "real.swf": (b"FWS\x0a" + struct.pack("<I", 100) + bytes(92), "SWF", "yes"),
        "cut.swf": (b"FWS\x0a" + struct.pack("<I", 5000) + bytes(92), "SWF", "no"),
        "packed.swf": (b"CWS\x0a" + struct.pack("<I", 5000) + bytes(92), "SWF", "unknown"),
        "doc.pdf": (b"%PDF-1.7\n", "PDF", "unknown"),
        "a.zip": (z.getvalue(), "ZIP", "unknown"),
        "notes.txt": (b"hello\nworld\n" * 20, "text", "unknown"),
        "pic.png": (b"\x89PNG\r\n\x1a\n" + bytes(20), "PNG", "unknown"),
        "db.sqlite": (b"SQLite format 3\x00" + bytes(100), "SQLite", "unknown"),
        "blob.bin": (os.urandom(300), "unknown", "unknown"),
        "zeros.dat": (bytes(4096), "unknown", "unknown"),
        "empty": (b"", "empty", "yes"),
        "liar.pdf": (b"\x89PNG\r\n\x1a\n" + bytes(20), "PNG", "unknown"),
    }
    for n, (data, _, _) in samples.items():
        (tmp_path / n).write_bytes(data)
    rows = {os.path.basename(r["path"]): r for r in idm.identify([str(tmp_path / n) for n in samples] + [str(fat), str(tmp_path / "missing.x")])}
    for n, (_, typ, complete) in samples.items():
        assert (rows[n]["type"], rows[n]["complete"]) == (typ, complete), n
    assert rows["cut.swf"]["missing"] == "4,900 of 5,000 declared bytes"
    assert rows["liar.pdf"]["name_mismatch"] == "named .pdf (suggests PDF) but the content is PNG" or "content is PNG" in rows["liar.pdf"]["name_mismatch"]
    assert rows["holiday.jpg"]["type"] == "FAT volume" and "content is FAT volume" in rows["holiday.jpg"]["name_mismatch"]
    assert rows["real.swf"]["name_mismatch"] == "" and rows["vol.img"]["name_mismatch"] == "" and rows["notes.txt"]["name_mismatch"] == ""
    assert rows["missing.x"]["type"] == "unreadable" and rows["missing.x"]["process"] == "no"
    assert rows["liar.pdf"]["duplicate_of"] == str(tmp_path / "pic.png")
    if shutil.which("mkfs.ext4"):
        e = tmp_path / "e.img"
        with open(e, "wb") as f:
            f.truncate(8 << 20)
        assert subprocess.run(["mkfs.ext4", "-q", "-F", str(e)], capture_output=True).returncode == 0
        r = idm.identify([str(e)])[0]
        assert (r["type"], r["complete"]) == ("ext4 volume", "yes")
        cut = tmp_path / "ecut.swf"
        cut.write_bytes(e.read_bytes()[:1 << 20])
        r = idm.identify([str(cut)])[0]
        assert r["type"] == "ext4 fragment" and "7,340,032 of 8,388,608 bytes" in r["missing"] and r["name_mismatch"]
    assert 'open(p, "rb")' in pathlib.Path(IDENTIFY).read_text() and "os.remove" not in pathlib.Path(IDENTIFY).read_text()


def test_k_known_file_filter(tmp_path):
    fx = load("fx7k", HERE / "test_recsort.py")
    img = tmp_path / "drive.img"
    fx.build_image(img, tmp_path)
    assert run(sys.executable, RECSORT, img, tmp_path / "plain", "--recoverx", RX)[0] == 0
    rows = list(csv.DictReader(open(tmp_path / "plain" / "manifest.csv", newline="")))
    kept = [r for r in rows if r["status"] == "kept"]
    pick = kept[0]["sha256"], kept[3]["sha256"]
    lst = tmp_path / "known.txt"
    lst.write_text("# stock files\n" + pick[0].upper() + "\n" + "0" * 64 + "\nnot a hash\n")
    nsrl = tmp_path / "nsrl.csv"
    nsrl.write_text('"SHA-256","SHA-1","FileName","FileSize"\n"%s","da39a3ee5e6b4b0d3255bfef95601890afd80709","x.dll",10\n' % pick[1])
    rs = load("rs7", RECSORT)
    assert rs.load_known(str(lst)) == {pick[0], "0" * 64} and rs.load_known(str(nsrl)) == {pick[1]}
    both = tmp_path / "both.txt"
    both.write_text(pick[0] + "\n" + pick[1] + "\n")
    rc, _ = run(sys.executable, RECSORT, img, tmp_path / "k", "--recoverx", RX, "--known", both)
    krows = list(csv.DictReader(open(tmp_path / "k" / "manifest.csv", newline="")))
    known = [r for r in krows if r["sorted_path"].startswith("sorted/_known-system/")]
    assert rc == 0 and {r["sha256"] for r in known} == set(pick) and all("known-file list" in r["notes"] for r in known)
    others = {r["sha256"]: r["sorted_path"] for r in krows if r["status"] == "kept" and r["sha256"] not in pick}
    assert others == {r["sha256"]: r["sorted_path"] for r in kept if r["sha256"] not in pick}            # everything else unaffected
    assert all((tmp_path / "k" / r["sorted_path"]).is_file() for r in known)
    assert "known-file list" in (tmp_path / "k" / "case" / "audit.log").read_text()
    assert run(sys.executable, RECSORT, "--verify", tmp_path / "k")[0] == 0
    empty = tmp_path / "none.txt"
    empty.write_text("nothing here\n")
    rc, text = run(sys.executable, RECSORT, img, tmp_path / "e", "--recoverx", RX, "--known", empty)
    assert rc == 2 and "no SHA-256 values" in text and not (tmp_path / "e").exists()


def test_y_syntax_notebooks_and_real_bytecode(tmp_path):
    rs = load("rs7y", RECSORT)
    d = tmp_path / "case"
    files = {
        "sorted/Code/python/good.py": b"import os\n\n\ndef f(x):\n    return x + 1\n",
        "sorted/Code/python/cut.py": b'tected file" />\ndef f(:\n',                      # a mid-line fragment, as in the field report
        "sorted/Code/python/nul.py": b"x = 1\n\x00\x00\n",
        "sorted/Code/python/deep.py": b"x = " + b"(" * 5000 + b"1" + b")" * 5000 + b"\n",
        "sorted/Code/python/stub.pyi": b"x: int\n",
        "sorted/Docs/json/analysis.ipynb": json.dumps({"cells": [{"cell_type": "markdown", "source": ["# title"]},
                                                                  {"cell_type": "code", "source": ["import math\n", "print(math.pi)\n"]},
                                                                  {"cell_type": "code", "source": "   "},
                                                                  {"cell_type": "code", "source": "y = 2\n"}], "nbformat": 4}).encode(),
        "sorted/Docs/json/broken.ipynb": b'{"cells": [{"cell_type": "code", "source": ["x = 1',
    }
    made = {}
    src = tmp_path / "m.py"
    src.write_text("VALUE = 42\n")
    for ver in ("3.11", "3.12", "3.13"):                                                 # real .pyc files from real interpreters
        exe = shutil.which("python" + ver)
        if not exe:
            continue
        out = tmp_path / f"m{ver}.pyc"
        if subprocess.run([exe, "-c", "import py_compile,sys;py_compile.compile(sys.argv[1],cfile=sys.argv[2],doraise=True)", str(src), str(out)],
                          capture_output=True).returncode == 0:
            files[f"sorted/Code/pyc/real{ver}.pyc"] = out.read_bytes()
            made[ver] = f"sorted/Code/pyc/real{ver}.pyc"
    rows = []
    for rel, data in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        m = {c: "" for c in rs.COLUMNS}
        m.update(status="kept", sorted_path=rel, sha256=hashlib.sha256(data).hexdigest(), size=str(len(data)), method="fat-undelete",
                 type="python" if rel.endswith(".py") else "json", original_path="/o/" + os.path.basename(rel))
        rows.append(m)
    with open(d / "manifest.csv", "w", newline="") as f:
        w = csv.DictWriter(f, rs.COLUMNS)
        w.writeheader()
        w.writerows(rows)
    (d / "case").mkdir()
    rc, out = run(sys.executable, PYEXPORT, d)
    assert rc == 0 and "archive check: pass" in out, out
    with zipfile.ZipFile(d / "exports" / "python-source.zip") as z:
        man = {r["archive_name"]: r for r in csv.DictReader(io.StringIO(z.read("MANIFEST.csv").decode()))}
        assert z.read("sorted/Docs/json/analysis.ipynb!/cell-0002.py") == b"import math\nprint(math.pi)\n"       # Y3
        assert z.read("sorted/Docs/json/analysis.ipynb!/cell-0004.py") == b"y = 2\n"
        assert not any("cell-0001" in n or "cell-0003" in n for n in z.namelist())
    here = f"{sys.version_info.major}.{sys.version_info.minor}"
    assert man["sorted/Code/python/good.py"]["syntax"] == f"ok (Python {here} grammar)"                           # Y1
    assert man["sorted/Code/python/cut.py"]["syntax"].startswith("error at line 1")
    assert man["sorted/Code/python/nul.py"]["syntax"].startswith(("error", "not checked"))
    assert man["sorted/Code/python/deep.py"]["syntax"].startswith(("error", "not checked", "ok"))                # must not hang or kill the export
    assert man["sorted/Code/python/stub.pyi"]["syntax"] == "not checked: stub file"
    assert man["sorted/Docs/json/analysis.ipynb!/cell-0002.py"]["syntax"].startswith("ok")
    assert man["sorted/Docs/json/analysis.ipynb!/cell-0002.py"]["container"] == "sorted/Docs/json/analysis.ipynb"
    assert "broken.ipynb" in (d / "exports" / "python-failures.csv").read_text()
    assert "syntax: 4 parse" in out or "syntax: 3 parse" in out
    assert not list(d.rglob("__pycache__")) and not list(d.rglob("good.pyc"))                                     # nothing was compiled or imported
    with zipfile.ZipFile(d / "exports" / "python-bytecode.zip") as z:
        bman = {r["archive_name"]: r for r in csv.DictReader(io.StringIO(z.read("MANIFEST.csv").decode()))}
    if not made:
        pytest.skip("no python3.11, 3.12 or 3.13 interpreter to make real bytecode: Y2 not checked")
    for ver, rel in made.items():                                                                                # Y2
        assert bman[rel]["python_version"] == ver, (ver, bman[rel])
    print("real bytecode checked for:", sorted(made))
