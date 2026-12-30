"""Acceptance tests for recover-sort (docs/sdd-recsort/spec.md, AC1-AC12).

Builds a FAT16 image by hand (no mkfs needed): one live file, eight deleted files that
still have directory entries, and six "lost" files written into free clusters with no
entry at all. Ground truth is what the builder wrote, not what the tool reports.

Run: RECOVERX=/path/to/recoverx python3 -m pytest recsort/tests -q"""
import csv, hashlib, io, json, os, pathlib, re, shutil, struct, subprocess, sys, zipfile, zlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent
RECSORT = HERE.parent / "recsort.py"
RX = os.environ.get("RECOVERX") or str(HERE.parent.parent / "recoverx" / "bin" / "recoverx-linux-x86_64")
SEC, SPC, RESERVED, NFATS, ROOT_ENTRIES, CLUSTERS = 512, 8, 1, 2, 512, 4300
CL = SEC * SPC


def sha(b):
    return hashlib.sha256(b).hexdigest()


# ---------------- fixture content ----------------
def png(w=40, h=30):
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    raw = b"".join(b"\0" + bytes((x * 7 + y * 3) % 256 for x in range(w * 3)) for y in range(h))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def pdf():
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>"]
    out, offs = bytearray(b"%PDF-1.4\n"), []
    for i, o in enumerate(objs, 1):
        offs.append(len(out))
        out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
    x = len(out)
    out += b"xref\n0 4\n0000000000 65535 f \n" + b"".join(b"%010d 00000 n \n" % o for o in offs)
    out += b"trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % x
    return bytes(out)


def zipf():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("a.txt", "inside the archive\n" * 50)
    return b.getvalue()


def gguf():
    gs = lambda s: struct.pack("<Q", len(s)) + s
    b = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + gs(b"general.architecture") + struct.pack("<I", 8) + gs(b"llama")
    return b + bytes((-len(b)) % 32)


def safetensors():
    hdr = json.dumps({"w": {"dtype": "F32", "shape": [4], "data_offsets": [0, 16]}}).encode()
    return struct.pack("<Q", len(hdr)) + hdr + bytes(range(16))


def hdf5(tmp):
    try:
        import h5py, numpy as np
    except ImportError:
        return None
    p = tmp / "w.h5"
    with h5py.File(p, "w") as f:
        f.create_dataset("model_weights/dense/kernel", data=np.arange(5000, dtype="f4"))
    return p.read_bytes()


NOTES = ("# Case notes\n\n- item one\n- item two\n\n## Next\n\nSee [the plan](plan.md).\n" * 30).encode()
DELETED = {  # 8.3 name -> content; all get a directory entry, then are deleted
    "NOTES.MD": NOTES,
    "TOOL.PY": ("#!/usr/bin/env python3\nimport os\nimport sys\n\ndef main():\n    print('hi')\n\nif __name__ == '__main__':\n    main()\n" * 40).encode(),
    "README.TXT": ("Plain words about nothing in particular, line after line.\n" * 90).encode(),
    "PHOTO.PNG": png(),
    "DOC.PDF": pdf(),
    "DATA.ZIP": zipf(),
    "REPORT.TXT": png(64, 48),   # name lies: the content is a PNG
    "COPY.MD": NOTES,            # duplicate of NOTES.MD
}


def build_image(path, tmp):
    lost = {"model.gguf": gguf(), "model.safetensors": safetensors(),
            "lost.py": ("import json\nfrom pathlib import Path\n\nclass A:\n    def f(self):\n        return 1\n" * 30).encode(),
            "lost.md": ("# Lost heading\n\nSome text with a [link](x.md).\n\n## More\n\n- a\n- b\n" * 25).encode(),
            "lost.txt": ("An orphaned note that no directory points at any more.\n" * 60).encode()}
    h5 = hdf5(tmp)
    if h5:
        lost["weights.h5"] = h5
    fatsz = -(-(CLUSTERS + 2) * 2 // SEC)
    root_secs = ROOT_ENTRIES * 32 // SEC
    data_off = (RESERVED + NFATS * fatsz + root_secs) * SEC
    total = RESERVED + NFATS * fatsz + root_secs + CLUSTERS * SPC
    boot = bytearray(SEC)
    boot[0:3], boot[3:11] = b"\xeb\x3c\x90", b"MSDOS5.0"
    struct.pack_into("<HBHBHHBHHHII", boot, 11, SEC, SPC, RESERVED, NFATS, ROOT_ENTRIES, 0, 0xF8, fatsz, 63, 255, 0, total)
    boot[36:39] = bytes([0x80, 0, 0x29])
    boot[39:43], boot[43:54], boot[54:62] = b"\x12\x34\x56\x78", b"HAILSTORM  ", b"FAT16   "
    boot[510:512] = b"\x55\xaa"
    fat = bytearray(fatsz * SEC)
    struct.pack_into("<HH", fat, 0, 0xFFF8, 0xFFFF)
    root = bytearray(root_secs * SEC)
    data = bytearray(CLUSTERS * CL)
    nxt, slot = [2], [0]

    def write(content):
        first, n = nxt[0], max(1, -(-len(content) // CL))
        data[(first - 2) * CL:(first - 2) * CL + len(content)] = content
        nxt[0] += n + 1  # one free cluster between files
        return first, n

    def entry(name, first, size, deleted):
        base, ext = name.split(".")
        e = bytearray(32)
        e[0:11] = base.ljust(8).encode() + ext.ljust(3).encode()
        e[11] = 0x20
        struct.pack_into("<HHHHI", e, 20, 0, 0x6000, 0x5B8D, first, size)
        if deleted:
            e[0] = 0xE5
        root[slot[0] * 32:slot[0] * 32 + 32] = e
        slot[0] += 1

    keep = b"this file is live and must not be touched\n" * 20
    first, n = write(keep)
    for c in range(first, first + n):
        struct.pack_into("<H", fat, c * 2, c + 1 if c < first + n - 1 else 0xFFFF)
    entry("KEEP.TXT", first, len(keep), False)
    truth = {}
    for name, content in DELETED.items():
        first, n = write(content)          # FAT entries stay zero: that is what deletion leaves
        entry(name, first, len(content), True)
        truth[name] = (data_off + (first - 2) * CL, content)
    for name, content in lost.items():
        first, n = write(content)          # no directory entry at all
        truth[name] = (data_off + (first - 2) * CL, content)
    path.write_bytes(bytes(boot) + bytes(fat) * NFATS + bytes(root) + bytes(data))
    return truth


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("recsort")
    img = tmp / "drive.img"
    truth = build_image(img, tmp)
    before = (sha(img.read_bytes()), img.stat().st_size, img.stat().st_mtime_ns)
    out = tmp / "out"
    env = dict(os.environ, PATH="/usr/bin:/bin")
    p = subprocess.run([sys.executable, str(RECSORT), str(img), str(out), "--recoverx", RX], capture_output=True, text=True, env=env)
    rows = list(csv.DictReader(open(out / "manifest.csv", newline=""))) if (out / "manifest.csv").exists() else []
    return dict(tmp=tmp, img=img, truth=truth, before=before, out=out, proc=p, rows=rows)


def kept(run):
    return [m for m in run["rows"] if m["status"] == "kept"]


def test_run_succeeds(run):
    assert run["proc"].returncode == 0, run["proc"].stdout + run["proc"].stderr


def test_ac1_source_untouched(run):
    img = run["img"]
    assert (sha(img.read_bytes()), img.stat().st_size, img.stat().st_mtime_ns) == run["before"]
    case = json.load(open(run["out"] / "case" / "case.json"))
    assert case["image_sha256_before"] == case["image_sha256_after"] == run["before"][0]


def test_ac3_every_planted_file_recovered_byte_exact(run):
    have = {m["sha256"]: m for m in kept(run)}
    missing = [n for n, (_, c) in run["truth"].items() if sha(c) not in have]
    assert not missing, f"not recovered byte-exact: {missing}"
    for n, (_, c) in run["truth"].items():
        assert (run["out"] / have[sha(c)]["sorted_path"]).read_bytes() == c, n


def test_ac4_sorted_by_content(run):
    have = {m["sha256"]: m for m in kept(run)}
    want = {"NOTES.MD": "markdown", "TOOL.PY": "python", "README.TXT": "txt", "PHOTO.PNG": "png", "DOC.PDF": "pdf",
            "DATA.ZIP": "zip", "REPORT.TXT": "png", "model.gguf": "gguf", "model.safetensors": "safetensors",
            "lost.py": "python", "lost.md": "markdown", "lost.txt": "txt"}
    if "weights.h5" in run["truth"]:
        want["weights.h5"] = "hdf5"
    for name, typ in want.items():
        m = have[sha(run["truth"][name][1])]
        assert m["type"] == typ, (name, m["type"])
        assert f"/{typ}/" in "/" + m["sorted_path"], (name, m["sorted_path"])
    lied = have[sha(DELETED["REPORT.TXT"])]
    assert lied["category"] == "Images" and "placed by content" in lied["notes"]


def test_ac5_duplicates_kept_once_and_listed(run):
    notes = [m for m in run["rows"] if m["sha256"] == sha(NOTES)]
    assert sum(m["status"] == "kept" for m in notes) == 1
    dups = [m for m in notes if m["status"] == "duplicate"]
    assert dups, "the second copy of NOTES.MD has no manifest row"
    k = next(m for m in notes if m["status"] == "kept")
    assert all(d["duplicate_of"] == k["sorted_path"] for d in dups)
    report = list(csv.DictReader(open(run["out"] / "raw" / "recovery_report.csv", newline="")))
    assert all(os.path.isfile(r["output"]) for r in report if r["status"] == "recovered"), "a raw file was removed"


def test_ac6_manifest_is_complete_and_true(run):
    out = run["out"]
    report = list(csv.DictReader(open(out / "raw" / "recovery_report.csv", newline="")))
    assert len(run["rows"]) == len(report)
    on_disk = sorted(str(p.relative_to(out)) for p in (out / "sorted").rglob("*") if p.is_file())
    assert on_disk == sorted(m["sorted_path"] for m in kept(run))
    for m in kept(run):
        assert sha((out / m["sorted_path"]).read_bytes()) == m["sha256"], m["sorted_path"]


def test_ac7_three_checks_per_row(run):
    for m in run["rows"]:
        assert m["hash_check"] in ("pass", "fail", "not checked"), m
        assert m["source_check"] in ("pass", "fail", "not checked"), m
        assert m["structure"] in ("complete", "header-size", "truncated", "damaged", "not checkable"), m
    for m in kept(run):
        assert m["hash_check"] == "pass", m
        if m["method"] in ("carve", "fat-undelete"):
            assert m["source_check"] == "pass", m
    # the extents really are where the builder put the file
    have = {m["sha256"]: m for m in kept(run)}
    where = {}
    for name, (off, c) in run["truth"].items():   # identical content planted twice: either place is right
        where.setdefault(sha(c), set()).add(f"{off}+{len(c)}")
    for digest, places in where.items():
        assert have[digest]["extents"] in places, (have[digest]["extents"], places)
    # every occurrence, kept or duplicate, points at a real planted location
    all_places = set().union(*where.values())
    for m in run["rows"]:
        if m["sha256"] in where:
            assert m["extents"] in all_places and m["source_check"] == "pass", m


def test_ac8_verify_detects_a_changed_file(run):
    copy = run["tmp"] / "out_copy"
    shutil.copytree(run["out"], copy)
    ok = subprocess.run([sys.executable, str(RECSORT), "--verify", str(copy)], capture_output=True, text=True)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    victim = copy / kept(run)[0]["sorted_path"]
    b = bytearray(victim.read_bytes())
    b[len(b) // 2] ^= 0x01
    victim.write_bytes(bytes(b))
    bad = subprocess.run([sys.executable, str(RECSORT), "--verify", str(copy)], capture_output=True, text=True)
    assert bad.returncode == 1 and kept(run)[0]["sorted_path"] in bad.stdout, bad.stdout


def test_ac9_audit_log(run):
    lines = (run["out"] / "case" / "audit.log").read_text().splitlines()
    assert lines and all(re.match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ (cmd rc=\d+ end=\S+Z argv=|note )", l) for l in lines), lines
    cmds = [l for l in lines if " cmd " in l]
    assert any(" recover " in l for l in cmds)


def test_ac10_summary(run):
    s = (run["out"] / "SUMMARY.md").read_text()
    assert run["before"][0] in s and "## Checks" in s and "## Kept files by type" in s
    results = re.findall(r"^\| [^|]+ \| (pass|fail|not checked) \|", s, re.M)
    assert results and "fail" not in results


def test_ac11_only_the_bundled_binary_is_executed(run):
    cmds = [l.split("argv=", 1)[1] for l in (run["out"] / "case" / "audit.log").read_text().splitlines() if " cmd " in l]
    assert cmds and all(c.split()[0] == RX for c in cmds), cmds


def test_ac12_refusals(run):
    tmp, img = run["tmp"], run["img"]
    full = tmp / "full"
    full.mkdir()
    (full / "x").write_text("x")
    for args in ([str(img), str(full)], [str(img), str(img)], [str(tmp), str(tmp / "inside")]):
        p = subprocess.run([sys.executable, str(RECSORT), *args, "--recoverx", RX], capture_output=True, text=True)
        assert p.returncode == 2, (args, p.stdout, p.stderr)
    assert not (tmp / "inside").exists()
    assert sha(img.read_bytes()) == run["before"][0]


def test_ac2_imaging_path(run):
    out = run["tmp"] / "out_imaged"
    p = subprocess.run([sys.executable, str(RECSORT), str(run["img"]), str(out), "--recoverx", RX, "--force-image"], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    case = json.load(open(out / "case" / "case.json"))
    assert case["image"] == str(out / "image" / "source.img") and case["image_sha256_before"] == run["before"][0]
    log = (out / "case" / "audit.log").read_text()
    assert log.index(" image ") < log.index(" recover ")
    rows = [m for m in csv.DictReader(open(out / "manifest.csv", newline="")) if m["status"] == "kept"]
    assert {m["sha256"] for m in rows} >= {sha(c) for _, c in run["truth"].values()}
    assert sha(run["img"].read_bytes()) == run["before"][0]
