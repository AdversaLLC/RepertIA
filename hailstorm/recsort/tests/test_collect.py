"""Acceptance tests for gathering and the New case screen's server side (docs/sdd-app/spec-v2.md, C1-C10)."""
import csv, hashlib, importlib.util, json, os, pathlib, shutil, struct, subprocess, sys, threading, time, zipfile, zlib

import pytest

HERE = pathlib.Path(__file__).resolve().parent
RX = os.environ.get("RECOVERX") or str(HERE.parent.parent / "recoverx" / "bin" / "recoverx-linux-x86_64")
COLLECT = str(HERE.parent / "collect.py")
RECSORT = str(HERE.parent / "recsort.py")


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


app = load("hailstorm_app2", HERE.parent / "app.py")
Client = load("app_tests", HERE / "test_app.py").Client


def png():
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    raw = b"".join(b"\0" + bytes(range(30)) for _ in range(10))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 10, 10, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def content_hash(p):
    fd = os.open(p, os.O_RDONLY | os.O_NOATIME)      # the test itself must not move the access time
    with os.fdopen(fd, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def snapshot(root):
    """Everything observable about a folder tree: names, kinds, sizes, modes, times (access time included), content."""
    out = {}
    for dp, dns, fns in os.walk(root):
        for n in dns + fns:
            p = os.path.join(dp, n)
            st = os.lstat(p)
            is_dir = os.path.isdir(p) and not os.path.islink(p)
            # A folder's access time is left out: listing a folder on a read-write mount can move it, and this
            # snapshot lists folders too. Files keep theirs in the comparison. See spec-v2 C3 and the verification note.
            out[os.path.relpath(p, root)] = (st.st_mode, st.st_size, st.st_mtime_ns, None if is_dir else st.st_atime_ns, st.st_ctime_ns,
                                             content_hash(p) if os.path.isfile(p) and not os.path.islink(p) else None)
    return out


def plant(src):
    files = {"projA/notes.md": b"# one\n", "projB/notes.md": b"# two\n", "projA/plan.txt": b"plain words here\n", "projA/fake.txt": png(),
             "projA/pic.png": png(), "projA/tool.py": b"import os\nprint(os.name)\n", "projA/doc.pdf": b"%PDF-1.4\n%%EOF\n",
             "projB/w.gguf": b"GGUF" + struct.pack("<IQQ", 3, 0, 0) + bytes(8), "projB/x.log": b"log line\n", "projB/song.mp3": b"ID3\x03" + bytes(60),
             "projA/dup.md": b"# one\n"}
    for rel, data in files.items():
        p = pathlib.Path(src, rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    with zipfile.ZipFile(pathlib.Path(src, "projB/backup.zip"), "w") as z:
        z.writestr("tool/scanner.py", "print(1)")
    os.symlink("/etc/passwd", pathlib.Path(src, "projA/link.md"))
    return files


def run(src, out, kinds, custom=None):
    argv = [sys.executable, COLLECT, str(src), str(out), "--kinds", kinds] + (["--custom", custom] if custom else [])
    p = subprocess.run(argv, capture_output=True, text=True)
    rows = list(csv.DictReader(open(pathlib.Path(out, "manifest.csv"), newline=""))) if pathlib.Path(out, "manifest.csv").exists() else []
    return p, rows


@pytest.fixture()
def src(tmp_path):
    s = tmp_path / "src"
    plant(s)
    time.sleep(0.02)
    return s


def test_c1_drive_list(tmp_path):
    (tmp_path / "mounts").write_text("proc /proc proc rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sdb1 " + str(tmp_path) + " vfat ro,relatime 0 0\n"
                                     "/dev/sda2 / ext4 rw,relatime 0 0\noverlay /var/x overlay rw 0 0\n")
    blk = tmp_path / "block"
    for name, size, extra in (("sdb", 62500000, {"removable": "1", "device/model": "Cruzer Blade", "device/vendor": "SanDisk ", "sdb1/size": "62498000"}),
                              ("loop0", 0, {}), ("ram0", 8192, {}), ("zram0", 100, {}), ("nvme0n1", 1000215216, {"removable": "0"})):
        (blk / name).mkdir(parents=True)
        (blk / name / "size").write_text(str(size))
        for k, v in extra.items():
            (blk / name / k).parent.mkdir(parents=True, exist_ok=True)
            (blk / name / k).write_text(v)
    d = app.drives(str(tmp_path / "mounts"), str(blk))
    assert [(v["path"], v["device"], v["fstype"], v["state"]) for v in d["volumes"]] == [(str(tmp_path), "/dev/sdb1", "vfat", "ro"), ("/", "/dev/sda2", "ext4", "rw")]
    assert all(isinstance(v["size"], int) for v in d["volumes"])
    assert [x["path"] for x in d["devices"]] == ["/dev/nvme0n1", "/dev/sdb"]
    sdb = d["devices"][1]
    assert sdb["size"] == 62500000 * 512 and sdb["model"] == "SanDisk Cruzer Blade" and sdb["removable"] and sdb["parts"] == [{"path": "/dev/sdb1", "size": 62498000 * 512}]


def test_c2_each_kind_gets_only_its_own(src, tmp_path):
    p, rows = run(src, tmp_path / "out", "md,pdf,models,audio,custom", "log")
    assert p.returncode == 0, p.stdout + p.stderr
    got = sorted((r["category"], os.path.basename(r["original_path"])) for r in rows)
    assert got == [("AI model files", "w.gguf"), ("Audio", "song.mp3"), ("Markdown", "dup.md"), ("Markdown", "notes.md"), ("Markdown", "notes.md"),
                   ("Other extensions", "x.log"), ("PDF", "doc.pdf")]
    for r in rows:
        assert pathlib.Path(tmp_path / "out", r["sorted_path"]).read_bytes() == pathlib.Path(r["original_path"]).read_bytes()
    assert not any("link.md" in r["original_path"] for r in rows)            # links are not followed
    assert "link.md" in (tmp_path / "out" / "case" / "problems.txt").read_text() and "symbolic links were not followed" in (tmp_path / "out" / "SUMMARY.md").read_text()
    dup = [r for r in rows if "same content as" in r["notes"]]
    assert len(dup) == 1
    p2, rows2 = run(src, tmp_path / "out2", "archives")
    assert [os.path.basename(r["sorted_path"]) for r in rows2] == ["scanner__backup.zip"]   # the user's naming rule still applies


def test_c3_source_untouched_by_every_kind(src, tmp_path):
    before = snapshot(src)
    p, rows = run(src, tmp_path / "all", "Everything")
    assert p.returncode == 0 and len(rows) >= 9, p.stdout + p.stderr
    p, _ = run(src, tmp_path / "cust", "custom", "log,md")
    assert p.returncode == 0
    assert snapshot(src) == before


def test_c4_case_inside_source_is_refused(src):
    before = snapshot(src)
    p, rows = run(src, src / "case", "md")
    assert p.returncode == 2 and "inside the source" in p.stderr and not (src / "case").exists()
    p, _ = run(src, src, "md")
    assert p.returncode == 2
    assert snapshot(src) == before


def test_c5_checks_and_a_source_that_changes(src, tmp_path):
    p, rows = run(src, tmp_path / "out", "md,txt")
    assert rows and all((r["hash_check"], r["source_check"]) == ("pass", "pass") for r in rows)
    assert all(r["sha256"] == hashlib.sha256(pathlib.Path(r["original_path"]).read_bytes()).hexdigest() for r in rows)
    # change a source file between the copy and the check: patch the copier's hash step by racing is fragile,
    # so drive the function directly with a hook that edits the source right after copying
    col = load("collect_mod", HERE.parent / "collect.py")
    real = col.gather_kind

    def gather_then_edit(source, dest, kind, custom, on_event):
        r = real(source, dest, kind, custom, on_event)
        (src / "projA" / "plan.txt").write_bytes(b"edited after the copy\n")
        return r

    col.gather_kind = gather_then_edit
    with pytest.raises(SystemExit) as e:
        sys.argv = ["collect.py", str(src), str(tmp_path / "out3"), "--kinds", "txt"]
        col.main()
    assert e.value.code == 1
    rows3 = {os.path.basename(r["original_path"]): r for r in csv.DictReader(open(tmp_path / "out3" / "manifest.csv", newline=""))}
    assert rows3["plan.txt"]["source_check"] == "fail" and rows3["plan.txt"]["hash_check"] == "pass"
    assert rows3["fake.txt"]["source_check"] == "pass"
    assert "| fail |" in (tmp_path / "out3" / "SUMMARY.md").read_text()


def test_c6_typed_by_content(src, tmp_path):
    p, rows = run(src, tmp_path / "out", "txt")
    by = {os.path.basename(r["original_path"]): r for r in rows}
    assert by["fake.txt"]["type"] == "png" and "content is png" in by["fake.txt"]["notes"] and by["fake.txt"]["structure"] == "complete"
    assert by["plan.txt"]["type"] == "txt" and by["plan.txt"]["notes"] == ""


def test_c7_verify_a_gathered_case(src, tmp_path):
    p, rows = run(src, tmp_path / "out", "md,pdf")
    ok = subprocess.run([sys.executable, RECSORT, "--verify", str(tmp_path / "out")], capture_output=True, text=True)
    assert ok.returncode == 0 and f"{len(rows)} kept files checked, 0 problems" in ok.stdout
    victim = tmp_path / "out" / rows[0]["sorted_path"]
    os.chmod(victim, 0o644)
    victim.write_bytes(b"changed")
    bad = subprocess.run([sys.executable, RECSORT, "--verify", str(tmp_path / "out")], capture_output=True, text=True)
    assert bad.returncode == 1 and rows[0]["sorted_path"] in bad.stdout


def test_c8_progress_reaches_the_end(src, tmp_path):
    col = load("collect_mod2", HERE.parent / "collect.py")
    seen, real = [], col.write_progress
    col.write_progress = lambda out, **st: (seen.append(st), real(out, **st))
    with pytest.raises(SystemExit):
        sys.argv = ["collect.py", str(src), str(tmp_path / "out"), "--kinds", "md,txt"]
        col.main()
    phases = [s["phase"] for s in seen]
    assert phases[0] == "search" and "copy" in phases and "check" in phases and phases[-1] == "done"
    copies = [s for s in seen if s["phase"] == "copy"]
    assert any(s["done"] == s["total"] > 0 for s in copies) and {s["step"] for s in seen} == {1, 2} and all(s["steps"] == 2 for s in seen)
    assert json.load(open(tmp_path / "out" / "case" / "progress.json"))["phase"] == "done"


@pytest.fixture()
def served(tmp_path):
    srv, url, token = app.serve(str(tmp_path / "cases"), 0, RX)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield Client(srv.server_address[1], token), tmp_path
    srv.shutdown()


def wait(cl, name):
    for _ in range(300):
        s, j = cl.json("GET", "/api/case?name=" + name)
        if j["state"] != "running":
            return j
        time.sleep(0.05)
    raise AssertionError("case did not finish")


def test_c9_gather_through_the_app(src, served):
    cl, tmp = served
    s, opt = cl.json("GET", "/api/options")
    assert s == 200 and len(opt["kinds"]) == 20 and opt["presets"]["Media"] == ["pictures", "video", "audio"]
    assert cl.call("GET", "/api/options", token=False)[0] == 400 and cl.call("GET", "/api/drives", token=False)[0] == 400
    s, d = cl.json("GET", "/api/drives")
    assert s == 200 and any(v["path"] == "/" for v in d["volumes"])
    s, b = cl.json("GET", "/api/browse?path=" + str(src))
    assert b["folders"] == ["projA", "projB"] and b["images"] == []
    before = snapshot(src)
    s, j = cl.json("POST", "/api/cases", {"name": "g1", "source": str(src), "mode": "collect", "kinds": ["md", "pictures", "python"]})
    assert s == 200, j
    j = wait(cl, "g1")
    assert j["state"] == "done" and j["case"]["mode"] == "collect" and j["progress"]["phase"] == "done"
    names = sorted(os.path.basename(r["original_path"]) for r in j["rows"])
    assert names == ["dup.md", "notes.md", "notes.md", "pic.png", "tool.py"]
    i = next(i for i, r in enumerate(j["rows"]) if r["type"] == "png")
    assert cl.json("GET", f"/api/preview?name=g1&i={i}")[1]["kind"] == "picture"
    i = next(i for i, r in enumerate(j["rows"]) if r["original_path"].endswith("tool.py"))
    assert "import os" in cl.json("GET", f"/api/preview?name=g1&i={i}")[1]["text"]
    assert cl.json("POST", "/api/verify", {"name": "g1"})[1]["ok"]
    assert snapshot(src) == before
    bad = [({"name": "g2", "source": str(src), "mode": "collect", "kinds": []}, "tick"), ({"name": "g2", "source": str(src), "mode": "collect", "kinds": ["nope"]}, "tick"),
           ({"name": "g2", "source": str(src), "mode": "collect", "kinds": ["custom"]}, "extensions"), ({"name": "g2", "source": str(src), "mode": "collect", "kinds": "md"}, "tick"),
           ({"name": "g2", "source": str(src / "projA" / "plan.txt"), "mode": "collect", "kinds": ["md"]}, "folder"),
           ({"name": "g2", "source": str(tmp), "mode": "collect", "kinds": ["md"]}, "inside the source"), ({"name": "g2", "source": str(src), "mode": "wipe", "kinds": ["md"]}, "unknown job")]
    for body, word in bad:
        s, e = cl.json("POST", "/api/cases", body)
        assert s == 400 and word in e["error"], (body, e)
    assert not (tmp / "cases" / "g2").exists()


def test_c10_mounted_drive_recovers_from_its_device(served, monkeypatch, src):
    cl, tmp = served
    img = tmp / "d.img"
    img.write_bytes(bytes(1 << 20))
    monkeypatch.setattr(app, "drives", lambda *a: {"volumes": [{"path": str(src), "device": str(img), "fstype": "vfat", "state": "ro", "size": 1, "used": 1}], "devices": []})
    s, j = cl.json("POST", "/api/cases", {"name": "r1", "source": str(src), "mode": "recover"})
    assert s == 200 and j["source"] == str(img), j
    done = wait(cl, "r1")
    assert done["state"] == "done" and done["case"]["source"] == str(img)
    s, e = cl.json("POST", "/api/cases", {"name": "r2", "source": str(tmp / "cases"), "mode": "recover"})
    assert s == 400 and "not a folder" in e["error"]
