"""Snapshot + rule-based compare (Beyond Compare C3/C7/C8, clean-room)."""
import json, os, subprocess, sys, pathlib
HERE = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
from filehunter import snapshot as snap  # noqa: E402


def tree(root, files):
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())


def statuses(rows):
    return {(r.status, r.path, r.new_path) for r in rows}


def test_categories_and_moves(tmp_path):
    a = tmp_path / "a"
    tree(a, {"same.txt": "x", "edit.txt": "v1\n", "gone.bin": b"\x00\x01", "old/name.jpg": b"\xff\xd8JPEGDATA", "dupA": "d", "dupB": "d"})
    s1 = snap.take([str(a)])
    (a / "edit.txt").write_text("v2\n")
    (a / "gone.bin").unlink()
    (a / "new").mkdir()
    os.rename(a / "old/name.jpg", a / "new/renamed.jpg")
    (a / "added.txt").write_text("hi")
    s2 = snap.take([str(a)])
    got = statuses(snap.compare(s1, s2))
    assert ("same", "same.txt", "") in got
    assert ("changed", "edit.txt", "") in got
    assert ("deleted", "gone.bin", "") in got
    assert ("moved", "old/name.jpg", "new/renamed.jpg") in got     # hash-based move, our addition
    assert ("added", "added.txt", "") in got
    assert ("same", "dupA", "") in got and ("same", "dupB", "") in got


def test_unimportant_rules_offline(tmp_path):
    a = tmp_path / "a"
    tree(a, {"ws.py": "def f(x):\n    return x\n", "case.txt": "Hello\n", "eol.txt": "a\nb\n", "real.txt": "a = 1\n"})
    s1 = snap.take([str(a)])
    tree(a, {"ws.py": "def f(x):\r\n\r\n        return   x   \r\n", "case.txt": "HELLO\n", "eol.txt": "a\r\nb\r\n", "real.txt": "a = 2\n"})
    s2 = snap.take([str(a)])
    import shutil; shutil.rmtree(a)   # old content is gone: decided from stored normalised hashes
    rows = {r.path: r.status for r in snap.compare(s1, s2, {"eol", "ws", "blank"})}
    assert rows["ws.py"] == "changed-unimportant"
    assert rows["eol.txt"] == "changed-unimportant"
    assert rows["case.txt"] == "changed"        # case not in the rule set
    assert rows["real.txt"] == "changed"
    # without rules every content change is a change
    assert {r.status for r in snap.compare(s1, s2)} == {"changed"}


def test_case_rule_needs_both_files_on_disk(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    tree(a, {"c.txt": "Hello World\n"})
    tree(b, {"c.txt": "hello   world\n"})
    rows = {r.path: r.status for r in snap.compare(snap.take([str(a)]), snap.take([str(b)]), {"case", "ws"})}
    assert rows["c.txt"] == "changed-unimportant"


def test_normalise_rules():
    t = "A  b\r\n\r\n  C\t d \r"
    assert snap.normalise(t, {"eol"}) == ["A  b", "", "  C\t d ", ""]
    assert snap.normalise(t, {"eol", "ws", "blank", "case"}) == ["a b", "c d"]


def test_cli_roundtrip_and_no_overwrite(tmp_path):
    a = tmp_path / "a"
    tree(a, {"f.txt": "1"})
    sp = tmp_path / "s.json"
    run = lambda *x: subprocess.run([sys.executable, "-m", "filehunter", *map(str, x)], cwd=HERE, capture_output=True, text=True)
    assert run(a, "--snapshot", sp).returncode == 0
    assert json.loads(sp.read_text())["schema"] == snap.SCHEMA
    r = run(a, "--snapshot", sp)
    assert r.returncode != 0 and "refusing" in (r.stderr + r.stdout)
    (a / "f.txt").write_text("2")
    r = run(a, "--compare-snapshot", sp, "--report-dir", tmp_path)
    assert "changed=1" in r.stdout and (tmp_path / "snapshot_diff.csv").exists()
