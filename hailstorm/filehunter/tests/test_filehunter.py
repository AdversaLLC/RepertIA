"""Run: python -m pytest tests  (or: python tests/test_filehunter.py)"""
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from filehunter.actions import collect, write_report            # noqa: E402
from filehunter.dedupe import Hasher, HashCache, find_duplicates  # noqa: E402
from filehunter.scanner import Excluder, scan                    # noqa: E402
import make_samples                                              # noqa: E402


def _setup():
    base = tempfile.mkdtemp()
    root = os.path.join(base, "tree")
    return base, root, make_samples.build(root)


def test_every_file_identified_by_content():
    base, root, expected = _setup()
    try:
        recs, _ = scan([root], Excluder([]), min_size=0)
        got = {os.path.relpath(r.path, root).replace(os.sep, "/"): r for r in recs}
        wrong = {k: (got[k].type, v) for k, v in expected.items() if got[k].type != v}
        assert not wrong, f"misidentified (got, expected): {wrong}"
        assert set(got) == set(expected)
        g = got["models/llama.gguf"]
        assert "llama" in g.note and "Tiny Test Llama" in g.note and "Q4_K_M" in g.note, g.note
        assert "TRUNCATED" in got["downloads/broken.gguf"].note or "truncated" in got["downloads/broken.gguf"].note
        assert got["ollama/blobs/sha256-9f8e7d6c5b4a"].ext_mismatch
        assert not got["models/llama.gguf"].ext_mismatch
        assert not got["hf/model.safetensors"].ext_mismatch
        assert got["hf/weights_no_ext"].ext_mismatch
    finally:
        shutil.rmtree(base)


def test_duplicates_hardlinks_and_collect():
    base, root, _ = _setup()
    try:
        recs, _ = scan([root], Excluder([]))
        h = Hasher(HashCache(None))
        find_duplicates(recs, h)
        by = {os.path.relpath(r.path, root).replace(os.sep, "/"): r for r in recs}
        assert by["models/llama-hardlink.gguf"].status == "hardlink" or by["models/llama.gguf"].status == "hardlink"
        ggufs = [by[k] for k in ("models/llama.gguf", "ollama/blobs/sha256-9f8e7d6c5b4a",
                                 "downloads/model.gguf.part", "backup/models/llama-copy.gguf")]
        assert sum(r.keep for r in ggufs) == 1, [(r.path, r.status) for r in ggufs]
        assert len({r.dup_group for r in ggufs}) == 1
        jpgs = [by["photos/IMG_0001.jpg"], by["photos/IMG_0001 (copy).jpg"], by["photos/backup/holiday.png"]]
        assert sum(r.keep for r in jpgs) == 1
        assert by["downloads/broken.gguf"].status == "unique"   # different bytes, not a dup

        dest = os.path.join(base, "out")
        s1 = collect(recs, dest, h, fix_ext=True, log=lambda *_: None)
        copied = [os.path.join(dp, f) for dp, _, fs in os.walk(dest) for f in fs]
        keepers = [r for r in recs if r.keep and r.type not in ("empty",)]
        assert s1["copied"] == len(keepers) == len(copied), (s1, len(keepers), len(copied))
        assert any(p.endswith(".gguf") for p in copied)
        assert sum(p.endswith(".ots") for p in copied) == 1  # two identical .ots inputs -> one copy
        # second run must not create a single extra file
        s2 = collect(recs, dest, h, fix_ext=True, log=lambda *_: None)
        assert s2["copied"] == 0 and s2["already_in_destination"] == len(keepers), s2
        paths = write_report(recs, os.path.join(base, "rep"))
        assert os.path.getsize(paths["csv"]) > 0
    finally:
        shutil.rmtree(base)


def test_cli_end_to_end():
    base, root, _ = _setup()
    try:
        out = subprocess.run([sys.executable, os.path.join(os.path.dirname(HERE), "hunt.py"), root,
                              "--types", "ai,ots,jpg", "--collect", os.path.join(base, "c"),
                              "--fix-extensions", "--verify", "--report-dir", os.path.join(base, "r"),
                              "--no-cache", "-y"], capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, out.stderr
        assert "duplicate groups" in out.stdout and "Copied" in out.stdout
        print(out.stdout)
    finally:
        shutil.rmtree(base)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
