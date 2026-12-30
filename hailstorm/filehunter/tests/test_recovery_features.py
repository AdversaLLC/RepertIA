"""Tests for carving, partitions, integrity checks, hash sets, quarantine and friends.
Run: python tests/test_recovery_features.py"""
import hashlib
import io
import os
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import uuid
import wave
import zipfile
import zlib

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from filehunter import extras, integrity                          # noqa: E402
from filehunter.carve import carve                                # noqa: E402
from filehunter.dedupe import Hasher, HashCache, find_duplicates  # noqa: E402
from filehunter.partitions import list_partitions                 # noqa: E402
from filehunter.scanner import Excluder, scan                     # noqa: E402

sha = lambda b: hashlib.sha256(b).hexdigest()


def make_gguf(path, n=600):
    import gguf
    w = gguf.GGUFWriter(path, "llama")
    w.add_name("Recovery Test")
    w.add_tensor("a", np.random.default_rng(1).random((n, n), dtype=np.float32))
    w.add_tensor("b", np.arange(1000, dtype=np.float16))
    w.write_header_to_file(); w.write_kv_data_to_file(); w.write_tensors_to_file(); w.close()
    return open(path, "rb").read()


def sample_files(tmp):
    from PIL import Image
    from safetensors.numpy import save
    import py7zr
    out = {}
    out["model.gguf"] = make_gguf(os.path.join(tmp, "m.gguf"))
    out["weights.safetensors"] = save({"w": np.random.default_rng(2).random((300, 300)).astype(np.float32)})
    for name, fmt, color in [("photo.jpg", "JPEG", "red"), ("pic.png", "PNG", "blue"),
                             ("anim.gif", "GIF", "green"), ("img.bmp", "BMP", "yellow")]:
        b = io.BytesIO()
        Image.effect_noise((256, 256), 60).convert("RGB").save(b, fmt) if fmt == "JPEG" else \
            Image.new("RGB", (64, 64), color).save(b, fmt)
        out[name] = b.getvalue()
    out["doc.pdf"] = (b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n1 0 obj<<>>endobj\n" + b"x" * 5000 +
                      b"\n%%EOF\n" + b"2 0 obj<<>>endobj\n%%EOF\n")
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<x/>"); z.writestr("word/document.xml", "<w>" + "t" * 3000 + "</w>")
    out["letter.docx"] = b.getvalue()
    p7 = os.path.join(tmp, "a.7z")
    with py7zr.SevenZipFile(p7, "w") as z:
        z.writestr(os.urandom(20000), "blob.bin")
    out["archive.7z"] = open(p7, "rb").read()
    db = os.path.join(tmp, "x.sqlite")
    c = sqlite3.connect(db); c.execute("create table t(a)"); c.executemany("insert into t values(?)", [(i,) for i in range(3000)]); c.commit(); c.close()
    out["data.sqlite"] = open(db, "rb").read()
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(os.urandom(16000))
    out["sound.wav"] = b.getvalue()
    return out


def build_disk(tmp, files, scheme="mbr"):
    """Real ext4 filesystem with the files, half of them then DELETED, inside a partitioned image."""
    fs = os.path.join(tmp, "fs.img")
    with open(fs, "wb") as f:
        f.truncate(48 << 20)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-b", "4096", fs], check=True)
    cmds, src = [], os.path.join(tmp, "src")
    os.makedirs(src, exist_ok=True)
    for name, data in files.items():
        p = os.path.join(src, name)
        open(p, "wb").write(data)
        cmds.append(f"write {p} {name}")
    names = list(files)
    # a duplicate copy of the photo (written BEFORE deleting: anything written after a
    # delete may reuse the freed blocks and overwrite deleted data, as on a real disk)
    cmds += [f"write {os.path.join(src, 'photo.jpg')} copy_of_photo.jpg"]
    cmds += [f"rm {n}" for n in names[::2]] + ["rm copy_of_photo.jpg"]   # delete every other file
    subprocess.run(["debugfs", "-w", "-f", "-", fs], input="\n".join(cmds).encode(),
                   check=True, capture_output=True)
    disk = os.path.join(tmp, "disk.img")
    start = 2048 * 512
    fsdata = open(fs, "rb").read()
    with open(disk, "wb") as d:
        d.truncate(start + len(fsdata) + (1 << 20))
        d.seek(start)
        d.write(fsdata)
        if scheme == "mbr":
            mbr = bytearray(512)
            struct.pack_into("<B3xB3xII", mbr, 446, 0x80, 0x83, 2048, len(fsdata) // 512)
            mbr[510:512] = b"\x55\xaa"
            d.seek(0); d.write(mbr)
        else:  # GPT, built by hand with correct CRCs
            sectors = (start + len(fsdata) + (1 << 20)) // 512
            entry = bytearray(128)
            entry[:16] = uuid.UUID("0fc63daf-8483-4772-8e79-3d69d8477de4").bytes_le
            entry[16:32] = uuid.uuid4().bytes_le
            struct.pack_into("<QQ", entry, 32, 2048, 2048 + len(fsdata) // 512 - 1)
            entry[56:56 + 12] = "data".encode("utf-16-le")
            table = bytes(entry) + bytes(128 * 127)
            hdr = bytearray(92)
            hdr[:8] = b"EFI PART"
            struct.pack_into("<IIIIQQQQ16sQIII", hdr, 8, 0x10000, 92, 0, 0, 1, sectors - 1, 34, sectors - 34,
                             uuid.uuid4().bytes_le, 2, 128, 128, zlib.crc32(table))
            struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr)))
            mbr = bytearray(512)
            struct.pack_into("<B3xB3xII", mbr, 446, 0, 0xEE, 1, sectors - 1)
            mbr[510:512] = b"\x55\xaa"
            d.seek(0); d.write(mbr); d.write(bytes(hdr)); d.seek(1024); d.write(table)
    return disk, names[::2]


def test_partitions_mbr_and_gpt():
    tmp = tempfile.mkdtemp()
    try:
        files = {"a.txt": b"hello"}
        for scheme, want in (("mbr", "MBR"), ("gpt", "GPT")):
            disk, _ = build_disk(tmp, files, scheme)
            parts = list_partitions(disk)
            assert len(parts) == 1 and parts[0]["scheme"] == want, parts
            assert parts[0]["fs"] == "ext4" and parts[0]["start"] == 2048 * 512, parts
            if want == "GPT":
                assert parts[0]["type"] == "Linux filesystem" and parts[0]["name"] == "data", parts
            os.remove(disk)
    finally:
        shutil.rmtree(tmp)


def test_carve_recovers_deleted_files_exactly():
    tmp = tempfile.mkdtemp()
    try:
        files = sample_files(tmp)
        disk, deleted = build_disk(tmp, files)
        out = os.path.join(tmp, "recovered")
        res = carve(disk, out, align=512, log=lambda *_: None)
        by_hash = {c.sha256: c for c in res}
        missing = [n for n, d in files.items() if sha(d) not in by_hash]
        assert not missing, f"not recovered byte-exact: {missing}; got {[(c.type, c.size) for c in res]}"
        for n in deleted:
            assert sha(files[n]) in by_hash, f"deleted file {n} not recovered"
        expect_type = {"model.gguf": "gguf", "weights.safetensors": "safetensors", "photo.jpg": "jpeg",
                       "pic.png": "png", "anim.gif": "gif", "img.bmp": "bmp", "doc.pdf": "pdf",
                       "letter.docx": "docx", "archive.7z": "7z", "data.sqlite": "sqlite", "sound.wav": "wav"}
        for n, t in expect_type.items():
            c = by_hash[sha(files[n])]
            assert c.type == t, (n, c.type)
            assert open(c.output, "rb").read() == files[n]
            assert c.carvpath == f"{c.offset}+{c.size}"
        photo = [c for c in res if c.sha256 == sha(files["photo.jpg"])]
        assert len(photo) == 2 and sorted(c.status for c in photo) == ["duplicate", "unique"], photo
        written = [os.path.join(dp, f) for dp, _, fs in os.walk(out) for f in fs]
        assert len(written) == len({c.sha256 for c in res}), "a duplicate was written twice"
        # zero-storage mode: list only
        listed = carve(disk, None, log=lambda *_: None)
        assert {c.sha256 for c in listed} == {c.sha256 for c in res}
    finally:
        shutil.rmtree(tmp)


def test_integrity_checks():
    tmp = tempfile.mkdtemp()
    try:
        files = sample_files(tmp)
        g = files["model.gguf"]
        cases = {"good.gguf": (g, "ok"), "cut.gguf": (g[: int(len(g) * 0.7)], "truncated"),
                 "zerotail.gguf": (g[:-8192] + b"\0" * 8192, "suspect"),
                 "cut.safetensors": (files["weights.safetensors"][:-1000], "truncated"),
                 "cut.jpg": (files["photo.jpg"][:-500], "damaged"),
                 "cut.docx": (files["letter.docx"][:-30], "damaged"),
                 "good.png": (files["pic.png"], "ok"), "cut.7z": (files["archive.7z"][:-100], "truncated")}
        for n, (data, _) in cases.items():
            open(os.path.join(tmp, n), "wb").write(data)
        recs, _ = scan([tmp], Excluder([]), check="all")
        got = {os.path.basename(r.path): r for r in recs}
        for n, (_, want) in cases.items():
            assert got[n].integrity == want, (n, got[n].integrity, got[n].note)
        assert "TRUNCATED" in got["cut.gguf"].note and "70%" in got["cut.gguf"].note, got["cut.gguf"].note
    finally:
        shutil.rmtree(tmp)


def test_zero_filled_and_entropy():
    tmp = tempfile.mkdtemp()
    try:
        open(os.path.join(tmp, "prealloc.bin"), "wb").write(b"\0" * 300000)
        open(os.path.join(tmp, "random.bin"), "wb").write(os.urandom(50000))
        recs = {os.path.basename(r.path): r for r in scan([tmp], Excluder([]))[0]}
        assert recs["prealloc.bin"].type == "zeros"
        assert recs["random.bin"].type == "unknown" and "encrypted or compressed" in recs["random.bin"].note
    finally:
        shutil.rmtree(tmp)


def test_hash_sets_reference_quarantine_undo_empty_folders():
    tmp = tempfile.mkdtemp()
    try:
        root = os.path.join(tmp, "data")
        for d in ("keep", "a", "b/c", "empty1/empty2"):
            os.makedirs(os.path.join(root, d))
        payload, other, bad = os.urandom(5000), os.urandom(3000), os.urandom(2000)
        for p in ("keep/m.bin", "a/m.bin", "b/c/m-copy.bin"):
            open(os.path.join(root, p), "wb").write(payload)
        open(os.path.join(root, "a/system.dll"), "wb").write(other)
        open(os.path.join(root, "a/bad.exe"), "wb").write(bad)
        known = os.path.join(tmp, "known.txt"); open(known, "w").write(f"{hashlib.md5(other).hexdigest()}  system.dll\n")
        alert = os.path.join(tmp, "alert.csv"); open(alert, "w").write(f'"SHA-1","{hashlib.sha1(bad).hexdigest().upper()}"\n')

        recs, _ = scan([root], Excluder([]))
        h = Hasher(HashCache(None))
        find_duplicates(recs, h, reference=[os.path.join(root, "keep")])
        by = {os.path.relpath(r.path, root).replace(os.sep, "/"): r for r in recs}
        assert by["keep/m.bin"].status == "original", "reference folder copy must be kept"
        assert by["a/m.bin"].status == by["b/c/m-copy.bin"].status == "duplicate"
        extras.apply_hash_sets(recs, extras.load_hash_sets([known]), extras.load_hash_sets([alert]), h)
        assert by["a/system.dll"].flag == "known" and by["a/bad.exe"].flag == "ALERT"

        q = os.path.join(tmp, "quarantine")
        assert extras.quarantine(recs, q, log=lambda *_: None) == 2
        assert os.path.exists(os.path.join(root, "keep/m.bin"))
        assert not os.path.exists(os.path.join(root, "a/m.bin"))
        empties = extras.empty_folders([root])
        assert os.path.join(root, "empty1") in empties and os.path.join(root, "empty1", "empty2") in empties
        assert os.path.join(root, "a") not in empties
        assert extras.undo_quarantine(q, log=lambda *_: None) == 2
        assert open(os.path.join(root, "b/c/m-copy.bin"), "rb").read() == payload
    finally:
        shutil.rmtree(tmp)


def test_similar_images():
    from PIL import Image
    tmp = tempfile.mkdtemp()
    try:
        base = Image.effect_noise((200, 200), 80).convert("RGB").resize((400, 400))
        base.save(os.path.join(tmp, "orig.jpg"), quality=95)
        base.resize((150, 150)).save(os.path.join(tmp, "small.png"))
        Image.effect_noise((200, 200), 80).convert("RGB").resize((400, 400)).transpose(Image.ROTATE_90).save(
            os.path.join(tmp, "different.jpg"))
        recs, _ = scan([tmp], Excluder([]))
        groups = extras.similar_images(recs)
        names = [sorted(os.path.basename(r.path) for r in g) for g in groups]
        assert names == [["orig.jpg", "small.png"]], names
    finally:
        shutil.rmtree(tmp)


def test_cli_carve_and_partitions():
    tmp = tempfile.mkdtemp()
    try:
        disk, _ = build_disk(tmp, sample_files(tmp))
        hunt = os.path.join(os.path.dirname(HERE), "hunt.py")
        out = subprocess.run([sys.executable, hunt, "--carve", disk, "--out", os.path.join(tmp, "o"), "-y"],
                             capture_output=True, text=True, timeout=300)
        assert out.returncode == 0, out.stderr
        assert "ext4" in out.stdout and "gguf" in out.stdout and "duplicates" in out.stdout, out.stdout
        print(out.stdout)
    finally:
        shutil.rmtree(tmp)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
