#!/usr/bin/env python3
"""Differential recovery benchmark: recoverx vs PhotoRec vs ntfsundelete.

Builds REAL file systems (NTFS via ntfs-3g/FUSE, FAT32 via mtools), writes a mixed
set of files including a fragmented one and a folder, deletes them, then asks each
tool to recover. A file counts as recovered only if some output file has exactly
the same SHA-256 as the original; name/path correctness is scored separately.

Usage: python3 bench/bench.py [--keep]
"""
import hashlib, io, os, random, shutil, sqlite3, subprocess, sys, tempfile, wave, zipfile, struct

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RX = os.path.join(ROOT, "target", "release", "recoverx")
sha = lambda b: hashlib.sha256(b).hexdigest()
rnd = random.Random(7)
run = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)


def samples(tmp):
    import numpy as np, gguf, py7zr
    from PIL import Image
    from safetensors.numpy import save
    s = {}
    p = os.path.join(tmp, "m.gguf")
    w = gguf.GGUFWriter(p, "llama"); w.add_name("bench")
    w.add_tensor("a", np.random.default_rng(1).random((500, 500), dtype=np.float32))
    w.write_header_to_file(); w.write_kv_data_to_file(); w.write_tensors_to_file(); w.close()
    s["model.gguf"] = open(p, "rb").read()
    s["weights.safetensors"] = save({"w": np.random.default_rng(2).random((200, 200)).astype(np.float32)})
    b = io.BytesIO(); Image.effect_noise((300, 300), 60).convert("RGB").save(b, "JPEG"); s["photo.jpg"] = b.getvalue()
    b = io.BytesIO(); Image.effect_noise((200, 200), 40).convert("RGB").save(b, "PNG"); s["pic.png"] = b.getvalue()
    s["doc.pdf"] = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n" + bytes(rnd.randrange(256) for _ in range(30000)) + b"\n%%EOF\n"
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<x/>"); z.writestr("word/document.xml", os.urandom(20000).hex())
    s["letter.docx"] = b.getvalue()
    p = os.path.join(tmp, "a.7z")
    with py7zr.SevenZipFile(p, "w") as z:
        z.writestr(os.urandom(40000), "x")
    s["archive.7z"] = open(p, "rb").read()
    p = os.path.join(tmp, "d.sqlite")
    c = sqlite3.connect(p); c.execute("create table t(a)"); c.executemany("insert into t values(?)", [(os.urandom(50),) for _ in range(800)]); c.commit(); c.close()
    s["data.sqlite"] = open(p, "rb").read()
    b = io.BytesIO()
    with wave.open(b, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(8000); w.writeframes(os.urandom(30000))
    s["sound.wav"] = b.getvalue()
    s["note.txt"] = b"tiny note that lives inside the MFT record\n"            # NTFS resident
    s["script.py"] = b"import os\nprint('no magic bytes here')\n" * 200        # no signature
    s["notes.md"] = b"# Plan\n\n- item\n" * 300                                 # no signature
    return s


def layout(s):
    """(path in volume, sample key, delete?)"""
    return [
        ("Projects/Models/model.gguf", "model.gguf", True),
        ("Projects/Models/weights.safetensors", "weights.safetensors", False),
        ("Photos/photo.jpg", "photo.jpg", True),
        ("Photos/pic.png", "pic.png", False),
        ("Docs/Old/letter.docx", "letter.docx", True),   # Docs/Old is deleted as a folder
        ("Docs/Old/doc.pdf", "doc.pdf", True),
        ("Docs/archive.7z", "archive.7z", True),
        ("Docs/data.sqlite", "data.sqlite", True),
        ("sound.wav", "sound.wav", False),
        ("note.txt", "note.txt", True),
        ("code/script.py", "script.py", True),
        ("code/notes.md", "notes.md", True),
    ]


def build_ntfs(tmp, s):
    fs = os.path.join(tmp, "ntfs.img")
    with open(fs, "wb") as f:
        f.truncate(64 << 20)
    run("mkntfs", "-q", "-F", "-f", "-c", "4096", fs)
    mnt = os.path.join(tmp, "mnt"); os.makedirs(mnt, exist_ok=True)
    run("ntfs-3g", fs, mnt)
    try:
        for path, key, _ in layout(s):
            p = os.path.join(mnt, path); os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "wb").write(s[key])
        # fragmentation: A B C, free B, write D bigger than B so it wraps around C
        frag = {}
        for n in "ABC":
            frag[n] = os.urandom(300 * 1024)
            open(os.path.join(mnt, f"frag_{n}.bin"), "wb").write(frag[n])
        os.sync()
        st = os.statvfs(mnt)                       # fill all but ~600 KB so D cannot fit in one piece
        filler = st.f_bavail * st.f_frsize - 600 * 1024
        with open(os.path.join(mnt, "filler.bin"), "wb") as fh:
            fh.write(b"\xAA" * filler)
        os.sync(); os.remove(os.path.join(mnt, "frag_B.bin")); os.sync()
        frag["D"] = os.urandom(900 * 1024)
        open(os.path.join(mnt, "frag_D.bin"), "wb").write(frag["D"]); os.sync()
        os.remove(os.path.join(mnt, "frag_D.bin"))
        for path, key, dele in layout(s):
            if dele and not path.startswith("Docs/Old/"):
                os.remove(os.path.join(mnt, path))
        shutil.rmtree(os.path.join(mnt, "Docs/Old"))
        os.sync()
    finally:
        run("fusermount", "-u", mnt)
    deleted = {p: s[k] for p, k, d in layout(s) if d}
    deleted["frag_D.bin"] = frag["D"]
    return fs, deleted


def build_fat(tmp, s):
    fs = os.path.join(tmp, "fat.img")
    with open(fs, "wb") as f:
        f.truncate(128 << 20)
    run("mkfs.vfat", "-F", "32", "-s", "2", fs)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    m = lambda *a: run(*a, env=env)
    src = os.path.join(tmp, "src"); os.makedirs(src, exist_ok=True)
    dirs = set()
    for path, key, _ in layout(s):
        parts = path.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            d = "/".join(parts[:i])
            if d not in dirs:
                m("mmd", "-i", fs, "::/" + d); dirs.add(d)
        lp = os.path.join(src, os.path.basename(path)); open(lp, "wb").write(s[key])
        m("mcopy", "-i", fs, lp, "::/" + path)
    frag = {}
    for n in "ABC":
        frag[n] = os.urandom(300 * 1024); lp = os.path.join(src, f"frag_{n}.bin"); open(lp, "wb").write(frag[n])
        m("mcopy", "-i", fs, lp, f"::/frag_{n}.bin")
    free = int(subprocess.run(["mdir", "-i", fs, "::/"], capture_output=True, text=True, env=env).stdout
               .split("bytes free")[0].splitlines()[-1].replace(",", "").replace(" ", ""))
    lp = os.path.join(src, "filler.bin")
    with open(lp, "wb") as fh:
        fh.write(b"\xAA" * (free - 600 * 1024))       # leave ~600 KB at the end: D must split
    m("mcopy", "-i", fs, lp, "::/filler.bin")
    m("mdel", "-i", fs, "::/frag_B.bin")
    frag["D"] = os.urandom(900 * 1024); lp = os.path.join(src, "frag_D.bin"); open(lp, "wb").write(frag["D"])
    m("mcopy", "-i", fs, lp, "::/frag_D.bin")
    m("mdel", "-i", fs, "::/frag_D.bin")
    for path, key, dele in layout(s):
        if dele and not path.startswith("Docs/Old/"):
            m("mdel", "-i", fs, "::/" + path)
    m("mdeltree", "-i", fs, "::/Docs/Old")
    deleted = {p: s[k] for p, k, d in layout(s) if d}
    deleted["frag_D.bin"] = frag["D"]
    return fs, deleted


def wrap_mbr(tmp, fs, name, ptype):
    disk = os.path.join(tmp, name)
    data = open(fs, "rb").read()
    with open(disk, "wb") as d:
        d.truncate((1 << 20) + len(data) + (1 << 20))
        mbr = bytearray(512); struct.pack_into("<B3xB3xII", mbr, 446, 0x80, ptype, 2048, len(data) // 512)
        mbr[510:] = b"\x55\xaa"; d.write(mbr); d.seek(1 << 20); d.write(data)
    return disk


def hashes_in(folder):
    out = {}
    for dp, _, fs in os.walk(folder):
        for f in fs:
            p = os.path.join(dp, f)
            out.setdefault(sha(open(p, "rb").read()), []).append(os.path.relpath(p, folder))
    return out


def prefix_hits(outdir, deleted, exact):
    """Content recovered but padded/truncated (e.g. rounded up to whole clusters)."""
    files = [os.path.join(dp, f) for dp, _, fs in os.walk(outdir) for f in fs]
    hits = []
    for p, b in deleted.items():
        if p in exact or len(b) < 64:
            continue
        for f in files:
            if os.path.getsize(f) >= len(b) and open(f, "rb").read(len(b)) == b:
                hits.append(p); break
    return hits


def score(name, outdir, deleted, path_check=False):
    hs = hashes_in(outdir)
    got = [p for p, b in deleted.items() if sha(b) in hs]
    padded = prefix_hits(outdir, deleted, set(got))
    named = [p for p in got if any(r.replace(os.sep, "/").endswith(p) for r in hs[sha(deleted[p])])] if path_check else []
    return {"tool": name, "exact": len(got), "padded": len(padded), "of": len(deleted),
            "named": len(named) if path_check else None, "missed": sorted(set(deleted) - set(got) - set(padded))}


def photorec(tmp, disk, tag):
    out = os.path.join(tmp, f"pr_{tag}")
    os.makedirs(out, exist_ok=True)
    subprocess.run(["photorec", "/log", "/d", os.path.join(out, "f"), "/cmd", disk, "partition_none,search"],
                   capture_output=True, timeout=600, cwd=tmp)
    return out


def main():
    keep = "--keep" in sys.argv
    tmp = tempfile.mkdtemp(prefix="rxbench-")
    s = samples(tmp)
    results = []
    # ---------------- NTFS
    fs, deleted = build_ntfs(tmp, s)
    disk = wrap_mbr(tmp, fs, "ntfs_disk.img", 0x07)
    o = os.path.join(tmp, "rx_ntfs"); run(RX, "recover", disk, "-o", o)
    results.append(("NTFS", score("recoverx recover", o, deleted, True)))
    o2 = os.path.join(tmp, "nu"); os.makedirs(o2)
    subprocess.run(["ntfsundelete", fs, "-u", "-m", "*", "-d", o2, "-f"], capture_output=True)
    results.append(("NTFS", score("ntfsundelete", o2, deleted, True)))
    results.append(("NTFS", score("PhotoRec 7.1", photorec(tmp, disk, "ntfs"), deleted)))
    # ---------------- FAT32
    fs, deleted = build_fat(tmp, s)
    disk = wrap_mbr(tmp, fs, "fat_disk.img", 0x0C)
    o = os.path.join(tmp, "rx_fat"); run(RX, "recover", disk, "-o", o)
    results.append(("FAT32", score("recoverx recover", o, deleted, True)))
    results.append(("FAT32", score("PhotoRec 7.1", photorec(tmp, disk, "fat"), deleted)))
    # ---------------- lost partition: wipe MBR and NTFS primary boot sector
    d = bytearray(open(os.path.join(tmp, "ntfs_disk.img"), "rb").read())
    d[:512] = bytes(512); d[1 << 20:(1 << 20) + 512] = bytes(512)
    lost = os.path.join(tmp, "lost.img"); open(lost, "wb").write(d)
    info = subprocess.run([RX, "info", lost], capture_output=True, text=True).stdout
    o = os.path.join(tmp, "rx_lost"); run(RX, "recover", lost, "-o", o)
    _, deleted_ntfs = None, None
    results.append(("NTFS, MBR+boot sector wiped", score("recoverx recover", o, build_deleted_ntfs_ref(tmp), True)))

    print(f"\n{'Scenario':<30} {'Tool':<18} {'Byte-exact':>10} {'+padded':>8} {'Right path':>11}  Not recovered")
    for scen, r in results:
        named = "-" if r["named"] is None else f"{r['named']}/{r['of']}"
        print(f"{scen:<30} {r['tool']:<18} {r['exact']:>4}/{r['of']:<5} {r['padded']:>8} {named:>11}  {', '.join(r['missed']) or '-'}")
    for tag in ("rx_ntfs", "rx_fat"):
        for line in open(os.path.join(tmp, tag, "recovery_report.csv")):
            if "frag_D" in line:
                print(f"{tag}: frag_D.bin layout -> {line.split(',')[7]}")
    print("\nLost-partition detection:\n" + info)
    if keep:
        print("kept:", tmp)
    else:
        shutil.rmtree(tmp, ignore_errors=True)


_ref = {}
def build_deleted_ntfs_ref(tmp):
    return _ref["ntfs"]


if __name__ == "__main__":
    _orig = build_ntfs
    def build_ntfs(tmp, s):  # noqa: F811 - remember NTFS reference set for the lost-partition scenario
        r = _orig(tmp, s); _ref["ntfs"] = r[1]; return r
    main()
