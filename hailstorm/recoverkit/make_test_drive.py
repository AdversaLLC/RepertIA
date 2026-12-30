#!/usr/bin/env python3
"""Build a realistic test "drive" with KNOWN ground truth, to dry-run the pipeline.

MBR disk with two partitions, filled through the real drivers:
  p1 NTFS (ntfs-3g):  live files + deleted files + a deleted folder
  p2 FAT32 (mtools):  live files + deleted files
A JPEG is also written into unpartitioned space after the partitions (only carving
can find it). ground_truth.json lists every file's sha256 and whether it was deleted.
"""
import hashlib, io, json, os, struct, subprocess, sys, tempfile, zipfile

from PIL import Image

sha = lambda b: hashlib.sha256(b).hexdigest()
run = lambda *a, **k: subprocess.run(a, check=True, capture_output=True, **k)


def jpeg(seed, w=640, h=480):
    b = io.BytesIO()
    Image.effect_noise((w, h), 40 + seed).convert("RGB").save(b, "JPEG", quality=85)
    return b.getvalue()


def png(seed):
    b = io.BytesIO()
    Image.effect_noise((300, 200), 30 + seed).convert("RGB").save(b, "PNG")
    return b.getvalue()


def docx(text):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("word/document.xml", f"<w:document>{text * 200}</w:document>")
    return b.getvalue()


def pdf(n):
    return b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj<<>>endobj\n" + os.urandom(n) + b"\n%%EOF\n"


def main(out):
    os.makedirs(out, exist_ok=True)
    tmp = tempfile.mkdtemp()
    truth = []
    # ---- p1 NTFS
    ntfs = os.path.join(tmp, "p1.img")
    open(ntfs, "wb").truncate(48 << 20)
    run("mkntfs", "-q", "-F", "-f", "-c", "4096", ntfs)
    mnt = os.path.join(tmp, "m")
    os.makedirs(mnt)
    run("ntfs-3g", ntfs, mnt)
    files = {
        "Photos/beach.jpg": (jpeg(1), False), "Photos/party.jpg": (jpeg(2), True),
        "Docs/contract.docx": (docx("terms "), False), "Docs/Old/draft.docx": (docx("draft "), True),
        "Docs/Old/scan.pdf": (pdf(40000), True), "Docs/report.pdf": (pdf(20000), False),
        "notes.txt": (b"meeting at 10\n" * 50, True), "Photos/logo.png": (png(1), False),
        "Photos/copy_of_beach.jpg": (jpeg(1), False),                     # duplicate of a live file
    }
    for rel, (data, _) in files.items():
        p = os.path.join(mnt, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data)
    os.sync()
    for rel, (data, dele) in files.items():
        if dele and not rel.startswith("Docs/Old/"):
            os.remove(os.path.join(mnt, rel))
    import shutil
    shutil.rmtree(os.path.join(mnt, "Docs/Old"))
    os.sync()
    run("fusermount", "-u", mnt)
    truth += [{"part": "p1", "path": k, "sha256": sha(v[0]), "deleted": v[1], "size": len(v[0])} for k, v in files.items()]
    # ---- p2 FAT32
    fat = os.path.join(tmp, "p2.img")
    open(fat, "wb").truncate(64 << 20)
    run("mkfs.vfat", "-F", "32", "-s", "2", fat)
    env = dict(os.environ, MTOOLS_SKIP_CHECK="1")
    ffiles = {"DCIM/IMG_0001.JPG": (jpeg(5), False), "DCIM/IMG_0002.JPG": (jpeg(6), True),
              "DCIM/IMG_0003.JPG": (jpeg(7), True), "budget.pdf": (pdf(15000), True), "readme.txt": (b"hello\n" * 100, False)}
    run("mmd", "-i", fat, "::/DCIM", env=env)
    for rel, (data, _) in ffiles.items():
        lp = os.path.join(tmp, os.path.basename(rel))
        open(lp, "wb").write(data)
        run("mcopy", "-i", fat, lp, "::/" + rel, env=env)
    for rel, (data, dele) in ffiles.items():
        if dele:
            run("mdel", "-i", fat, "::/" + rel, env=env)
    truth += [{"part": "p2", "path": k, "sha256": sha(v[0]), "deleted": v[1], "size": len(v[0])} for k, v in ffiles.items()]
    # ---- disk: MBR + p1 @1MiB + p2 after it + a JPEG in unpartitioned tail
    d1, d2 = open(ntfs, "rb").read(), open(fat, "rb").read()
    s1, s2 = 2048, 2048 + len(d1) // 512 + 2048
    tail_off = (s2 * 512) + len(d2) + (1 << 20)
    stray = jpeg(9, 320, 240)
    disk = os.path.join(out, "test_drive.img")
    with open(disk, "wb") as f:
        f.truncate(tail_off + (2 << 20))
        mbr = bytearray(512)
        struct.pack_into("<B3xB3xII", mbr, 446, 0x80, 0x07, s1, len(d1) // 512)
        struct.pack_into("<B3xB3xII", mbr, 462, 0x00, 0x0C, s2, len(d2) // 512)
        mbr[510:] = b"\x55\xaa"
        f.write(mbr)
        f.seek(s1 * 512); f.write(d1)
        f.seek(s2 * 512); f.write(d2)
        f.seek(tail_off); f.write(stray)
    truth.append({"part": "unpartitioned", "path": f"offset {tail_off}", "sha256": sha(stray), "deleted": True, "size": len(stray)})
    json.dump(truth, open(os.path.join(out, "ground_truth.json"), "w"), indent=1)
    print(disk)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "testdrive")
