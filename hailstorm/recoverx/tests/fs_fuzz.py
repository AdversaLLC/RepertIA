#!/usr/bin/env python3
"""Damaged file-system metadata must never end a run. Usage: fs_fuzz.py RECOVERX WORKDIR [SEED]

Builds NTFS-shaped, FAT and ext4 images, damages them in many ways (cut at many offsets, boot sector fields
randomised, MFT records zeroed or randomised), and runs `info`, `carve` and `recover` on each. A planted PNG must
still be carved whenever its bytes are still in the image. Pass = no crash, no hang, and the PNG found.
NTFS images here are synthetic (boot sector plus FILE records written by this script), not made by a real formatter.
"""
import hashlib, os, random, resource, shutil, struct, subprocess, sys, csv, importlib.util, pathlib

MEM = 1 << 30      # each run may use at most 1 GiB of address space: damaged metadata must not make it allocate without bound


def limit():
    resource.setrlimit(resource.RLIMIT_AS, (MEM, MEM))

RX, WD = sys.argv[1], sys.argv[2]
SEED = int(sys.argv[3]) if len(sys.argv) > 3 else 20261214
R = random.Random(SEED)
PNG = bytes.fromhex("89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c4890000000d4944415478da63f8cfc0f01f0005000201a5f645400000000049454e44ae426082")
PNG_SHA = hashlib.sha256(PNG).hexdigest()
shutil.rmtree(WD, ignore_errors=True)
os.makedirs(WD)


def boot(mft_lcn, mirr, total, bps=512, spc=8, crec=0xF6):
    b = bytearray(512)
    b[0:3], b[3:11] = b"\xeb\x52\x90", b"NTFS    "
    struct.pack_into("<H", b, 11, bps)
    b[13] = spc
    struct.pack_into("<Q", b, 0x28, total)
    struct.pack_into("<Q", b, 0x30, mft_lcn)
    struct.pack_into("<Q", b, 0x38, mirr)
    b[0x40] = crec
    b[510:512] = b"\x55\xaa"
    return b


def file_record(i):
    r = bytearray(1024)
    r[0:4] = b"FILE"
    struct.pack_into("<HH", r, 4, 0x30, 3)             # update sequence offset, count
    struct.pack_into("<H", r, 0x10, 1)
    struct.pack_into("<H", r, 0x14, 0x38)              # first attribute
    struct.pack_into("<H", r, 0x16, 1)
    struct.pack_into("<I", r, 0x18, 0x200)
    struct.pack_into("<I", r, 0x38, 0x80)              # $DATA, non-resident
    struct.pack_into("<I", r, 0x3C, 0x48)
    r[0x40] = 1
    struct.pack_into("<H", r, 0x58, 0x40)              # run list offset
    struct.pack_into("<QQ", r, 0x60, 64 * 1024, 64 * 1024)
    r[0x78:0x7C] = bytes([0x11, 0x10, 0x04, 0x00])     # one run: 16 clusters at LCN 4
    struct.pack_into("<I", r, 0x80, 0xFFFFFFFF)
    return r


def ntfs_like(size=4 << 20, png_at=2 << 20):
    img = bytearray(size)
    img[0:512] = boot(4, 2, size // 512)
    for i in range(16):
        img[4 * 4096 + i * 1024: 4 * 4096 + (i + 1) * 1024] = file_record(i)
    img[2 * 4096: 2 * 4096 + 4096] = img[4 * 4096: 5 * 4096]
    img[png_at:png_at + len(PNG)] = PNG
    return img, png_at


cases = []                                              # (name, bytes, png offset or None)
base, at = ntfs_like()
cases.append(("ntfs-like intact", bytes(base), at))
frag = bytearray(base)
frag[0:512] = boot(786432, 786440, 8_000_000)
cases.append(("ntfs fragment: MFT and mirror past the end (the reported crash)", bytes(frag), at))
for cut in [0, 1, 3, 11, 511, 512, 513, 4095, 8192, 8193, 16384, 16387, 16388, 16400, 17407, 17408, 20480] + [R.randrange(1, len(base)) for _ in range(40)]:
    cases.append((f"ntfs-like cut at {cut}", bytes(base[:cut]), at if cut >= at + len(PNG) else None))
z = bytearray(base)
z[4 * 4096: 4 * 4096 + 16384] = bytes(16384)
z[2 * 4096: 3 * 4096] = bytes(4096)
cases.append(("ntfs-like MFT and mirror zeroed", bytes(z), at))
for i in range(120):                                    # boot sector fields at random
    b = bytearray(base)
    for _ in range(R.randrange(1, 6)):
        f = R.choice([11, 12, 13, 0x28, 0x29, 0x2F, 0x30, 0x31, 0x37, 0x38, 0x3F, 0x40, 0x44])
        b[f] = R.choice([0, 1, 0x7F, 0x80, 0x81, 0xF6, 0xFF, R.randrange(256)])
    cases.append((f"ntfs-like boot fields random #{i}", bytes(b), at))
for i in range(120):                                    # MFT record bytes at random
    b = bytearray(base)
    for _ in range(R.randrange(1, 40)):
        o = 4 * 4096 + R.randrange(0, 4096)
        b[o] = R.randrange(256)
    cases.append((f"ntfs-like MFT bytes random #{i}", bytes(b), at))
for i in range(40):                                     # whole first records replaced by noise that still says FILE
    b = bytearray(base)
    for k in range(R.randrange(1, 4)):
        o = 4 * 4096 + k * 1024
        b[o + 4:o + 1024] = R.randbytes(1020)
    cases.append((f"ntfs-like FILE record noise #{i}", bytes(b), at))

# FAT16: the hand-built image from the recsort tests
here = pathlib.Path(__file__).resolve()
spec = importlib.util.spec_from_file_location("fx", here.parents[2] / "recsort" / "tests" / "test_recsort.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)
fat_path = pathlib.Path(WD) / "fat16.img"
fx.build_image(fat_path, pathlib.Path(WD))
fat = fat_path.read_bytes()
cases.append(("fat16 intact", fat, None))
for cut in [0, 1, 36, 62, 511, 512, 513, 2048, 34303, 34304, 34305] + [R.randrange(1, len(fat)) for _ in range(40)]:
    cases.append((f"fat16 cut at {cut}", fat[:cut], None))
for i in range(120):
    b = bytearray(fat)
    for _ in range(R.randrange(1, 6)):
        b[R.randrange(11, 62)] = R.choice([0, 1, 0xFF, R.randrange(256)])
    cases.append((f"fat16 boot fields random #{i}", bytes(b), None))
for i in range(60):
    b = bytearray(fat)
    for _ in range(R.randrange(1, 200)):
        b[R.randrange(512, 34304)] = R.randrange(256)       # FAT tables and root directory
    cases.append((f"fat16 FAT and root directory bytes random #{i}", bytes(b), None))

# ext4, made by the real mkfs.ext4 when it is installed (recoverx carves it as raw bytes)
ext = None
if shutil.which("mkfs.ext4"):
    ep = os.path.join(WD, "ext4.img")
    with open(ep, "wb") as f:
        f.truncate(8 << 20)
    if subprocess.run(["mkfs.ext4", "-q", "-F", ep], capture_output=True).returncode == 0:
        e = bytearray(open(ep, "rb").read())
        e[5 << 20:(5 << 20) + len(PNG)] = PNG
        ext = bytes(e)
        cases.append(("ext4 intact", ext, 5 << 20))
        for cut in [1024, 1080, 2048, 4096] + [R.randrange(1, len(ext)) for _ in range(20)]:
            cases.append((f"ext4 cut at {cut}", ext[:cut], (5 << 20) if cut >= (5 << 20) + len(PNG) else None))
        for i in range(30):
            b = bytearray(ext)
            for _ in range(R.randrange(1, 60)):
                b[R.randrange(1024, 4096)] = R.randrange(256)
            cases.append((f"ext4 superblock bytes random #{i}", bytes(b), 5 << 20))

crashes, hangs, missed, gaps, runs = [], [], [], 0, 0
img = os.path.join(WD, "case.img")
for name, data, png_at in cases:
    with open(img, "wb") as f:
        f.write(data)
    for cmd in ("info", "carve", "recover"):
        out = os.path.join(WD, "out")
        shutil.rmtree(out, ignore_errors=True)
        argv = [RX, cmd, img] + ([] if cmd == "info" else ["-o", out])
        runs += 1
        try:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=60, preexec_fn=limit)
        except subprocess.TimeoutExpired:
            hangs.append((name, cmd))
            continue
        gaps += p.stderr.count("GAP:")
        if p.returncode < 0 or p.returncode in (101, 134) or "panicked" in p.stderr:
            crashes.append((name, cmd, p.returncode, p.stderr.strip().splitlines()[-1][:160] if p.stderr.strip() else ""))
            continue
        if cmd == "carve" and png_at is not None:
            rep = os.path.join(out, "recovery_report.csv")
            found = os.path.isfile(rep) and any(r["sha256"] == PNG_SHA for r in csv.DictReader(open(rep, newline="")))
            if not found:
                missed.append(name)
print(f"seed {SEED}: {len(cases)} damaged images, {runs} runs (info, carve, recover each)")
print(f"memory limit per run: {MEM >> 20} MiB")
print(f"crashes: {len(crashes)}   hangs over 60 s: {len(hangs)}   planted PNG not carved: {len(missed)}   GAP lines printed: {gaps}")
print("ext4 images: " + ("made with mkfs.ext4" if ext else "NOT CHECKED (mkfs.ext4 not installed)"))
for c in crashes[:15]:
    print("  CRASH", c)
for h in hangs[:10]:
    print("  HANG", h)
for m in missed[:15]:
    print("  MISSED", m)
print("PASS" if not (crashes or hangs or missed) else "FAIL")
sys.exit(0 if not (crashes or hangs or missed) else 1)
