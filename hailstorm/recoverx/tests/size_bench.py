"""Size-rule benchmark (the judge for docs/sdd-round2).

Builds two raw images from real files on this machine plus generated fixtures:
  zero   each file at a 4 KiB boundary, slack zero-filled
  stale  slack is zero only to the end of the 512-byte sector; the rest of the
         cluster, and 0-3 free clusters after each file, hold cluster-aligned
         MIDDLE fragments of other files (never a file start)
Some entries are "truncated heads": the first clusters of a file whose tail
was overwritten by whatever follows. Ground truth is the layout, not the tool.

A fixture counts as intact only if a second parser accepts it (Python zipfile,
wave, sqlite3, PIL): deliberately broken test vectors go to "malformed source".
Zero bytes after a file's end cannot be told from slack by any carver, so a
carved size in [n - trailing zeros, n] counts as exact and is listed as exact*.

Reports, per type: exact, wrong size, missed; and
  covered    truth files whose start lies inside a hit that began elsewhere
  lost       covered files that were not themselves recovered exact (AC3: must be 0)
  unflagged  covering hits whose report row does not say so (AC3: must be 0)
  junk       hits that start where no truth file starts (text / inner text / signature)

Usage: python3 size_bench.py RECOVERX WORKDIR [--keep]
Exit 1 if any acceptance check in docs/sdd-round2/spec.md fails."""
import bisect, collections, csv, io, os, pathlib, random, re, shutil, sqlite3, struct, subprocess, sys, time, wave, zipfile

RX, WD = sys.argv[1], pathlib.Path(sys.argv[2])
CL = 4096
RNG = random.Random(29)
REAL = {  # type -> (extensions, how many)
    "jpeg": ((".jpg", ".jpeg"), 115), "zip": ((".zip", ".jar", ".whl", ".docx", ".odt"), 160), "gif": ((".gif",), 98),
    "riff": ((".wav",), 57), "png": ((".png",), 300), "pdf": ((".pdf",), 200),
}
ROOTS = ["/usr", "/etc", "/opt", "/root/.cache"]


def is_text(b):
    try:
        b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(b) and not any((c < 0x20 and c not in (9, 10, 12, 13)) or c == 0x7F for c in b)


def magic_type(b):
    for t, m in (("jpeg", b"\xff\xd8\xff"), ("zip", b"PK\x03\x04"), ("gif", b"GIF8"), ("png", b"\x89PNG\r\n\x1a\n"), ("pdf", b"%PDF-"),
                 ("sqlite", b"SQLite format 3\0"), ("7z", b"7z\xbc\xaf\x27\x1c"), ("bmp", b"BM")):
        if b.startswith(m):
            return t
    if b[:4] == b"RIFF" and b[8:12] in (b"WAVE", b"WEBP", b"AVI "):
        return "riff"
    return None


def real_files():
    out, seen = [], collections.Counter()
    want = {e: t for t, (exts, _) in REAL.items() for e in exts}
    paths = []
    for r in ROOTS:
        for dp, dns, fns in os.walk(r):
            dns.sort()
            for fn in sorted(fns):
                e = os.path.splitext(fn)[1].lower()
                if e in want or e in (".py", ".md", ".txt", ".h", ".json"):
                    paths.append(os.path.join(dp, fn))
    RNG.shuffle(paths)
    texts = 0
    for p in paths:
        e = os.path.splitext(p)[1].lower()
        try:
            if os.path.islink(p) or not (64 <= os.path.getsize(p) <= 6 << 20):
                continue
            b = open(p, "rb").read()
        except OSError:
            continue
        if e in want:
            t = want[e]
            if seen[t] >= REAL[t][1] or magic_type(b) != t:
                continue
            seen[t] += 1
            out.append((t, "real:" + p, b))
        elif texts < 600 and is_text(b):
            texts += 1
            out.append(("text", "real:" + p, b))
    return out


def second_opinion(t, b):
    """Is this fixture a well-formed file according to a parser that is not recoverx? Returns '' or a reason."""
    try:
        if t == "zip":
            e = b.rfind(b"PK\x05\x06")
            if e < 0 or e + 22 + struct.unpack("<H", b[e + 20:e + 22])[0] != len(b):
                return "end record + comment length does not reach the end of the file"
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                if b.find(b"PK\x03\x04") != 0:
                    return "data before the first entry"
                z.infolist()
        elif t == "riff" and b[8:12] == b"WAVE":
            n = struct.unpack("<I", b[4:8])[0] + 8
            if n != len(b):
                return f"RIFF header declares {n} bytes, file has {len(b)}"
        elif t == "riff":
            n = struct.unpack("<I", b[4:8])[0] + 8
            if n != len(b):
                return f"RIFF header declares {n} bytes, file has {len(b)}"
        elif t in ("jpeg", "png", "gif", "bmp"):
            from PIL import Image
            im = Image.open(io.BytesIO(b))
            im.load()
        elif t == "sqlite":
            pg = struct.unpack(">H", b[16:18])[0]
            pg = 65536 if pg == 1 else pg
            if pg * struct.unpack(">I", b[28:32])[0] != len(b):
                return "page count does not match file size"
    except Exception as e:
        return f"second parser rejects it: {type(e).__name__}"
    return ""


def gen_models():
    out = []
    gs = lambda x: struct.pack("<Q", len(x)) + x
    r = random.Random(77)
    # GGUF v3 with a tokenizer-like string array (text inside the header) and one F32 tensor of noise
    vocab = [("tok%d " % i).encode() * (1 + i % 7) for i in range(4000)]
    kv = gs(b"general.architecture") + struct.pack("<I", 8) + gs(b"llama")
    kv += gs(b"tokenizer.ggml.tokens") + struct.pack("<IIQ", 9, 8, len(vocab)) + b"".join(gs(v) for v in vocab)
    n = 60000
    ti = gs(b"blk.0.weight") + struct.pack("<I", 1) + struct.pack("<Q", n) + struct.pack("<IQ", 0, 0)
    head = b"GGUF" + struct.pack("<IQQ", 3, 1, 2) + kv + ti
    head += bytes((-len(head)) % 32)
    out.append(("gguf", "gen:gguf-vocab-and-tensor", head + bytes(r.randrange(256) for _ in range(n * 4))))
    # safetensors: JSON header + raw tensor bytes; one with readable text inside the tensor area
    for name, body in (("noise", bytes(r.randrange(256) for _ in range(50000))), ("text-like-tensor", (b"#include <weights.h>\n" + b"lorem ipsum dolor " * 300).ljust(40960, b" "))):
        hdr = ('{"__metadata__":{"format":"pt"},"w":{"dtype":"U8","shape":[%d],"data_offsets":[0,%d]}}' % (len(body), len(body))).encode()
        hdr += b" " * ((-len(hdr)) % 8)
        out.append(("safetensors", "gen:safetensors-" + name, struct.pack("<Q", len(hdr)) + hdr + body))
    return out


# ---------- generated fixtures ----------
def _img(w, h, mode="RGB"):
    from PIL import Image
    r = random.Random(w * 7919 + h)
    im = Image.new(mode, (w, h))
    px = im.load()
    for y in range(h):
        for x in range(w):
            v = (x * 5 + y * 3 + r.randrange(40)) % 256
            px[x, y] = v if mode in ("L", "P") else ((v, (v * 2) % 256, (x ^ y) % 256) if mode == "RGB" else (v, (v * 2) % 256, (x ^ y) % 256, 30))
    return im


def gen_jpeg():
    from PIL import Image
    out = []

    def save(name, im, **kw):
        b = io.BytesIO()
        im.save(b, "JPEG", **kw)
        out.append(("jpeg", "gen:jpeg-" + name, b.getvalue()))
        return b.getvalue()

    base = save("baseline", _img(320, 240), quality=85)
    save("progressive", _img(400, 300), quality=80, progressive=True)
    save("gray", _img(200, 200, "L"), quality=70)
    save("cmyk", _img(160, 120, "CMYK"), quality=75)
    save("restart", _img(320, 200), quality=85, restart_marker_blocks=4)
    save("q100-big", _img(900, 700), quality=100, subsampling=0)
    save("comment", _img(120, 90), quality=60, comment=b"contains \xff\xd9 marker text and %%EOF and PK\x05\x06")
    thumb = io.BytesIO()
    _img(80, 60).save(thumb, "JPEG", quality=50)
    # EXIF-style APP1 holding a complete embedded JPEG (thumbnail)
    app1 = b"Exif\0\0" + b"MM\0*\0\0\0\x08\0\0" + thumb.getvalue()
    out.append(("jpeg", "gen:jpeg-embedded-thumb", base[:2] + b"\xff\xe1" + struct.pack(">H", len(app1) + 2) + app1 + base[2:]))
    out.append(("jpeg", "gen:jpeg-fill-bytes", base[:2] + b"\xff\xff\xff" + base[2:]))
    mp = io.BytesIO()
    _img(300, 200).save(mp, "MPO", save_all=True, append_images=[_img(300, 201)])
    out.append(("jpeg", "gen:jpeg-mpo-two-images", mp.getvalue()))
    return out


def gen_zip():
    out = []

    def z(name, build, **kw):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w", **kw) as f:
            build(f)
        out.append(("zip", "gen:zip-" + name, b.getvalue()))
        return b.getvalue()

    r = random.Random(5)
    blob = bytes(r.randrange(256) for _ in range(30000))
    inner = z("stored", lambda f: (f.writestr("a.txt", "hello\n" * 500), f.writestr("b.bin", blob)), compression=zipfile.ZIP_STORED)
    z("deflated", lambda f: [f.writestr(f"d/{i}.txt", f"line {i}\n" * 300) for i in range(40)], compression=zipfile.ZIP_DEFLATED)

    def commented(f):
        f.writestr("x.txt", "x" * 9000)
        f.comment = b"archive comment with PK\x05\x06 inside it " * 3

    z("comment", commented, compression=zipfile.ZIP_DEFLATED)
    z("nested-stored-zip", lambda f: (f.writestr("pad.txt", "p" * 100), f.writestr("inner.zip", inner), f.writestr("after.txt", "z" * 5000)), compression=zipfile.ZIP_STORED)
    # stored entry laid out so the inner zip starts exactly on a cluster boundary
    def aligned(f):
        name = "pad.bin"
        f.writestr(name, b"\0" * (CL - (30 + len(name)) - (30 + len("inner.zip"))))
        f.writestr("inner.zip", inner)
        f.writestr("tail.txt", "t" * 7000)

    z("nested-zip-on-cluster-boundary", aligned, compression=zipfile.ZIP_STORED)
    z("fake-end-record-in-data", lambda f: f.writestr("evil.bin", b"A" * 5000 + b"PK\x05\x06" + bytes(18) + b"B" * 5000), compression=zipfile.ZIP_STORED)
    z("docx-like", lambda f: (f.writestr("[Content_Types].xml", "<Types/>"), f.writestr("word/document.xml", "<w:document>" + "t" * 20000 + "</w:document>")), compression=zipfile.ZIP_DEFLATED)
    z("many-entries", lambda f: [f.writestr(f"{i:05d}", b"") for i in range(3000)], compression=zipfile.ZIP_STORED)
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as f:
        for i in range(66000):
            f.writestr(f"{i:05x}", b"")
    zb = bytearray(b.getvalue())
    e = zb.rfind(b"PK\x05\x06")
    zb[e + 12:e + 20] = b"\xff" * 8  # central directory size and offset: "see the zip64 record"
    zipfile.ZipFile(io.BytesIO(bytes(zb))).infolist()  # Python still reads it through the zip64 locator
    out.append(("zip", "gen:zip-zip64-deferred-offsets", bytes(zb)))
    z("forced-zip64-entry", lambda f: f.open(zipfile.ZipInfo("big"), "w", force_zip64=True).write(blob) and None, compression=zipfile.ZIP_STORED)
    return out


def gen_sqlite(tmp):
    out = []
    for name, page, wal, delete, vacuum in (("p512", 512, 0, 0, 0), ("p1024", 1024, 0, 0, 0), ("p4096", 4096, 0, 0, 0), ("p8192-freelist", 8192, 0, 1, 0),
                                            ("p65536", 65536, 0, 0, 0), ("p4096-wal", 4096, 1, 0, 0), ("p4096-vacuumed", 4096, 0, 1, 1), ("p2048-big", 2048, 0, 0, 0)):
        p = tmp / f"{name}.db"
        c = sqlite3.connect(p)
        c.execute(f"pragma page_size={page}")
        if wal:
            c.execute("pragma journal_mode=wal")
        c.execute("create table t(a integer primary key, b text, c blob)")
        r = random.Random(page)
        c.executemany("insert into t values(?,?,?)", [(i, "row %d " % i * 20, bytes(r.randrange(256) for _ in range(200))) for i in range(3000 if "big" in name else 400)])
        c.commit()
        if delete:
            c.execute("delete from t where a%2=0")
            c.commit()
        if vacuum:
            c.execute("vacuum")
        if wal:
            c.execute("pragma wal_checkpoint(truncate)")
        c.close()
        out.append(("sqlite", "gen:sqlite-" + name, p.read_bytes()))
    return out


def gen_misc(tmp):
    out = []
    for name, im, kw in (("rgb", _img(200, 150), {}), ("palette", _img(120, 80, "P"), {}), ("odd-width", _img(33, 17), {})):
        b = io.BytesIO()
        im.save(b, "BMP", **kw)
        out.append(("bmp", "gen:bmp-" + name, b.getvalue()))
    for name, kw in (("lossy", dict(quality=70)), ("lossless", dict(lossless=True))):
        b = io.BytesIO()
        _img(240, 160).save(b, "WEBP", **kw)
        out.append(("riff", "gen:webp-" + name, b.getvalue()))
    for name, n in (("even", 4000), ("odd-data-size", 4001)):
        b = io.BytesIO()
        with wave.open(b, "wb") as w:
            w.setnchannels(1), w.setsampwidth(1), w.setframerate(8000)
            w.writeframes(bytes((i * 7) % 256 for i in range(n)))
        out.append(("riff", "gen:wav-" + name, b.getvalue()))
    b = io.BytesIO()
    _img(100, 80, "P").save(b, "GIF", save_all=True, append_images=[_img(100, 81, "P").resize((100, 80)), _img(101, 80, "P").resize((100, 80))], comment=b"gif ; comment \x00\x3b")
    out.append(("gif", "gen:gif-animated-comment", b.getvalue()))
    for name, args in (("plain", []), ("solid-lzma2", ["-ms=on", "-m0=lzma2"]), ("store", ["-mx=0"]), ("enc-headers", ["-pabc", "-mhe=on"])):
        src = tmp / "7zsrc"
        src.mkdir(exist_ok=True)
        for i in range(5):
            (src / f"f{i}.txt").write_text(f"seven zip fixture {i}\n" * 400)
        a = tmp / f"{name}.7z"
        r = subprocess.run(["7z", "a", "-bd", "-y", *args, str(a), str(src)], capture_output=True)
        if r.returncode == 0:
            out.append(("7z", "gen:7z-" + name, a.read_bytes()))
    return out


# ---------- image ----------
def build(mode, files, order_seed):
    r = random.Random(order_seed)
    files = files[:]
    r.shuffle(files)
    pool = [b for _, _, b in files if len(b) > 3 * CL]
    def fragment(nbytes, sector_aligned=False):
        # a middle piece of some other file: starts at a cluster (or sector) boundary inside it, never at its start
        b = r.choice(pool)
        step = 512 if sector_aligned else CL
        o = r.randrange(1, max(2, (len(b) - 1) // step)) * step
        piece = b[o:o + nbytes]
        return piece + bytes(r.randrange(256) for _ in range(nbytes - len(piece)))
    truth = []  # (offset, size, type, name, state) state: True intact, False truncated head, str malformed source
    img = open(WD / f"{mode}.img", "wb")
    pos = 0
    for i, (t, name, b) in enumerate(files):
        intact = second_opinion(t, b) or True
        # every 12th file of a carved type (bigger than 4 clusters) loses its tail: only the head clusters survive
        if intact is True and t != "text" and len(b) > 4 * CL and i % 12 == 5:
            keep = r.randrange(1, min(4, len(b) // CL)) * CL
            b, intact = b[:keep], False
        img.write(b)
        truth.append((pos, len(b), t, name, intact))
        pos += len(b)
        pad = (-pos) % CL
        if mode == "zero" or pad == 0:
            img.write(bytes(pad))
        else:
            ram = (-pos) % 512
            img.write(bytes(ram) + fragment(pad - ram, sector_aligned=True))
        pos += pad
        if mode == "stale":
            for _ in range(r.choice((0, 0, 1, 1, 2, 3))):
                img.write(fragment(CL))
                pos += CL
    img.close()
    return truth, pos


def run(mode, truth):
    out = WD / f"out_{mode}"
    shutil.rmtree(out, ignore_errors=True)
    t0 = time.time()
    subprocess.run([RX, "carve", str(WD / f"{mode}.img"), "-o", str(out), "--align", str(CL)], capture_output=True, text=True, check=True)
    dt = time.time() - t0
    hits = {}
    for row in csv.DictReader(open(out / "recovery_report.csv", newline="")):
        m = re.match(r"(\w+)/(\d+)\+(\d+)\.(\w+)$", row["path"])
        if m:
            hits.setdefault(int(m.group(2)), []).append((int(m.group(3)), m.group(1), m.group(4), row["layout"], row["verify"]))
    # two hits can share an offset only as outer text + nothing else; keep the first, remember all rows
    rows = hits
    hits = {o: v[0] for o, v in rows.items()}
    if "--keep" not in sys.argv:
        shutil.rmtree(out, ignore_errors=True)
    return hits, dt


def score(mode, truth, hits, dt, size, data):
    starts = [t[0] for t in truth]
    per = collections.defaultdict(collections.Counter)
    problems, notes = [], []
    exact_at = set()
    for o, n, t, name, state in truth:
        h = hits.get(o)
        if state is False:
            per[t]["trunc_total"] += 1
            per[t]["trunc_larger" if h and h[0] > n else ("trunc_carved" if h else "trunc_not_carved")] += 1
            if h and h[0] > n and "end not proven" not in h[3]:
                problems.append((t, "truncated head reported larger with no flag", name, n, h[0]))
                per[t]["trunc_unflagged"] += 1
            continue
        if isinstance(state, str):
            per[t]["malformed"] += 1
            notes.append((t, "malformed source", name[-60:], state, "carved " + (str(h[0]) if h else "nothing")))
            continue
        per[t]["total"] += 1
        tz = len(data[name]) - len(data[name].rstrip(b"\0"))
        if h is None:
            per[t]["missed"] += 1
            problems.append((t, "missed", name, n, None))
        elif h[0] == n:
            per[t]["exact"] += 1
            exact_at.add(o)
        elif n - tz <= h[0] < n:
            per[t]["exact"] += 1
            per[t]["exact_star"] += 1
            exact_at.add(o)
            notes.append((t, "exact*", name[-60:], f"{n - h[0]} zero bytes after the file's end marker", ""))
        else:
            per[t]["wrong"] += 1
            problems.append((t, "wrong size", name, n, h[0]))
    covered, lost, unflagged = 0, [], []
    intact_starts = {t[0] for t in truth if t[4] is True}
    for o, (n, kind, ext, layout, verify) in hits.items():
        i = bisect.bisect_right(starts, o)
        cov = []
        while i < len(starts) and starts[i] < o + n:
            cov.append(truth[i])
            i += 1
        if not cov:
            continue
        covered += len(cov)
        lost += [(o, kind, n, c[3]) for c in cov if c[0] in intact_starts and c[0] not in exact_at]
        if kind != "text" and "other hits start inside" not in layout:
            unflagged.append((o, kind, n, layout))
    junk, junk_bytes = collections.Counter(), collections.Counter()
    for o, (n, kind, ext, layout, verify) in hits.items():
        i = bisect.bisect_left(starts, o)
        if i == len(starts) or starts[i] != o:
            k = ("inner text" if "likely file start" in layout else "text") if kind == "text" else "signature:" + kind
            junk[k] += 1
            junk_bytes[k] += n
    inner_good = sum(1 for o, h in hits.items() if "likely file start" in h[3] and o in exact_at)
    overclaim = [(o, h) for o, h in hits.items() if h[1] != "text" and "end not proven" in h[3] and h[4] == "complete"]
    print(f"\n== {mode} image: {size >> 20} MiB, {len(truth)} entries, carve {dt:.1f}s ==")
    print(f"{'type':<12} {'exact':>11} {'(exact*)':>8} {'wrong':>6} {'missed':>7} {'malformed src':>13} | truncated heads {'n':>3} {'not carved':>10} {'carved<=head':>12} {'LARGER':>6} {'unflagged':>9}")
    for t in sorted(per):
        c = per[t]
        print(f"{t:<12} {c['exact']:>5}/{c['total']:<5} {c['exact_star']:>8} {c['wrong']:>6} {c['missed']:>7} {c['malformed']:>13} | {'':>15} {c['trunc_total']:>3} {c['trunc_not_carved']:>10} {c['trunc_carved']:>12} {c['trunc_larger']:>6} {c['trunc_unflagged']:>9}")
    print(f"covered truth files: {covered} | lost (covered and not recovered exact): {len(lost)} | covering signature hits without a flag: {len(unflagged)}")
    for s_ in lost[:8]:
        print("   LOST under hit at", s_[0], s_[1], "size", s_[2], ":", s_[3][-70:])
    for u in unflagged[:5]:
        print("   UNFLAGGED", u)
    print("junk hits:", dict(junk) or 0, "| bytes:", dict(junk_bytes) or 0, "| inner text hits that are exact truth files:", inner_good)
    print("declared-size hits reported 'complete':", len(overclaim))
    for p_ in problems[:25]:
        print("  ", *p_)
    if len(problems) > 25:
        print(f"   ... {len(problems) - 25} more")
    for n_ in notes[:20]:
        print("   note:", *n_)
    return per, lost, unflagged, problems, overclaim


if __name__ == "__main__":
    shutil.rmtree(WD, ignore_errors=True)
    (WD / "tmp").mkdir(parents=True)
    files = real_files() + gen_jpeg() + gen_zip() + gen_sqlite(WD / "tmp") + gen_misc(WD / "tmp") + gen_models()
    data = {name: b for _, name, b in files}
    print("fixtures:", dict(collections.Counter(t for t, _, _ in files)), "| generated:", sum(1 for f in files if f[1].startswith("gen:")))
    res = {}
    for mode in ("zero", "stale"):
        truth, size = build(mode, files, 41)
        hits, dt = run(mode, truth)
        res[mode] = score(mode, truth, hits, dt, size, data)
    fail = []
    for mode in res:
        per, lost, unflagged, problems, overclaim = res[mode]
        bad = sum(per[t]["wrong"] + per[t]["missed"] for t in per if t != "text")
        if bad:
            fail.append(f"AC{1 if mode == 'zero' else 2}: {bad} intact non-text fixtures not byte-exact on the {mode} image")
        if lost:
            fail.append(f"AC3: {len(lost)} truth files lost under another hit on the {mode} image")
        if unflagged:
            fail.append(f"AC3: {len(unflagged)} covering hits not flagged on the {mode} image")
        tu = sum(per[t]["trunc_unflagged"] for t in per)
        if tu or overclaim:
            fail.append(f"AC4: {tu} truncated heads reported larger without a flag, {len(overclaim)} declared-size hits called complete ({mode})")
    rec = {m: res[m][0]["text"]["exact"] / max(1, res[m][0]["text"]["total"]) for m in res}
    print(f"\ntext recall: zero {100 * rec['zero']:.2f}%  stale {100 * rec['stale']:.2f}%")
    if rec["zero"] - rec["stale"] > 0.01:
        fail.append("AC5: text recall on the stale image is more than 1 point below zero-slack")
    print("\nRESULT:", "PASS" if not fail else "FAIL")
    for f in fail:
        print("  ", f)
    sys.exit(1 if fail else 0)
