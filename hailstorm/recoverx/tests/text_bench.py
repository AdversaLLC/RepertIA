"""Text-carving benchmark on real files (the judge for docs/RSI_ROUND_1.md).

Builds a raw image from real files found on this machine (source code, docs,
ELF programs, shared libraries, gzip, PNG), each at a 4 KiB boundary with zero
slack, in a seeded order. Ground truth is the layout, not the tool.

A file counts as "text truth" if its bytes are valid UTF-8 with no control
bytes other than tab, LF, FF, CR. For each text-rule variant it reports:
  recall     text-truth files carved byte-exact at their offset
  junk       carved text hits that do NOT start at a text-truth file's offset
  ext        carved files of a known type (py md sh json xml html c) given the right extension

Usage: python3 text_bench.py RECOVERX WORKDIR [MAX_MIB]"""
import os, pathlib, random, shutil, subprocess, sys, time

RX, WD = sys.argv[1], pathlib.Path(sys.argv[2])
MAX = (int(sys.argv[3]) if len(sys.argv) > 3 else 192) << 20
VARIANTS = [(8, 0), (16, 0), (1, 0), (64, 0), (64, 2), (256, 2), (256, 4), (1024, 4)]
EXT_TRUTH = {".py": "py", ".md": "md", ".sh": "sh", ".json": "json", ".xml": "xml", ".html": "html", ".c": "c", ".h": "c"}
ROOTS = ["/usr/share/doc", "/usr/lib/python3", "/usr/lib/python3.12", "/usr/local/lib/python3.13", "/usr/share/man",
         "/usr/bin", "/usr/lib/x86_64-linux-gnu", "/usr/share/pixmaps", "/usr/share/icons", "/usr/include", "/etc"]


def is_text(b):
    if not b:
        return False
    try:
        b.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return not any((c < 0x20 and c not in (9, 10, 12, 13)) or c == 0x7F for c in b)


def collect():
    files = []
    for r in ROOTS:
        for dp, dns, fns in os.walk(r):
            dns.sort()
            for fn in sorted(fns):
                p = os.path.join(dp, fn)
                try:
                    if os.path.islink(p) or not os.path.isfile(p) or not (0 < os.path.getsize(p) <= 4 << 20):
                        continue
                except OSError:
                    continue
                files.append(p)
    random.Random(11).shuffle(files)
    return files


def build():
    shutil.rmtree(WD, ignore_errors=True)
    WD.mkdir(parents=True)
    truth, size = [], 0
    with open(WD / "bench.img", "wb") as img:
        for p in collect():
            try:
                b = open(p, "rb").read()
            except OSError:
                continue
            if size + len(b) > MAX:
                break
            truth.append((size, len(b), p, is_text(b)))
            img.write(b)
            img.write(bytes((-len(b)) % 4096))
            size += len(b) + (-len(b)) % 4096
    return truth, size


def run(truth, tmin, lines):
    out = WD / f"out_{tmin}_{lines}"
    t0 = time.time()
    subprocess.run([RX, "carve", str(WD / "bench.img"), "-o", str(out), "--align", "4096", "--text-min", str(tmin), "--text-lines", str(lines)],
                   capture_output=True, text=True, check=True)
    dt = time.time() - t0
    text_at = {o: (n, p) for o, n, p, t in truth if t}
    starts = sorted(o for o, _, _, _ in truth)
    # read the report, not the folder: identical files are recorded as "duplicate" and written once
    import csv, re
    hits = {}
    for row in csv.DictReader(open(out / "recovery_report.csv", newline="")):
        m = re.match(r"text/(\d+)\+(\d+)\.(\w+)$", row["path"])
        if m:
            hits[int(m.group(1))] = (int(m.group(2)), m.group(3))
    exact = sum(1 for o, (n, _) in text_at.items() if o in hits and hits[o][0] == n)
    junk = [o for o in hits if o not in text_at]
    junk_bytes = sum(hits[o][0] for o in junk)
    known = [(o, EXT_TRUTH[pathlib.Path(p).suffix]) for o, (n, p) in text_at.items() if pathlib.Path(p).suffix in EXT_TRUTH and o in hits]
    ext_ok = sum(1 for o, e in known if hits[o][1] == e)
    carvable = sum(1 for o, (n, _) in text_at.items() if n >= tmin)
    shutil.rmtree(out, ignore_errors=True)
    return dict(tmin=tmin, lines=lines, exact=exact, total=len(text_at), carvable=carvable, junk=len(junk), junk_bytes=junk_bytes,
                ext_ok=ext_ok, ext_n=len(known), secs=dt, junk_offsets=junk[:400])


if __name__ == "__main__":
    truth, size = build()
    nt = sum(1 for t in truth if t[3])
    print(f"image {size >> 20} MiB, {len(truth)} files, {nt} text-truth files, {len(truth) - nt} binary files")
    print(f"{'min':>5} {'lines':>5} {'recall':>14} {'junk hits':>10} {'junk KiB':>9} {'precision':>9} {'ext right':>12} {'secs':>6}")
    best = None
    for tmin, lines in VARIANTS:
        r = run(truth, tmin, lines)
        prec = r["exact"] / max(1, r["exact"] + r["junk"])
        print(f"{tmin:>5} {lines:>5} {r['exact']:>6}/{r['total']:<6} {r['junk']:>10} {r['junk_bytes'] >> 10:>9} {100 * prec:>8.1f}% {r['ext_ok']:>5}/{r['ext_n']:<5} {r['secs']:>6.1f}")
        if (tmin, lines) == VARIANTS[0]:
            first = r
    # where does the junk come from (incumbent rule)?
    import bisect, collections
    starts = [t[0] for t in truth]
    kinds = collections.Counter()
    for o in first["junk_offsets"]:
        t = truth[bisect.bisect_right(starts, o) - 1]
        kinds[(pathlib.Path(t[2]).suffix or "(no ext)", "file start" if t[0] == o else "inside")] += 1
    print("junk sources at the default rule (first 400):", kinds.most_common(8))
