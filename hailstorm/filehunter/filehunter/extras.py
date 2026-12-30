"""Extra hunt features: known/alert hash sets, reversible duplicate quarantine,
empty folders and visually similar images."""
from __future__ import annotations

import csv
import hashlib
import os
import re
import shutil
from concurrent.futures import ThreadPoolExecutor

from .dedupe import sha256_file
from .scanner import Excluder

_HEX = re.compile(r"\b[0-9a-fA-F]{64}\b|\b[0-9a-fA-F]{40}\b|\b[0-9a-fA-F]{32}\b")
_ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}


# --------------------------------------------------------------------------- hash sets
def load_hash_sets(paths) -> dict:
    """Read hashes from any text list: sha256sum/md5sum output, CSV (NSRL-style), plain lists."""
    sets = {"md5": set(), "sha1": set(), "sha256": set()}
    for p in paths or []:
        with open(p, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                for h in _HEX.findall(line):
                    sets[_ALGO_BY_LEN[len(h)]].add(h.lower())
    return {k: v for k, v in sets.items() if v}


def digests(path: str, algos) -> dict:
    hs = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as f:
        while True:
            b = f.read(4 << 20)
            if not b:
                break
            for h in hs.values():
                h.update(b)
    return {a: h.hexdigest() for a, h in hs.items()}


def apply_hash_sets(records, known: dict, alert: dict, hasher, workers=4, errors=None) -> tuple[int, int]:
    """Mark records whose hash is in a known-file set (ignored, like FTK KFF / NSRL)
    or an alert set (flagged). Returns (known_count, alert_count)."""
    errors = errors if errors is not None else []
    algos = sorted(set(known) | set(alert))
    if not algos:
        return 0, 0
    todo = [r for r in records if r.size > 0 and r.type not in ("cloud", "unreadable")]

    def work(r):
        try:
            need = [a for a in algos if not (a == "sha256" and r.sha256)]
            d = digests(r.path, need) if need else {}
            if r.sha256:
                d["sha256"] = r.sha256
            elif "sha256" in d:
                r.sha256 = d["sha256"]
                hasher.cache.put(r.path, r.size, r.mtime_ns, r.sha256)
            return r, d
        except OSError as e:
            errors.append((r.path, e.strerror or str(e)))
            return r, {}

    n_known = n_alert = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for r, d in pool.map(work, todo):
            if any(d.get(a) in alert.get(a, ()) for a in d):
                r.flag = "ALERT"
                n_alert += 1
            elif any(d.get(a) in known.get(a, ()) for a in d):
                r.flag = "known"
                n_known += 1
    return n_known, n_alert


def write_hash_list(records, path: str) -> int:
    """sha256sum-compatible list (check later with: sha256sum -c hashes.sha256)."""
    n = 0
    with open(path, "w", encoding="utf-8") as fh:
        for r in records:
            if r.sha256:
                fh.write(f"{r.sha256}  {r.path}\n")
                n += 1
    return n


# --------------------------------------------------------------------------- quarantine
MANIFEST = "quarantine-manifest.csv"


def _rel_for(path: str) -> str:
    drive, rest = os.path.splitdrive(os.path.abspath(path))
    return os.path.join(drive.replace(":", "").replace("\\", "_").strip("_/") or "root", rest.lstrip("\\/"))


def quarantine(records, qdir: str, log=print) -> int:
    """Move exact duplicates (never the kept original) into qdir, recording every move
    so --undo-quarantine can put them back. Each file is re-hashed right before it
    is moved, so nothing is moved on stale information."""
    qdir = os.path.abspath(qdir)
    os.makedirs(qdir, exist_ok=True)
    mpath = os.path.join(qdir, MANIFEST)
    new = not os.path.exists(mpath)
    moved = 0
    with open(mpath, "a", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["original_path", "quarantined_path", "sha256", "kept_copy"])
        for r in records:
            if r.status != "duplicate" or not r.sha256 or not os.path.exists(r.original or ""):
                continue
            try:
                if sha256_file(r.path) != r.sha256 or sha256_file(r.original) != r.sha256:
                    log(f"changed since scan, left alone: {r.path}")
                    continue
                target = os.path.join(qdir, _rel_for(r.path))
                os.makedirs(os.path.dirname(target), exist_ok=True)
                if os.path.exists(target):
                    log(f"already in quarantine, left alone: {r.path}")
                    continue
                shutil.move(r.path, target)
                w.writerow([r.path, target, r.sha256, r.original])
                fh.flush()
                moved += 1
            except OSError as e:
                log(f"ERROR moving {r.path}: {e}")
    return moved


def undo_quarantine(qdir: str, log=print) -> int:
    mpath = os.path.join(os.path.abspath(qdir), MANIFEST)
    with open(mpath, newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    restored, left = 0, []
    for row in rows:
        src, dst = row["quarantined_path"], row["original_path"]
        if not os.path.exists(src):
            continue
        if os.path.exists(dst):
            log(f"something already exists at {dst}; kept quarantined copy {src}")
            left.append(row)
            continue
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(src, dst)
        restored += 1
    with open(mpath, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, ["original_path", "quarantined_path", "sha256", "kept_copy"])
        w.writeheader()
        w.writerows(left)
    return restored


# --------------------------------------------------------------------------- empty folders
def empty_folders(roots, excluded=None) -> list[str]:
    """Folders that contain no files at any depth (czkawka-style)."""
    excluded = excluded or Excluder([])
    out = []
    for root in roots:
        has_files: dict[str, bool] = {}
        for dirpath, dirnames, filenames in os.walk(root, topdown=False, onerror=lambda e: None):
            if excluded(dirpath):
                has_files[dirpath] = True
                continue
            full = bool(filenames) or any(has_files.get(os.path.join(dirpath, d), True) for d in dirnames)
            has_files[dirpath] = full
            if not full and os.path.abspath(dirpath) != os.path.abspath(root):
                out.append(dirpath)
    return sorted(out)


# --------------------------------------------------------------------------- similar images
IMAGE_TYPES = {"jpeg", "png", "gif", "webp", "bmp", "tiff"}


def _dhash(path: str):
    from PIL import Image
    with Image.open(path) as im:
        im = im.convert("L").resize((9, 8))
        px = list(im.getdata())
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | (px[row * 9 + col] > px[row * 9 + col + 1])
    return bits


def similar_images(records, max_distance=6, workers=4, limit=50_000):
    """Group visually similar images (resized, recompressed, lightly edited) by a
    64-bit difference hash. Exact duplicates are handled elsewhere; this finds
    near-duplicates. Needs Pillow; returns None if it is missing."""
    try:
        import PIL  # noqa: F401
    except ImportError:
        return None
    imgs = [r for r in records if r.type in IMAGE_TYPES and r.keep][:limit]

    def h(r):
        try:
            return r, _dhash(r.path)
        except Exception:     # unreadable/corrupt image: skip it
            return r, None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        hashed = [(r, v) for r, v in pool.map(h, imgs) if v is not None]
    parent = list(range(len(hashed)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    # Small sets: compare every pair. Large sets: split the 64-bit hash into 8 bytes;
    # two hashes differing in <= 6 bits leave at least 2 bytes identical, so only
    # images sharing a byte value in the same position need comparing (no misses).
    n = len(hashed)
    if n <= 6000 or max_distance > 7:
        pairs = ((i, j) for i in range(n) for j in range(i + 1, n))
    else:
        bands = {}
        for i, (_, v) in enumerate(hashed):
            for b in range(8):
                bands.setdefault((b, (v >> (8 * b)) & 0xFF), []).append(i)
        pairs = ((a, c) for idx in bands.values() for k, a in enumerate(idx) for c in idx[k + 1:])
    for i, j in pairs:
        if bin(hashed[i][1] ^ hashed[j][1]).count("1") <= max_distance:
            parent[find(i)] = find(j)
    groups = {}
    for i, (r, _) in enumerate(hashed):
        groups.setdefault(find(i), []).append(r)
    return [g for g in groups.values() if len(g) > 1]
