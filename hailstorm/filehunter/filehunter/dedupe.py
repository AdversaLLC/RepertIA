"""Exact duplicate detection: size -> head/tail sample -> full SHA-256.

Only files that share a size are ever read beyond their header, and only files
whose first+last 64 KB also match are hashed in full, so a folder of unique
40 GB models costs almost nothing. SHA-256 is used because Hugging Face lists
the SHA-256 of every LFS file, so hashes in the report can be checked there.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

CHUNK = 4 * 1024 * 1024
EDGE = 64 * 1024


def default_cache_path() -> str:
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    base = base or os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "filehunter", "hashes.sqlite")


class HashCache:
    """Remembers SHA-256 by (path, size, mtime) so re-runs skip re-hashing big models."""

    def __init__(self, path: str | None):
        self.db = None
        self.lock = threading.Lock()
        if not path:
            return
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self.db = sqlite3.connect(path, check_same_thread=False)
            self.db.execute("CREATE TABLE IF NOT EXISTS h (path TEXT PRIMARY KEY, size INTEGER, "
                            "mtime_ns INTEGER, sha256 TEXT)")
        except (OSError, sqlite3.Error):
            self.db = None

    def get(self, path, size, mtime_ns):
        if not self.db:
            return None
        with self.lock:
            row = self.db.execute("SELECT size, mtime_ns, sha256 FROM h WHERE path=?", (path,)).fetchone()
        return row[2] if row and row[0] == size and row[1] == mtime_ns else None

    def put(self, path, size, mtime_ns, digest):
        if not self.db:
            return
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO h VALUES (?,?,?,?)", (path, size, mtime_ns, digest))

    def close(self):
        if self.db:
            with self.lock:
                self.db.commit()
                self.db.close()
            self.db = None


def sample_hash(path: str, size: int) -> str:
    h = hashlib.blake2b(digest_size=16)
    h.update(size.to_bytes(8, "little"))
    with open(path, "rb") as f:
        h.update(f.read(EDGE))
        if size > EDGE:
            f.seek(max(EDGE, size - EDGE))
            h.update(f.read(EDGE))
    return h.hexdigest()


def sha256_file(path: str, on_bytes=None) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
            if on_bytes:
                on_bytes(len(b))
    return h.hexdigest()


class Hasher:
    def __init__(self, cache: HashCache | None = None, progress=None):
        self.cache = cache or HashCache(None)
        self.progress = progress
        self.done_bytes = 0
        self.total_bytes = 0
        self._lock = threading.Lock()

    def _tick(self, n):
        with self._lock:
            self.done_bytes += n
        if self.progress:
            self.progress.show(f"Hashing: {self.done_bytes / 2**30:.2f} / {self.total_bytes / 2**30:.2f} GB")

    def sha256(self, path: str, size: int | None = None, mtime_ns: int | None = None) -> str:
        if size is None or mtime_ns is None:
            st = os.stat(path)
            size, mtime_ns = st.st_size, st.st_mtime_ns
        digest = self.cache.get(path, size, mtime_ns)
        if digest:
            self._tick(size)
            return digest
        digest = sha256_file(path, self._tick)
        self.cache.put(path, size, mtime_ns, digest)
        return digest


def _pick_original(group):
    # keep: a copy in a reference folder, then not in a trash folder, then oldest, then shortest path
    return sorted(group, key=lambda r: (not r.in_reference, r.in_trash, r.mtime_ns, len(r.path), r.path))


def find_duplicates(records, hasher: Hasher, workers=4, hash_all=False, errors=None, reference=()):
    """Mark records in place. Files under a `reference` folder are always the ones
    kept (czkawka-style reference folders). Returns number of duplicate groups."""
    errors = errors if errors is not None else []
    refs = [os.path.normcase(os.path.abspath(p)).rstrip("\\/") + os.sep for p in reference]
    for r in records:
        r.in_reference = any(os.path.normcase(r.path).startswith(p) for p in refs)
    by_size = defaultdict(list)
    for r in records:
        r.status, r.original, r.dup_group = "unique", None, None
        if r.size > 0 and r.type not in ("cloud", "unreadable"):
            by_size[r.size].append(r)

    # 1. Hard links are one physical file seen under two names: never "duplicates".
    candidates = []
    for group in (g for g in by_size.values() if len(g) > 1):
        by_inode, unique = {}, []
        for r in group:
            try:
                st = os.stat(r.path)
                key = (st.st_dev, st.st_ino) if st.st_ino else None
            except OSError:
                key = None
            if key and key in by_inode:
                r.status, r.original = "hardlink", by_inode[key].path
                continue
            if key:
                by_inode[key] = r
            unique.append(r)
        if len(unique) > 1:
            candidates.append(unique)

    def safe(fn, r):
        try:
            return fn(r)
        except OSError as e:
            errors.append((r.path, e.strerror or str(e)))
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        # 2. Cheap sample of first + last 64 KB.
        flat = [r for g in candidates for r in g]
        samples = list(pool.map(lambda r: safe(lambda x: sample_hash(x.path, x.size), r), flat))
        by_sample = defaultdict(list)
        for r, s in zip(flat, samples):
            if s:
                by_sample[(r.size, s)].append(r)
        # 3. Full SHA-256 only where samples collide (or for every file if asked).
        to_hash = [r for g in by_sample.values() if len(g) > 1 for r in g]
        if hash_all:
            ids = {id(r) for r in to_hash}
            to_hash += [r for r in records if id(r) not in ids and r.status == "unique"
                        and r.type not in ("cloud", "unreadable", "empty")]
        hasher.total_bytes += sum(r.size for r in to_hash)
        digests = pool.map(lambda r: safe(lambda x: hasher.sha256(x.path, x.size, x.mtime_ns), r), to_hash)
        for r, d in zip(to_hash, digests):
            r.sha256 = d

    by_hash = defaultdict(list)
    for r in records:
        if r.sha256 and r.status == "unique":
            by_hash[r.sha256].append(r)
    gid = 0
    for group in by_hash.values():
        if len(group) < 2:
            continue
        gid += 1
        keep, *dups = _pick_original(group)
        keep.status, keep.dup_group = "original", gid
        for d in dups:
            d.status, d.original, d.dup_group = "duplicate", keep.path, gid
    return gid
