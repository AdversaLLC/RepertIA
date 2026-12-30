"""Walk folders/drives and identify every file by content."""
from __future__ import annotations

import fnmatch
import os
import string
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .signatures import TYPES, UNCHECKED_TYPES, detect, real_ext

IS_WIN = os.name == "nt"
POSIX_SKIP = ("/proc", "/sys", "/dev", "/run")
# Windows attributes for OneDrive/Dropbox "online-only" files: reading them would
# trigger a download, so they are listed without being opened.
_WIN_CLOUD_ATTRS = 0x1000 | 0x40000 | 0x400000   # OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS
_TRASH_MARKERS = ("/$recycle.bin/", "/.trash", "/.local/share/trash/", "/recycler/")


@dataclass
class Record:
    path: str
    size: int
    mtime_ns: int
    type: str = "unknown"
    note: str = ""
    sha256: str | None = None
    dup_group: int | None = None
    status: str = "unique"          # unique | original | duplicate | hardlink
    original: str | None = None     # for duplicates/hardlinks: the kept copy
    integrity: str = ""             # ok | truncated | damaged | suspect | '' (not checked)
    flag: str = ""                  # known | ALERT (hash-set matches)
    in_reference: bool = False

    @property
    def ftype(self):
        return TYPES[self.type]

    @property
    def ext(self) -> str:
        return real_ext(self.path)

    @property
    def ext_mismatch(self) -> bool:
        return self.type not in UNCHECKED_TYPES and self.ext not in self.ftype.exts

    @property
    def in_trash(self) -> bool:
        p = self.path.replace("\\", "/").lower()
        return any(m in p for m in _TRASH_MARKERS)

    @property
    def keep(self) -> bool:
        return self.status in ("unique", "original")


@dataclass
class ScanStats:
    files: int = 0
    bytes: int = 0
    dirs: int = 0
    errors: list = field(default_factory=list)


def default_roots(all_drives: bool) -> list[str]:
    if not all_drives:
        return [os.path.expanduser("~")]
    if IS_WIN:
        return [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
    return ["/"]


def _norm(p: str) -> str:
    return os.path.normcase(os.path.abspath(p)).rstrip("\\/") or os.sep


class Excluder:
    def __init__(self, items, default_skips=True):
        self.prefixes, self.patterns = [], []
        for it in items or []:
            if os.path.isdir(it) or not any(c in it for c in "*?["):
                self.prefixes.append(_norm(it))
            else:
                self.patterns.append(os.path.normcase(it))
        if default_skips and not IS_WIN:
            self.prefixes.extend(POSIX_SKIP)

    def __call__(self, path: str) -> bool:
        n = _norm(path)
        for p in self.prefixes:
            if n == p or n.startswith(p.rstrip("\\/") + os.sep):
                return True
        if self.patterns:
            base = os.path.basename(n)
            return any(fnmatch.fnmatch(n, pat) or fnmatch.fnmatch(base, pat) for pat in self.patterns)
        return False


def iter_files(roots, excluded=None, follow_symlinks=False, one_filesystem=False, stats=None):
    """Yield (path, stat) for every regular file under roots. Never raises on
    permission errors: they are recorded in stats.errors."""
    stats = stats or ScanStats()
    excluded = excluded or (lambda p: False)
    seen_dirs: set = set()
    for root in roots:
        root = os.path.abspath(root)
        if os.path.isfile(root):
            try:
                yield root, os.stat(root)
            except OSError as e:
                stats.errors.append((root, str(e)))
            continue
        try:
            root_dev = os.stat(root).st_dev
        except OSError as e:
            stats.errors.append((root, str(e)))
            continue
        stack = [root]
        while stack:
            d = stack.pop()
            if follow_symlinks:            # guard against symlink loops
                try:
                    st = os.stat(d)
                    key = (st.st_dev, st.st_ino)
                    if st.st_ino and key in seen_dirs:
                        continue
                    seen_dirs.add(key)
                except OSError:
                    pass
            try:
                it = os.scandir(d)
            except OSError as e:
                stats.errors.append((d, e.strerror or str(e)))
                continue
            stats.dirs += 1
            with it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=follow_symlinks):
                            if excluded(entry.path):
                                continue
                            if one_filesystem and entry.stat(follow_symlinks=follow_symlinks).st_dev != root_dev and not IS_WIN:
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=follow_symlinks):
                            if excluded(entry.path):
                                continue
                            yield entry.path, entry.stat(follow_symlinks=follow_symlinks)
                    except OSError as e:
                        stats.errors.append((entry.path, e.strerror or str(e)))


class Progress:
    """Single-line progress on stderr, throttled."""

    def __init__(self, enabled=True):
        self.enabled = enabled and sys.stderr.isatty()
        self._last = 0.0
        self._lock = threading.Lock()

    def show(self, msg: str, force=False):
        if not self.enabled:
            return
        now = time.monotonic()
        with self._lock:
            if force or now - self._last > 0.25:
                self._last = now
                sys.stderr.write("\r\x1b[K" + msg[:150])
                sys.stderr.flush()

    def done(self):
        if self.enabled:
            sys.stderr.write("\r\x1b[K")
            sys.stderr.flush()


def human(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def scan(roots, excluded=None, min_size=0, max_size=None, follow_symlinks=False,
         one_filesystem=False, include_cloud=False, workers=8, progress=None, check="models"):
    """check: 'none', 'models' (cheap header checks on model/archive files) or 'all'."""
    from . import integrity
    """Find and identify every file. Returns (records, stats)."""
    stats = ScanStats()
    progress = progress or Progress(False)
    records: list[Record] = []

    def identify(rec: Record) -> Record:
        rec.type, rec.note = detect(rec.path, rec.size)
        if check == "all" and rec.type in integrity.CHECKABLE or \
                check == "models" and rec.type in integrity.CHEAP_TYPES:
            rec.integrity, msg = integrity.check(rec.path, rec.type, rec.note, rec.size)
            if msg:
                rec.note = f"{rec.note} | {msg}" if rec.note else msg
        return rec

    batch: list[Record] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        def flush():
            records.extend(pool.map(identify, batch))
            batch.clear()

        for path, st in iter_files(roots, excluded, follow_symlinks, one_filesystem, stats):
            size = st.st_size
            if size < min_size or (max_size is not None and size > max_size):
                continue
            rec = Record(path, size, getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9)))
            stats.files += 1
            stats.bytes += size
            if not include_cloud and getattr(st, "st_file_attributes", 0) & _WIN_CLOUD_ATTRS:
                rec.type, rec.note = "cloud", "skipped so it is not downloaded"
                records.append(rec)
                continue
            batch.append(rec)
            if len(batch) >= 256:
                flush()
                progress.show(f"Scanned {stats.files:,} files ({human(stats.bytes)}) in {stats.dirs:,} folders ...")
        flush()
    progress.done()
    return records, stats
