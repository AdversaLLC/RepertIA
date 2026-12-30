"""Recover files from raw disk images, devices or any big blob by signature carving.

How it works (the approach PhotoRec, Foremost, DMDE "RAW search" and R-Linux
"Extra Search for Known File Types" share):
  1. read the source in large chunks and look for known file headers, only at
     sector-aligned offsets by default (files start on sector/cluster boundaries,
     which removes almost all false hits);
  2. for each header, parse the format to find where that file really ends
     (structure.py) - no guessing with fixed maximum sizes;
  3. skip headers inside a file already carved (thumbnails inside JPEGs, parts of zips);
  4. identify each carved region with the normal content detector, so a carved
     zip comes out as .docx / .ots / PyTorch checkpoint etc.;
  5. name results by their location like libcarvpath/carvfs ("offset+size"), and
     either just list them (zero storage) or write them out, never twice:
     identical carved files are recognised by SHA-256.

Limits: a file that is fragmented (not stored in one contiguous run) cannot be
carved whole by signature search alone; such hits are reported as incomplete
or not at all.
"""
from __future__ import annotations

import csv
import hashlib
import io
import os
import struct
from dataclasses import dataclass

from .scanner import human
from .signatures import TYPES, _detect
from .structure import SIZERS, safetensors_size


@dataclass(frozen=True)
class CarveSig:
    key: str            # sizer key
    magic: bytes
    max_size: int


GB = 1 << 30
SIGNATURES = [
    CarveSig("gguf", b"GGUF", 1 << 40),
    CarveSig("zip", b"PK\x03\x04", 8 * GB),
    CarveSig("7z", b"7z\xbc\xaf\x27\x1c", 64 * GB),
    CarveSig("sqlite", b"SQLite format 3\x00", 64 * GB),
    CarveSig("pdf", b"%PDF-", 2 * GB),
    CarveSig("jpeg", b"\xff\xd8\xff", 256 << 20),
    CarveSig("png", b"\x89PNG\r\n\x1a\n", 256 << 20),
    CarveSig("gif", b"GIF87a", 64 << 20),
    CarveSig("gif", b"GIF89a", 64 << 20),
    CarveSig("riff", b"RIFF", 4 * GB),
    CarveSig("bmp", b"BM", 256 << 20),
]
CARVE_KEYS = sorted({s.key for s in SIGNATURES} | {"safetensors"})


class SubFile(io.RawIOBase):
    """Read-only window [start, start+size) of a larger file, usable by zipfile etc."""

    def __init__(self, f, start: int, size: int):
        self.f, self.start, self.size, self.pos = f, start, size, 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, off, whence=0):
        base = {0: 0, 1: self.pos, 2: self.size}[whence]
        self.pos = max(0, base + off)
        return self.pos

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        self.f.seek(self.start + self.pos)
        data = self.f.read(n)
        self.pos += len(data)
        return data

    def readinto(self, b):
        data = self.read(len(b))
        b[: len(data)] = data
        return len(data)


def source_size(path: str) -> int:
    with open(path, "rb") as f:
        return f.seek(0, 2)          # works for block devices too (st_size is 0 there)


@dataclass
class Carved:
    offset: int
    size: int
    sizer: str
    type: str = "unknown"
    note: str = ""
    sha256: str = ""
    status: str = "unique"           # unique | duplicate
    output: str = ""

    @property
    def carvpath(self) -> str:       # libcarvpath notation: offset+size
        return f"{self.offset}+{self.size}"


def _candidates(buf: bytes, base: int, scan_len: int, align: int, keys: set):
    out = []
    for sig in SIGNATURES:
        if sig.key not in keys:
            continue
        i = buf.find(sig.magic)
        while 0 <= i < scan_len:
            off = base + i
            if off % align == 0:
                out.append((off, sig))
            i = buf.find(sig.magic, i + 1)
    if "safetensors" in keys:        # no magic: an 8-byte length then '{"'
        i = buf.find(b'{"', 8)
        while 0 <= i < scan_len + 8:
            off = base + i - 8
            if off % align == 0 and off >= base:
                n = struct.unpack_from("<Q", buf, i - 8)[0]
                if 2 <= n <= 100 * 1024 * 1024:
                    out.append((off, CarveSig("safetensors", b"", 1 << 40)))
            i = buf.find(b'{"', i + 1)
    out.sort(key=lambda t: t[0])
    return out


def carve(source: str, out_dir: str | None = None, align: int = 512, keys=None,
          nested: bool = False, progress=None, log=print):
    keys = set(keys or CARVE_KEYS)
    total = source_size(source)
    chunk, overlap = 32 << 20, 64
    results: list[Carved] = []
    seen: dict[str, str] = {}
    next_free = 0
    with open(source, "rb") as f:
        pos = 0
        while pos < total:
            f.seek(pos)
            buf = f.read(chunk + overlap)
            if not buf:
                break
            for off, sig in _candidates(buf, pos, min(chunk, len(buf)), align, keys):
                if off < next_free and not nested:
                    continue
                limit = min(total, off + sig.max_size)
                fn = safetensors_size if sig.key == "safetensors" else SIZERS[sig.key]
                size = fn(f, off, limit)
                if not size or size < 8:
                    continue
                if off + size > total:          # header says longer than the source
                    log(f"  incomplete {sig.key} at offset {off}: needs {human(size)}, "
                        f"source ends after {human(total - off)}")
                    continue
                c = Carved(off, size, sig.key)
                sub = SubFile(f, off, size)
                head = sub.read(16 * 1024)
                c.type, c.note = _detect(sub, head, size, "")
                if c.type in ("unknown", "zeros", "empty"):
                    continue                       # structure looked valid but content didn't confirm it
                h = hashlib.sha256()
                sub.seek(0)
                while True:
                    b = sub.read(4 << 20)
                    if not b:
                        break
                    h.update(b)
                c.sha256 = h.hexdigest()
                if c.sha256 in seen:
                    c.status, c.output = "duplicate", seen[c.sha256]
                elif out_dir:
                    folder = os.path.join(out_dir, c.type)
                    os.makedirs(folder, exist_ok=True)
                    c.output = os.path.join(folder, c.carvpath + TYPES[c.type].ext)
                    sub.seek(0)
                    with open(c.output, "wb") as o:
                        while True:
                            b = sub.read(4 << 20)
                            if not b:
                                break
                            o.write(b)
                    seen[c.sha256] = c.output
                else:
                    seen[c.sha256] = c.carvpath
                results.append(c)
                if not nested:
                    next_free = off + size
            pos += chunk
            if progress:
                progress.show(f"Carving: {human(min(pos, total))} / {human(total)}, "
                              f"{len(results)} files found")
    if progress:
        progress.done()
    return results


def write_carve_report(results, path: str):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["carvpath", "offset", "size", "type", "label", "note", "sha256", "status", "output"])
        for c in results:
            w.writerow([c.carvpath, c.offset, c.size, c.type, TYPES[c.type].label, c.note,
                        c.sha256, c.status, c.output])
