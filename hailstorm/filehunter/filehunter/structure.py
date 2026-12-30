"""Structural parsers that work out where a file of a given format really ends.

Used for two jobs:
  * verifying that a found file is complete (truncated download, damaged copy);
  * carving files out of raw disk images / devices, where no file system says
    how long a file is.

Every sizer has the signature  sizer(f, start, limit) -> size | None
  f      open binary file (a disk image, a device, or the file itself)
  start  absolute offset where the file begins
  limit  absolute offset that must not be passed when scanning forward
Header-based formats (GGUF, safetensors, 7z, SQLite, BMP, RIFF) compute their
size from the header and may report a size beyond `limit`; that is how a
truncated file is recognised. Forward-scanning formats (JPEG, PNG, GIF, PDF,
ZIP when carving) return None if their end is not found before `limit`.
"""
from __future__ import annotations

import json
import struct

# ggml tensor types -> (elements per block, bytes per block); from gguf-py GGML_QUANT_SIZES
GGML_BLOCKS = {0: (1, 4), 1: (1, 2), 2: (32, 18), 3: (32, 20), 6: (32, 22), 7: (32, 24),
               8: (32, 34), 9: (32, 40), 10: (256, 84), 11: (256, 110), 12: (256, 144),
               13: (256, 176), 14: (256, 210), 15: (256, 292), 16: (256, 66), 17: (256, 74),
               18: (256, 98), 19: (256, 50), 20: (32, 18), 21: (256, 110), 22: (256, 82),
               23: (256, 136), 24: (1, 1), 25: (1, 2), 26: (1, 4), 27: (1, 8), 28: (1, 8),
               29: (256, 56), 30: (1, 2), 34: (256, 54), 35: (256, 66), 39: (32, 17),
               40: (64, 36), 41: (128, 18)}
MAX_SANE = 1 << 50          # 1 PiB: anything bigger is a misparse
_SCALAR = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?", 10: "Q", 11: "q", 12: "d"}


class GGUFReader:
    def __init__(self, f, endian: str = "<", v1: bool = False):
        self.f, self.e, self.v1 = f, endian, v1

    def read(self, n: int) -> bytes:
        b = self.f.read(n)
        if len(b) != n:
            raise EOFError
        return b

    def unpack(self, fmt: str):
        return struct.unpack(self.e + fmt, self.read(struct.calcsize(fmt)))[0]

    def count(self) -> int:
        return self.unpack("I" if self.v1 else "Q")

    def string(self, skip: bool = False):
        n = self.count()
        if n > (1 << 24):
            raise ValueError("implausible string length")
        if skip:
            self.f.seek(n, 1)
            return None
        return self.read(n).decode("utf-8", "replace")

    def value(self, vt: int):
        if vt in _SCALAR:
            return self.unpack(_SCALAR[vt])
        if vt == 8:
            return self.string()
        if vt == 9:
            item_t, n = self.unpack("I"), self.count()
            if item_t in _SCALAR:
                self.f.seek(struct.calcsize(_SCALAR[item_t]) * n, 1)
            elif item_t == 8:
                for _ in range(n):
                    self.string(skip=True)
            else:
                raise ValueError("unsupported nested array")
            return None
        raise ValueError(f"unknown GGUF value type {vt}")


def _read_at(f, off: int, n: int) -> bytes:
    f.seek(off)
    return f.read(n)


def find_forward(f, needle: bytes, start: int, limit: int, chunk: int = 8 << 20) -> int:
    """Absolute offset of the first `needle` in [start, limit), or -1."""
    pos, tail = start, b""
    while pos < limit:
        f.seek(pos)
        buf = f.read(min(chunk, limit - pos))
        if not buf:
            return -1
        data = tail + buf
        i = data.find(needle)
        if i >= 0:
            return pos - len(tail) + i
        tail = data[-(len(needle) - 1):] if len(needle) > 1 else b""
        pos += len(buf)
    return -1


# --------------------------------------------------------------------------- AI models
def gguf_size(f, start, limit):
    """Padded size: writers (llama.cpp, gguf-py) pad the last tensor to the alignment."""
    ext = gguf_extent(f, start)
    if ext is None:
        return None
    end, alignment = ext
    return (end + alignment - 1) // alignment * alignment


def gguf_extent(f, start):
    """(end of last tensor's data, alignment) relative to start, or None."""
    try:
        f.seek(start)
        if f.read(4) != b"GGUF":
            return None
        version = struct.unpack("<I", f.read(4))[0]
        if version not in (1, 2, 3):
            return None
        r = GGUFReader(f, "<", v1=(version == 1))
        n_tensors, n_kv = r.count(), r.count()
        if n_tensors > 10_000_000 or n_kv > 1_000_000:
            return None
        alignment = 32
        for _ in range(n_kv):
            key = r.string()
            val = r.value(r.unpack("I"))
            if key == "general.alignment" and isinstance(val, int) and val > 0:
                alignment = val
        end = 0
        for _ in range(n_tensors):
            r.string(skip=True)
            n_dims = r.unpack("I")
            if n_dims > 8:
                return None
            n = 1
            for _ in range(n_dims):
                n *= r.count()
            ttype, off = r.unpack("I"), r.unpack("Q")
            if ttype not in GGML_BLOCKS:
                return None
            per_block, block_bytes = GGML_BLOCKS[ttype]
            end = max(end, off + n // per_block * block_bytes)
        header = f.tell() - start
        size = (header + alignment - 1) // alignment * alignment + end
        return (size, alignment) if size < MAX_SANE else None
    except (EOFError, ValueError, struct.error, OverflowError, MemoryError, OSError):
        return None


def safetensors_size(f, start, limit):
    try:
        f.seek(start)
        head = f.read(10)
        if len(head) < 10 or head[8:10] not in (b'{"', b"{ ", b"{\n"):
            return None
        n = struct.unpack("<Q", head[:8])[0]
        if n < 2 or n > 100 * 1024 * 1024:
            return None
        f.seek(start + 8)
        meta = json.loads(f.read(n))
        ends = [v["data_offsets"][1] for k, v in meta.items()
                if k != "__metadata__" and isinstance(v, dict) and "data_offsets" in v]
        if not ends and "__metadata__" not in meta:
            return None
        return 8 + n + max(ends, default=0)
    except (ValueError, KeyError, TypeError, IndexError, struct.error, OSError):
        return None


# --------------------------------------------------------------------------- archives / dbs
def zip_size(f, start, limit):
    """Carving: find the end-of-central-directory record that belongs to this zip."""
    pos = start + 30
    while True:
        eocd = find_forward(f, b"PK\x05\x06", pos, limit)
        if eocd < 0:
            return None
        rec = _read_at(f, eocd, 22)
        if len(rec) < 22:
            return None
        cd_size, cd_off, comment = struct.unpack_from("<IIH", rec, 12)
        if cd_off == 0xFFFFFFFF or eocd - cd_size == start + cd_off:   # zip64, or offsets agree
            return eocd + 22 + comment - start
        pos = eocd + 4


def zip_size_from_tail(f, size):
    """Verification of a whole zip-based file: its EOCD sits in the last 64 KB."""
    n = min(size, 65535 + 22)
    tail = _read_at(f, size - n, n)
    i = tail.rfind(b"PK\x05\x06")
    if i < 0 or i + 22 > len(tail):
        return None
    comment = struct.unpack_from("<H", tail, i + 20)[0]
    return size - n + i + 22 + comment


def sevenzip_size(f, start, limit):
    h = _read_at(f, start, 32)
    if len(h) < 32 or h[:6] != b"7z\xbc\xaf\x27\x1c":
        return None
    off, sz = struct.unpack_from("<QQ", h, 12)
    total = 32 + off + sz
    return total if 32 < total < MAX_SANE else None


def sqlite_size(f, start, limit):
    h = _read_at(f, start, 100)
    if len(h) < 100 or h[:16] != b"SQLite format 3\x00":
        return None
    page = struct.unpack_from(">H", h, 16)[0]
    page = 65536 if page == 1 else page
    if page < 512 or page & (page - 1):
        return None
    pages = struct.unpack_from(">I", h, 28)[0]
    if pages == 0 or struct.unpack_from(">I", h, 24)[0] != struct.unpack_from(">I", h, 92)[0]:
        return None                                  # in-header page count not trustworthy
    return page * pages


# --------------------------------------------------------------------------- images / media
def png_size(f, start, limit):
    pos = start + 8
    if _read_at(f, start, 8) != b"\x89PNG\r\n\x1a\n":
        return None
    while pos + 12 <= limit:
        hdr = _read_at(f, pos, 8)
        if len(hdr) < 8:
            return None
        length, ctype = struct.unpack(">I4s", hdr)
        if not ctype.isalpha() or length > 0x7FFFFFFF:
            return None
        pos += 12 + length
        if ctype == b"IEND":
            return pos - start
    return None


_JPEG_STANDALONE = set(range(0xD0, 0xD8)) | {0x01, 0xD8}


def jpeg_size(f, start, limit, chunk=1 << 20):
    """Walk JPEG segments (skipping EXIF thumbnails), then scan entropy data for EOI."""
    if _read_at(f, start, 3) != b"\xff\xd8\xff":
        return None
    pos = start + 2
    while pos + 2 <= limit:
        m = _read_at(f, pos, min(4, limit - pos))
        if len(m) < 2 or m[0] != 0xFF:
            return None
        marker = m[1]
        if marker == 0xFF:                       # fill byte
            pos += 1
            continue
        if marker == 0xD9:
            return pos + 2 - start
        if marker in _JPEG_STANDALONE:
            pos += 2
            continue
        if len(m) < 4:
            return None
        seglen = struct.unpack(">H", m[2:4])[0]
        if seglen < 2:
            return None
        pos += 2 + seglen
        if marker != 0xDA:                       # not start-of-scan: next segment
            continue
        # entropy-coded data: find the next marker that is not stuffing or a restart
        found = None
        while pos < limit and found is None:
            buf = _read_at(f, pos, min(chunk, limit - pos))
            if len(buf) < 2:
                return None
            i = 0
            while True:
                i = buf.find(b"\xff", i)
                if i < 0 or i + 1 >= len(buf):
                    break
                nxt = buf[i + 1]
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    i += 1
                    continue
                found = pos + i
                break
            if found is None:
                pos += len(buf) - 1              # re-read a trailing 0xFF next time
        if found is None:
            return None
        pos = found
    return None


def gif_size(f, start, limit):
    h = _read_at(f, start, 13)
    if len(h) < 13 or h[:6] not in (b"GIF87a", b"GIF89a"):
        return None
    pos = start + 13
    if h[10] & 0x80:
        pos += 3 * (2 << (h[10] & 7))

    def skip_subblocks(p):
        while p < limit:
            b = _read_at(f, p, 1)
            if not b:
                return None
            p += 1 + b[0]
            if b[0] == 0:
                return p
        return None

    while pos < limit:
        b = _read_at(f, pos, 1)
        if not b:
            return None
        if b == b"\x3b":
            return pos + 1 - start
        if b == b"\x21":                          # extension
            pos = skip_subblocks(pos + 2)
        elif b == b"\x2c":                        # image descriptor
            d = _read_at(f, pos, 10)
            if len(d) < 10:
                return None
            pos += 10
            if d[9] & 0x80:
                pos += 3 * (2 << (d[9] & 7))
            pos = skip_subblocks(pos + 1)         # +1 LZW minimum code size
        else:
            return None
        if pos is None:
            return None
    return None


def bmp_size(f, start, limit):
    h = _read_at(f, start, 18)
    if len(h) < 18 or h[:2] != b"BM":
        return None
    size = struct.unpack_from("<I", h, 2)[0]
    dib = struct.unpack_from("<I", h, 14)[0]
    return size if dib in (12, 40, 52, 56, 64, 108, 124) and 26 < size < (1 << 32) else None


def riff_size(f, start, limit):
    h = _read_at(f, start, 12)
    if len(h) < 12 or h[:4] != b"RIFF" or h[8:12] not in (b"WAVE", b"WEBP", b"AVI "):
        return None
    n = struct.unpack_from("<I", h, 4)[0]
    return 8 + n if n >= 12 else None            # must hold the form type plus one chunk


def pdf_size(f, start, limit, max_scan=512 << 20):
    """End = last %%EOF before the next PDF header (incremental updates add more)."""
    if _read_at(f, start, 5) != b"%PDF-":
        return None
    stop = min(limit, start + max_scan)
    nxt = find_forward(f, b"%PDF-", start + 5, stop)
    stop = nxt if nxt > 0 else stop
    last, pos = -1, start
    while True:
        i = find_forward(f, b"%%EOF", pos, stop)
        if i < 0:
            break
        last, pos = i, i + 5
    if last < 0:
        return None
    end = last + 5
    eol = _read_at(f, end, 2)
    end += 2 if eol == b"\r\n" else 1 if eol[:1] in (b"\n", b"\r") else 0
    return end - start


SIZERS = {"gguf": gguf_size, "safetensors": safetensors_size, "zip": zip_size,
          "7z": sevenzip_size, "sqlite": sqlite_size, "png": png_size, "jpeg": jpeg_size,
          "gif": gif_size, "bmp": bmp_size, "riff": riff_size, "pdf": pdf_size}
