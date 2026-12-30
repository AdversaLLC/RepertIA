# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors (custodian, 2026-12-28)
"""Structural validation of a file whose type is already known.

Result vocabulary (fixed, from the lab's acceptance criteria):
  complete     header and trailer/structure parse end to end
  header-size  the header states a size and the file has at least that many
               bytes, but nothing proves the tail (GGUF, safetensors, HDF5)
  truncated    valid start, body ends early (classic carve of a fragmented file)
  damaged      structure present but internally inconsistent (bad CRC, bad xref)
  not checkable no parser for this type here

A passing structural check proves syntax, not content. Callers record the
tool used and the first error line so the report can quote it.
"""
from __future__ import annotations

import shutil
import struct
import zipfile
import zlib
from pathlib import Path

COMPLETE, HEADER_SIZE, TRUNCATED, DAMAGED, NOT_CHECKABLE = (
    "complete", "header-size", "truncated", "damaged", "not checkable")


def _result(status: str, tool: str, detail: str = "") -> dict:
    return {"structure": status, "validation_tool": tool, "validation_detail": detail[:200]}


def check(path: Path, t: str, run=None) -> dict:
    """`run` is Case.run for logging external commands; may be None."""
    size = path.stat().st_size
    fn = _CHECKS.get(t)
    if fn is None:
        return _result(NOT_CHECKABLE, "-", "no structural parser for this type")
    try:
        return fn(path, size, run)
    except Exception as e:  # a parser crash is itself a finding
        return _result(DAMAGED, "python", f"parser error: {type(e).__name__}: {e}")


# -- images ----------------------------------------------------------------

def _jpeg(path, size, run):
    with open(path, "rb") as fh:
        head = fh.read(3)
        fh.seek(max(0, size - 2))
        tail = fh.read(2)
    if head != b"\xff\xd8\xff":
        return _result(DAMAGED, "python", "no SOI marker")
    # Full decode with Pillow when available (verify() alone does not decode pixels)
    try:
        from PIL import Image
        with Image.open(path) as im:
            im.load()
        decoded = True
    except ImportError:
        decoded = None
    except Exception as e:
        return _result(TRUNCATED if "truncated" in str(e).lower() or "premature" in str(e).lower() else DAMAGED,
                       "pillow", str(e))
    if tail != b"\xff\xd9":
        return _result(TRUNCATED, "pillow" if decoded else "python", "no EOI marker at end of file")
    if decoded is None and run and shutil.which("jpeginfo"):
        cp = run(["jpeginfo", "-c", str(path)])
        if cp.returncode != 0:
            return _result(TRUNCATED if "Premature" in cp.stdout else DAMAGED, "jpeginfo", cp.stdout.strip())
        return _result(COMPLETE, "jpeginfo")
    return _result(COMPLETE, "pillow" if decoded else "python", "SOI and EOI present" if decoded is None else "decoded")


def _png(path, size, run):
    with open(path, "rb") as fh:
        data = fh.read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return _result(DAMAGED, "python", "bad signature")
    pos, saw_iend, first = 8, False, None
    while pos + 8 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8]
        if first is None:
            first = ctype
        if pos + 12 + ln > len(data):
            return _result(TRUNCATED, "python", f"chunk {ctype!r} runs past end of file")
        crc = struct.unpack(">I", data[pos + 8 + ln:pos + 12 + ln])[0]
        if zlib.crc32(data[pos + 4:pos + 8 + ln]) & 0xFFFFFFFF != crc:
            return _result(DAMAGED, "python", f"CRC mismatch in chunk {ctype!r}")
        pos += 12 + ln
        if ctype == b"IEND":
            saw_iend = True
            break
    if first != b"IHDR":
        return _result(DAMAGED, "python", "first chunk is not IHDR")
    if not saw_iend:
        return _result(TRUNCATED, "python", "no IEND chunk")
    return _result(COMPLETE, "python", "all chunk CRCs ok, IEND present")


def _gif(path, size, run):
    with open(path, "rb") as fh:
        fh.seek(max(0, size - 1))
        last = fh.read(1)
    return _result(COMPLETE if last == b";" else TRUNCATED, "python", "" if last == b";" else "no GIF trailer 0x3B")


# -- documents -------------------------------------------------------------

def _pdf(path, size, run):
    with open(path, "rb") as fh:
        fh.seek(max(0, size - 2048))
        tail = fh.read()
    has_eof = b"%%EOF" in tail
    if run and shutil.which("qpdf"):
        cp = run(["qpdf", "--check", str(path)])
        # qpdf exit: 0 ok, 2 errors, 3 warnings only
        if cp.returncode == 0:
            return _result(COMPLETE, "qpdf", "syntactically correct")
        if cp.returncode == 3:
            return _result(COMPLETE if has_eof else TRUNCATED, "qpdf", "warnings: " + (cp.stderr or cp.stdout).strip().splitlines()[0] if (cp.stderr or cp.stdout).strip() else "warnings")
        first = ((cp.stderr or cp.stdout).strip().splitlines() or ["error"])[0]
        return _result(TRUNCATED if not has_eof else DAMAGED, "qpdf", first)
    try:
        from pypdf import PdfReader
        r = PdfReader(str(path), strict=False)
        n = len(r.pages)
        if not has_eof:
            return _result(TRUNCATED, "pypdf", f"{n} pages parsed but no %%EOF")
        return _result(COMPLETE, "pypdf", f"{n} pages")
    except ImportError:
        return _result(COMPLETE if has_eof else TRUNCATED, "python", "%%EOF present" if has_eof else "no %%EOF")
    except Exception as e:
        return _result(TRUNCATED if not has_eof else DAMAGED, "pypdf", str(e))


def _zipfamily(path, size, run):
    try:
        with zipfile.ZipFile(path) as z:
            bad = z.testzip()
    except zipfile.BadZipFile as e:
        return _result(TRUNCATED, "zipfile", f"{e} (central directory missing is typical of a truncated carve)")
    if bad:
        return _result(DAMAGED, "zipfile", f"CRC failed for member {bad}")
    return _result(COMPLETE, "zipfile", "all member CRCs ok")


def _ole(path, size, run):
    if size < 1536:
        return _result(DAMAGED, "python", "below the 1536-byte OLE minimum")
    try:
        import olefile  # type: ignore
    except ImportError:
        return _result(NOT_CHECKABLE, "-", "olefile not installed; header only")
    try:
        with olefile.OleFileIO(str(path)) as o:
            streams = o.listdir()
        return _result(COMPLETE, "olefile", f"{len(streams)} streams")
    except Exception as e:
        return _result(DAMAGED, "olefile", str(e))


def _rtf(path, size, run):
    with open(path, "rb") as fh:
        data = fh.read()
    depth = data.count(b"{") - data.count(b"}")
    return _result(COMPLETE if depth == 0 else TRUNCATED, "python", f"brace depth {depth}")


# -- archives / containers ---------------------------------------------------

def _gzip(path, size, run):
    import gzip
    try:
        with gzip.open(path, "rb") as g:
            while g.read(1 << 20):
                pass
        return _result(COMPLETE, "gzip", "stream inflated to end")
    except EOFError:
        return _result(TRUNCATED, "gzip", "unexpected end of stream")
    except Exception as e:
        return _result(DAMAGED, "gzip", str(e))


def _sevenz(path, size, run):
    with open(path, "rb") as fh:
        h = fh.read(32)
    next_off, next_size = struct.unpack("<QQ", h[12:28])
    need = 32 + next_off + next_size
    if size < need:
        return _result(TRUNCATED, "python", f"header says {need} bytes, file has {size}")
    return _result(HEADER_SIZE, "python", "size from header; members not decompressed")


def _rar(path, size, run):
    with open(path, "rb") as fh:
        fh.seek(max(0, size - 64))
        tail = fh.read()
    # RAR4 end block C4 3D 7B 00 40 07 00 ; RAR5 end header type 5 — approximated by presence of 0x03 end marker
    if b"\xc4\x3d\x7b\x00\x40\x07\x00" in tail:
        return _result(COMPLETE, "python", "RAR4 end-of-archive block present")
    return _result(HEADER_SIZE, "python", "signature ok; end block not confirmed (RAR5 needs a walker)")


def _tar(path, size, run):
    import tarfile
    try:
        with tarfile.open(path) as t:
            names = t.getnames()
        return _result(COMPLETE, "tarfile", f"{len(names)} members")
    except Exception as e:
        return _result(TRUNCATED if "unexpected end" in str(e).lower() else DAMAGED, "tarfile", str(e))


# -- databases / models ------------------------------------------------------

def _sqlite(path, size, run):
    with open(path, "rb") as fh:
        h = fh.read(100)
    ps = struct.unpack(">H", h[16:18])[0]
    page = 65536 if ps == 1 else ps
    if page < 512 or page > 65536 or (page & (page - 1)):
        return _result(DAMAGED, "python", f"page size {page} not a power of two in 512..65536")
    pages = struct.unpack(">I", h[28:32])[0]
    if pages and size < pages * page:
        return _result(TRUNCATED, "python", f"header says {pages} pages of {page} B = {pages*page}, file has {size}")
    if run and shutil.which("sqlite3"):
        cp = run(["sqlite3", "-readonly", str(path), "PRAGMA integrity_check;"])
        ok = cp.stdout.strip() == "ok"
        return _result(COMPLETE if ok else DAMAGED, "sqlite3", cp.stdout.strip().splitlines()[0] if cp.stdout.strip() else cp.stderr.strip()[:120])
    return _result(HEADER_SIZE, "python", "page count matches; integrity_check not run (sqlite3 absent)")


def _gguf(path, size, run):
    with open(path, "rb") as fh:
        h = fh.read(24)
    ver, n_tensors, n_kv = struct.unpack("<IQQ", h[4:24])
    if ver not in (1, 2, 3):
        return _result(DAMAGED, "python", f"unknown GGUF version {ver}")
    if n_tensors > 1_000_000 or n_kv > 1_000_000:
        return _result(DAMAGED, "python", "implausible tensor/kv counts")
    return _result(HEADER_SIZE, "python", f"v{ver}, {n_tensors} tensors, {n_kv} kv; tail unproven")


def _safetensors(path, size, run):
    import json
    with open(path, "rb") as fh:
        n = struct.unpack("<Q", fh.read(8))[0]
        hdr = fh.read(n)
    try:
        meta = json.loads(hdr)
    except Exception as e:
        return _result(DAMAGED, "python", f"header JSON: {e}")
    end = 0
    for k, v in meta.items():
        if k == "__metadata__":
            continue
        end = max(end, v.get("data_offsets", [0, 0])[1])
    need = 8 + n + end
    if size < need:
        return _result(TRUNCATED, "python", f"tensors need {need} bytes, file has {size}")
    return _result(COMPLETE if size == need else HEADER_SIZE, "python", f"{len(meta)} tensors; expected {need} bytes")


def _hdf5(path, size, run):
    return _result(HEADER_SIZE, "python", "HDF5 superblock present; not walked")


def _pytorch(path, size, run):
    return _zipfamily(path, size, run)


# -- media -------------------------------------------------------------------

def _mp4(path, size, run):
    boxes, pos = [], 0
    with open(path, "rb") as fh:
        while pos + 8 <= size and len(boxes) < 64:
            fh.seek(pos)
            h = fh.read(16)
            if len(h) < 8:
                break
            ln = struct.unpack(">I", h[:4])[0]
            typ = h[4:8]
            if ln == 1:
                ln = struct.unpack(">Q", h[8:16])[0]
            elif ln == 0:
                ln = size - pos
            boxes.append(typ)
            if ln < 8:
                return _result(DAMAGED, "python", f"box {typ!r} with length {ln}")
            pos += ln
    if b"moov" not in boxes:
        return _result(TRUNCATED, "python", "moov atom not found (index box missing: carve ended before it)")
    if pos != size:
        return _result(TRUNCATED, "python", f"last box ends at {pos}, file is {size}")
    return _result(COMPLETE, "python", "box walk reaches end; moov present")


def _mp3(path, size, run):
    with open(path, "rb") as fh:
        data = fh.read(min(size, 1 << 20))
    pos = 0
    if data[:3] == b"ID3":
        sz = data[6:10]
        pos = 10 + ((sz[0] << 21) | (sz[1] << 14) | (sz[2] << 7) | sz[3])
    frames = 0
    while pos + 4 <= len(data) and frames < 5:
        if data[pos] == 0xFF and (data[pos + 1] & 0xE0) == 0xE0:
            frames += 1
            pos += 417  # a typical 128 kbps frame; good enough to confirm sync pattern
        else:
            pos += 1
    if frames >= 3:
        return _result(HEADER_SIZE, "python", f"{frames} frame syncs found; stream end not verified")
    return _result(DAMAGED, "python", "no consistent MPEG frame sync")


def _riff(path, size, run):
    with open(path, "rb") as fh:
        h = fh.read(12)
    ln = struct.unpack("<I", h[4:8])[0] + 8
    if size < ln:
        return _result(TRUNCATED, "python", f"RIFF header says {ln} bytes, file has {size}")
    return _result(COMPLETE if size == ln else HEADER_SIZE, "python", f"RIFF size {ln}")


# -- DOS-era formats -----------------------------------------------------------

def _voc(path, size, run):
    data = path.read_bytes()
    if size < 26:
        return _result(TRUNCATED, "python", "header is 26 bytes")
    pos, ver, chk = struct.unpack("<HHH", data[20:26])
    if (~ver + 0x1234) & 0xFFFF != chk:
        return _result(DAMAGED, "python", "version checksum mismatch")
    blocks = 0
    while pos < size:
        if data[pos] == 0:
            extra = size - pos - 1
            return _result(COMPLETE, "python", f"{blocks} blocks, terminator present" + (f", {extra} bytes after it" if extra else ""))
        if data[pos] > 9:
            return _result(DAMAGED, "python", f"unknown block type {data[pos]} at {pos}")
        if pos + 4 > size:
            break
        pos += 4 + int.from_bytes(data[pos + 1:pos + 4], "little")
        blocks += 1
    # the terminator may be left out when the last block ends exactly at the end of the file
    if pos == size and blocks:
        return _result(HEADER_SIZE, "python", f"{blocks} blocks reach the end, no terminator")
    return _result(TRUNCATED, "python", f"block {blocks} runs past end of file")


def _lzh(path, size, run):
    data, pos, members = path.read_bytes(), 0, 0
    while pos < size and data[pos] != 0:
        h = data[pos:pos + 21]
        if len(h) < 21:
            return _result(TRUNCATED, "python", f"member {members + 1}: header cut")
        if h[2:5] != b"-lh" or h[6:7] != b"-":
            return _result(DAMAGED, "python", f"no member header at {pos}")
        if h[20] != 0:
            return _result(HEADER_SIZE, "python", f"header level {h[20]}: not walked")
        end = pos + 2 + h[0]
        if end > size:
            return _result(TRUNCATED, "python", f"member {members + 1}: header cut")
        if sum(data[pos + 2:end]) & 0xFF != h[1]:
            return _result(DAMAGED, "python", f"member {members + 1}: header checksum mismatch")
        pos = end + struct.unpack("<I", h[7:11])[0]
        if pos > size:
            return _result(TRUNCATED, "python", f"member {members + 1} runs past end of file")
        members += 1
    if pos >= size:
        return _result(HEADER_SIZE, "python", f"{members} members, no end mark")
    return _result(COMPLETE, "python", f"{members} members, header checksums ok, end mark present; data not decompressed")


def _dosmz(path, size, run):
    with open(path, "rb") as fh:
        h = fh.read(28)
    if len(h) < 28:
        return _result(TRUNCATED, "python", "MZ header cut")
    last, pages, _rel, par = struct.unpack("<4H", h[2:10])
    need = pages * 512 - ((512 - last) if last else 0)
    if last > 511 or pages == 0 or par * 16 > need:
        return _result(DAMAGED, "python", "implausible MZ header")
    if size < need:
        return _result(TRUNCATED, "python", f"MZ header says {need} bytes, file has {size}")
    return _result(HEADER_SIZE, "python", f"MZ image {need} bytes" + (f", {size - need} bytes appended" if size > need else ""))


def _pcxlib(path, size, run):
    """Genus PCX library: 128-byte header, then 26-byte entries (flag, name[13], offset, size, DOS date and time).
    Layout read from 131 sample files; the first entry's offset ends the directory."""
    data = path.read_bytes()
    if size < 154:
        return _result(TRUNCATED, "python", "directory cut")
    first = struct.unpack("<I", data[142:146])[0]
    if first < 154 or (first - 128) % 26:
        return _result(DAMAGED, "python", f"first member offset {first} does not fit the directory")
    if first > size:
        return _result(TRUNCATED, "python", "directory cut")
    n, expected = (first - 128) // 26, first
    for i in range(n):
        off, ln = struct.unpack("<II", data[142 + 26 * i:150 + 26 * i])
        if off != expected:
            return _result(DAMAGED, "python", f"member {i + 1} starts at {off}, expected {expected}")
        expected = off + ln
        if expected > size:
            return _result(TRUNCATED, "python", f"member {i + 1} of {n} runs past end of file")
    return _result(COMPLETE if expected == size else HEADER_SIZE, "python", f"{n} members, contiguous to {expected}")


# -- text --------------------------------------------------------------------

def _text(path, size, run):
    with open(path, "rb") as fh:
        b = fh.read(65536)
    try:
        b.decode("utf-8")
        return _result(COMPLETE, "python", "valid UTF-8 (text has no structure to prove more)")
    except UnicodeDecodeError:
        return _result(COMPLETE, "python", "not UTF-8; treated as 8-bit text")


def _json(path, size, run):
    import json
    try:
        json.load(open(path, "rb"))
        return _result(COMPLETE, "python", "parses")
    except Exception as e:
        return _result(TRUNCATED if "Expecting" in str(e) or "Unterminated" in str(e) else DAMAGED, "python", str(e)[:120])


def _xml(path, size, run):
    import xml.etree.ElementTree as ET
    try:
        ET.parse(str(path))
        return _result(COMPLETE, "python", "well-formed")
    except ET.ParseError as e:
        return _result(TRUNCATED if "no element found" in str(e) or "unclosed" in str(e) else DAMAGED, "python", str(e))


_CHECKS = {
    "jpeg": _jpeg, "png": _png, "gif": _gif, "pdf": _pdf, "rtf": _rtf,
    "zip": _zipfamily, "docx": _zipfamily, "xlsx": _zipfamily, "pptx": _zipfamily,
    "odt": _zipfamily, "ods": _zipfamily, "odp": _zipfamily, "jar": _zipfamily, "apk": _zipfamily, "npz": _zipfamily,
    "doc": _ole, "xls": _ole, "ppt": _ole, "msg": _ole,
    "gzip": _gzip, "7z": _sevenz, "rar": _rar, "tar": _tar,
    "sqlite": _sqlite, "gguf": _gguf, "safetensors": _safetensors, "hdf5": _hdf5, "pytorch": _pytorch,
    "mp4": _mp4, "heic": _mp4, "mp3": _mp3, "wav": _riff, "avi": _riff, "webp": _riff,
    "voc": _voc, "lzh": _lzh, "dos-mz": _dosmz, "pcxlib": _pcxlib,
    "text": _text, "markdown": _text, "python": _text, "shell": _text, "csv": _text, "eml": _text, "html": _text,
    "json": _json, "xml": _xml,
}


def false_positive_carve(t: str, info: dict, size: int, structure: str, carve_prefix: str | None) -> bool:
    """Practitioner heuristics for a header match with no plausible body.
    A file whose structure parses end to end is never a false positive,
    whatever its size or prefix: the parser has proven the body."""
    if structure == "complete":
        return False
    if t in ("doc", "xls", "ppt", "msg") and size < 1536:
        return True
    if t == "jpeg" and size < 1024 and carve_prefix != "t":
        return True
    if structure == "damaged" and info.get("type_is") is None:
        return True
    # extension claims text but the bytes are not text at all
    if info.get("type_is") is None and info.get("ext_original", "") in ("txt", "md", "csv", "log", "json", "xml", "html", "py") \
            and info.get("printable", 1) < 0.70:
        return True
    # PhotoRec itself marked it broken and nothing here proved otherwise
    if carve_prefix == "b" and structure != "header-size":
        return True
    return False
