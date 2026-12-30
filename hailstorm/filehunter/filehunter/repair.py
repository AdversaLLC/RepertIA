"""Repair damaged recovered files. Every repair writes a NEW file; the input is never
modified. Each function returns (ok, message).

  zip family (zip/docx/xlsx/pptx/odt/ods/ots/epub/jar/keras/pytorch):
      ignore the (missing/broken) central directory, walk local file headers,
      inflate each entry, keep the ones whose CRC-32 checks, write a fresh archive
  jpeg:  keep everything up to the last intact marker/scan data and close the image
         with an EOI marker (viewers then show the recovered part of the picture)
  png:   keep chunks whose CRC verifies, stop at the first damaged one, add IEND
  pdf:   if the end-of-file marker is missing, append "%%EOF" (readers rebuild xref)
  sqlite: copy out every readable row via SQLite itself (iterdump) into a new db
  padding: recovered files are often padded to whole clusters (seen with
         ntfsundelete): cut to the true end the format's own structure gives
"""
from __future__ import annotations

import io
import os
import sqlite3
import struct
import zipfile
import zlib

from .structure import SIZERS, zip_size_from_tail

ZIP_TYPES = {"zip", "docx", "xlsx", "pptx", "odt", "ott", "ods", "ots", "odp", "otp", "odg", "epub", "jar",
             "apk", "keras", "npz", "pytorch"}


def repair_zip(src: str, dst: str):
    data = open(src, "rb").read()
    good, bad, pos = [], 0, 0
    while True:
        i = data.find(b"PK\x03\x04", pos)
        if i < 0 or i + 30 > len(data):
            break
        (ver, flag, method, mtime, mdate, crc, csize, usize, nlen, xlen) = struct.unpack("<HHHHHIIIHH", data[i + 4:i + 30])
        name = data[i + 30:i + 30 + nlen].decode("utf-8" if flag & 0x800 else "cp437", "replace")
        start = i + 30 + nlen + xlen
        payload = None
        try:
            if method == 8:
                d = zlib.decompressobj(-15)
                limit = start + csize if (csize and not flag & 8) else len(data)
                payload = d.decompress(data[start:limit])
                if not d.eof:
                    payload = None
                used = limit - len(d.unused_data) - start if d.eof else 0
            elif method == 0:
                n = csize if csize else usize
                payload, used = data[start:start + n], n
            else:
                used = csize
            if payload is not None and flag & 8 and crc == 0:         # sizes/CRC in data descriptor
                dd = data[start + used:start + used + 16]
                crc = struct.unpack("<I", dd[4:8] if dd[:4] == b"PK\x07\x08" else dd[:4])[0]
        except (zlib.error, struct.error):
            payload = None
        if payload is not None and zlib.crc32(payload) & 0xFFFFFFFF == crc and not name.endswith("/"):
            if name not in {g[0] for g in good}:
                good.append((name, payload, (1980 + (mdate >> 9), (mdate >> 5) & 15 or 1, mdate & 31 or 1,
                                             mtime >> 11, (mtime >> 5) & 63, (mtime & 31) * 2)))
        elif not name.endswith("/"):
            bad += 1
        pos = i + 4
    if not good:
        return False, "no intact entries found"
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for name, payload, dt in good:
            try:
                info = zipfile.ZipInfo(name, date_time=dt)
            except ValueError:
                info = zipfile.ZipInfo(name)
            # ODF/EPUB need 'mimetype' first and uncompressed
            info.compress_type = zipfile.ZIP_STORED if name == "mimetype" else zipfile.ZIP_DEFLATED
            z.writestr(info, payload)
    return True, f"rebuilt archive with {len(good)} intact entries" + (f"; {bad} damaged entries dropped" if bad else "")


def repair_jpeg(src: str, dst: str):
    data = open(src, "rb").read()
    if data[:3] != b"\xff\xd8\xff":
        return False, "not a JPEG"
    if data.rstrip(b"\0")[-2:] == b"\xff\xd9":
        end = len(data.rstrip(b"\0"))
        open(dst, "wb").write(data[:end])
        return True, "image already ends correctly; zero padding removed" if end < len(data) else "nothing to fix"
    body = data.rstrip(b"\0")
    if body[-1:] == b"\xff":                       # don't end on half a marker
        body = body[:-1]
    open(dst, "wb").write(body + b"\xff\xd9")
    return True, f"closed truncated image ({len(body):,} bytes kept); the missing part shows as grey"


def repair_png(src: str, dst: str):
    data = open(src, "rb").read()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return False, "not a PNG"
    out, pos, n_bad = [data[:8]], 8, ""
    while pos + 12 <= len(data):
        ln = struct.unpack(">I", data[pos:pos + 4])[0]
        typ = data[pos + 4:pos + 8]
        chunk = data[pos + 4:pos + 8 + ln]
        if pos + 12 + ln > len(data) or not typ.isalpha():
            n_bad = "truncated chunk"
            break
        crc = struct.unpack(">I", data[pos + 8 + ln:pos + 12 + ln])[0]
        if zlib.crc32(chunk) & 0xFFFFFFFF != crc:
            n_bad = f"bad CRC in {typ.decode('latin1')}"
            break
        if typ == b"IEND":
            break
        out.append(data[pos:pos + 12 + ln])
        pos += 12 + ln
    if len(out) < 2:
        return False, "no intact chunks"
    iend = b"\x00\x00\x00\x00IEND" + struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    open(dst, "wb").write(b"".join(out) + iend)
    return True, f"kept {len(out) - 1} intact chunks" + (f" (stopped at {n_bad})" if n_bad else "")


def repair_pdf(src: str, dst: str):
    data = open(src, "rb").read()
    body = data.rstrip(b"\0")
    if b"%%EOF" in body[-2048:]:
        open(dst, "wb").write(body)
        return True, "end marker present; zero padding removed" if len(body) < len(data) else "nothing to fix"
    open(dst, "wb").write(body + b"\n%%EOF\n")
    return True, "appended missing %%EOF (PDF readers will rebuild the cross-reference table)"


def repair_sqlite(src: str, dst: str):
    if os.path.exists(dst):
        os.remove(dst)
    try:
        s = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
        d = sqlite3.connect(dst)
        n, errors = 0, 0
        for stmt in s.iterdump():
            try:
                d.execute(stmt)
                n += 1
            except sqlite3.Error:
                errors += 1
        d.commit()
        d.close()
        s.close()
        return n > 0, f"copied {n} statements into a fresh database" + (f"; {errors} failed" if errors else "")
    except sqlite3.DatabaseError as e:
        return False, f"SQLite could not read it: {e}"


def trim_padding(src: str, dst: str, kind: str):
    """Cut a cluster-padded file back to the end its own structure declares."""
    size = os.path.getsize(src)
    with open(src, "rb") as f:
        if kind in ZIP_TYPES:
            end = zip_size_from_tail(f, size)
        else:
            key = {"jpeg": "jpeg", "png": "png", "gif": "gif", "bmp": "bmp", "7z": "7z", "sqlite": "sqlite",
                   "gguf": "gguf", "safetensors": "safetensors", "wav": "riff", "webp": "riff", "avi": "riff",
                   "pdf": "pdf"}.get(kind)
            end = SIZERS[key](f, 0, size) if key else None
        if not end or end >= size:
            return False, "no padding to remove"
        f.seek(end)
        tail = f.read()
    if tail.strip(b"\0"):
        return False, "bytes after the end are not padding; left alone"
    with open(src, "rb") as f, open(dst, "wb") as o:
        o.write(f.read(end))
    return True, f"removed {size - end:,} bytes of zero padding"


def repair(src: str, dst: str, kind: str):
    """Pick the right strategy for a detected type."""
    # 1st: exact trim of cluster padding (keeps the original bytes untouched)
    ok, msg = trim_padding(src, dst, kind)
    if ok:
        return ok, msg
    if kind in ZIP_TYPES:
        return repair_zip(src, dst)
    fn = {"jpeg": repair_jpeg, "png": repair_png, "pdf": repair_pdf, "sqlite": repair_sqlite}.get(kind)
    return fn(src, dst) if fn else (False, msg)
