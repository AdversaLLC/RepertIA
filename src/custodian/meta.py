# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors (custodian, 2026-12-28)
"""Embedded metadata: the only dates a carved file can be trusted to carry.

Filesystem timestamps on carved files reflect the carve run, not the original,
so they are recorded as `fs_mtime_derived` and never used as a date source.

Date precedence (recorded in `date_source` so the report can say where a date
came from):
  1 EXIF DateTimeOriginal   2 EXIF CreateDate/DateTimeDigitized
  3 QuickTime mvhd creation 4 OOXML dcterms:created / dcterms:modified
  5 PDF /CreationDate /ModDate   6 OLE SummaryInformation
Everything is standard library except Pillow (EXIF) and olefile, both optional.
"""
from __future__ import annotations

import re
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

_EXIF_TAGS = {0x9003: "DateTimeOriginal", 0x9004: "DateTimeDigitized", 0x0132: "ModifyDate",
              0x010F: "Make", 0x0110: "Model", 0xA431: "BodySerialNumber", 0xA420: "ImageUniqueID",
              0x0131: "Software"}


def _exif_date(s: str) -> str | None:
    m = re.match(r"(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2}):(\d{2})", s or "")
    if not m or m.group(1) == "0000":
        return None
    return f"{m.group(1)}-{m.group(2)}-{m.group(3)}T{m.group(4)}:{m.group(5)}:{m.group(6)}"


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S")


def extract(path: Path, t: str) -> dict:
    out: dict = {}
    try:
        if t in ("jpeg", "tiff", "heic", "webp", "png"):
            out.update(_exif(path))
        elif t in ("mp4", "heic"):
            out.update(_quicktime(path))
        elif t in ("docx", "xlsx", "pptx"):
            out.update(_ooxml(path))
        elif t in ("odt", "ods", "odp"):
            out.update(_odf(path))
        elif t == "pdf":
            out.update(_pdf(path))
        elif t in ("doc", "xls", "ppt", "msg"):
            out.update(_ole(path))
        elif t == "mp3":
            out.update(_id3(path))
    except Exception as e:  # metadata failure must not stop the pipeline
        out["meta_error"] = f"{type(e).__name__}: {e}"[:120]
    return out


def _exif(path: Path) -> dict:
    try:
        from PIL import Image
    except ImportError:
        return {"meta_note": "Pillow absent; EXIF not read"}
    out = {}
    with Image.open(path) as im:
        exif = im.getexif()
        if not exif:
            return out
        ifd = {}
        try:
            ifd = exif.get_ifd(0x8769)  # Exif sub-IFD
        except Exception:
            pass
        merged = dict(exif)
        merged.update(ifd)
        for tag, name in _EXIF_TAGS.items():
            v = merged.get(tag)
            if v is None:
                continue
            if isinstance(v, bytes):
                v = v.decode("ascii", "ignore")
            out[f"exif_{name}"] = str(v).strip("\x00 ")
        # FileIndex / FileNumber live in MakerNotes (Canon); Pillow does not decode them.
    for k, src in (("exif_DateTimeOriginal", "EXIF:DateTimeOriginal"), ("exif_DateTimeDigitized", "EXIF:DateTimeDigitized"),
                   ("exif_ModifyDate", "EXIF:ModifyDate")):
        d = _exif_date(out.get(k, ""))
        if d:
            out["date_best"], out["date_source"] = d, src
            break
    if "exif_Make" in out or "exif_Model" in out:
        out["camera"] = " ".join(x for x in (out.get("exif_Make"), out.get("exif_Model")) if x)
    return out


_QT_EPOCH = datetime(1904, 1, 1, tzinfo=timezone.utc)


def _quicktime(path: Path) -> dict:
    size = path.stat().st_size
    with open(path, "rb") as fh:
        data = fh.read(min(size, 8 << 20))
    i = data.find(b"mvhd")
    if i < 0:
        return {}
    ver = data[i + 4]
    if ver == 1:
        ctime = struct.unpack(">Q", data[i + 8:i + 16])[0]
    else:
        ctime = struct.unpack(">I", data[i + 8:i + 12])[0]
    if ctime < 2082844800:  # before 1970 in QT epoch -> unset
        return {}
    dt = datetime.fromtimestamp(ctime - 2082844800, tz=timezone.utc)
    return {"date_best": _iso(dt), "date_source": "QuickTime:mvhd.creation_time (UTC by spec; cameras often write local)"}


def _ooxml(path: Path) -> dict:
    out = {}
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        if "docProps/core.xml" in names:
            core = z.read("docProps/core.xml").decode("utf-8", "ignore")
            for tag, key in (("dcterms:created", "created"), ("dcterms:modified", "modified"),
                             ("dc:creator", "author"), ("cp:lastModifiedBy", "last_modified_by"),
                             ("dc:title", "title"), ("cp:revision", "revision")):
                m = re.search(rf"<{tag}[^>]*>([^<]*)</{tag}>", core)
                if m and m.group(1).strip():
                    out[key] = m.group(1).strip()
        if "docProps/app.xml" in names:
            app = z.read("docProps/app.xml").decode("utf-8", "ignore")
            for tag, key in (("Company", "company"), ("Template", "template"), ("TotalTime", "total_time_min"),
                             ("Application", "application")):
                m = re.search(rf"<{tag}>([^<]*)</{tag}>", app)
                if m and m.group(1).strip():
                    out[key] = m.group(1).strip()
    for key, src in (("created", "OOXML:dcterms:created"), ("modified", "OOXML:dcterms:modified")):
        if key in out:
            out["date_best"], out["date_source"] = out[key][:19].replace("Z", ""), src
            break
    if "modified" in out:
        out["date_modified"] = out["modified"][:19].replace("Z", "")
    return out


def _odf(path: Path) -> dict:
    out = {}
    with zipfile.ZipFile(path) as z:
        if "meta.xml" not in z.namelist():
            return out
        meta = z.read("meta.xml").decode("utf-8", "ignore")
    for tag, key in (("meta:creation-date", "created"), ("dc:date", "modified"), ("meta:initial-creator", "author"),
                     ("dc:creator", "last_modified_by"), ("dc:title", "title")):
        m = re.search(rf"<{tag}>([^<]*)</{tag}>", meta)
        if m:
            out[key] = m.group(1).strip()
    if "created" in out:
        out["date_best"], out["date_source"] = out["created"][:19], "ODF:meta:creation-date"
    return out


_PDF_DATE = re.compile(rb"/(CreationDate|ModDate)\s*\(D:(\d{4})(\d{2})(\d{2})(\d{2})?(\d{2})?(\d{2})?")


def _pdf(path: Path) -> dict:
    out = {}
    with open(path, "rb") as fh:
        data = fh.read(min(path.stat().st_size, 4 << 20))
        if path.stat().st_size > 4 << 20:
            fh.seek(-(2 << 20), 2)
            data += fh.read()
    for m in _PDF_DATE.finditer(data):
        key = m.group(1).decode()
        parts = [p.decode() if p else "00" for p in m.groups()[1:]]
        out[f"pdf_{key}"] = f"{parts[0]}-{parts[1]}-{parts[2]}T{parts[3]}:{parts[4]}:{parts[5]}"
    for key in ("Author", "Title", "Producer", "Creator"):
        m = re.search(rb"/" + key.encode() + rb"\s*\(([^)]{1,200})\)", data)
        if m:
            out[key.lower()] = m.group(1).decode("latin-1", "ignore")
    if "pdf_CreationDate" in out:
        out["date_best"], out["date_source"] = out["pdf_CreationDate"], "PDF:/CreationDate"
    elif "pdf_ModDate" in out:
        out["date_best"], out["date_source"] = out["pdf_ModDate"], "PDF:/ModDate"
    if "pdf_ModDate" in out:
        out["date_modified"] = out["pdf_ModDate"]
    return out


def _ole(path: Path) -> dict:
    try:
        import olefile  # type: ignore
    except ImportError:
        return {"meta_note": "olefile absent; OLE summary not read"}
    out = {}
    with olefile.OleFileIO(str(path)) as o:
        m = o.get_metadata()
        if m.create_time:
            out["created"] = _iso(m.create_time)
            out["date_best"], out["date_source"] = out["created"], "OLE:SummaryInformation.create_time"
        if m.last_saved_time:
            out["modified"] = out["date_modified"] = _iso(m.last_saved_time)
        for attr, key in (("author", "author"), ("last_saved_by", "last_modified_by"), ("title", "title"),
                          ("revision_number", "revision"), ("company", "company"), ("template", "template")):
            v = getattr(m, attr, None)
            if v:
                out[key] = v.decode("latin-1", "ignore") if isinstance(v, bytes) else str(v)
    return out


def _id3(path: Path) -> dict:
    out = {}
    with open(path, "rb") as fh:
        h = fh.read(10)
        if h[:3] != b"ID3":
            return out
        sz = h[6:10]
        n = (sz[0] << 21) | (sz[1] << 14) | (sz[2] << 7) | sz[3]
        body = fh.read(n)
    for frame, key in ((b"TIT2", "title"), (b"TPE1", "artist"), (b"TALB", "album"), (b"TRCK", "track"), (b"TYER", "year"), (b"TDRC", "year")):
        i = body.find(frame)
        if i >= 0:
            ln = struct.unpack(">I", body[i + 4:i + 8])[0]
            raw = body[i + 10:i + 10 + ln]
            enc = raw[:1]
            txt = raw[1:]
            try:
                s = txt.decode("utf-16" if enc in (b"\x01", b"\x02") else "utf-8" if enc == b"\x03" else "latin-1", "ignore")
            except Exception:
                s = ""
            s = s.strip("\x00 ")
            if s:
                out[key] = s
    return out


# --------------------------------------------------------------------------
# text extraction (for similarity, lineage and diffs)
# --------------------------------------------------------------------------

def extract_text(path: Path, t: str, limit: int = 2_000_000) -> str | None:
    try:
        if t in ("text", "markdown", "python", "shell", "csv", "json", "xml", "html", "eml", "javascript"):
            return path.read_bytes()[:limit].decode("utf-8", "ignore")
        if t in ("docx",):
            with zipfile.ZipFile(path) as z:
                xml = z.read("word/document.xml").decode("utf-8", "ignore")
            return re.sub(r"<[^>]+>", " ", xml)[:limit]
        if t in ("pptx",):
            with zipfile.ZipFile(path) as z:
                parts = sorted(n for n in z.namelist() if re.match(r"ppt/slides/slide\d+\.xml", n))
                xml = " ".join(z.read(n).decode("utf-8", "ignore") for n in parts)
            return re.sub(r"<[^>]+>", " ", xml)[:limit]
        if t in ("xlsx",):
            with zipfile.ZipFile(path) as z:
                if "xl/sharedStrings.xml" in z.namelist():
                    xml = z.read("xl/sharedStrings.xml").decode("utf-8", "ignore")
                    return re.sub(r"<[^>]+>", " ", xml)[:limit]
            return ""
        if t in ("odt", "odp", "ods"):
            with zipfile.ZipFile(path) as z:
                xml = z.read("content.xml").decode("utf-8", "ignore")
            return re.sub(r"<[^>]+>", " ", xml)[:limit]
        if t == "pdf":
            try:
                from pypdf import PdfReader
                r = PdfReader(str(path), strict=False)
                return "\n".join((p.extract_text() or "") for p in r.pages[:50])[:limit]
            except ImportError:
                import shutil, subprocess
                if shutil.which("pdftotext"):
                    cp = subprocess.run(["pdftotext", "-l", "50", str(path), "-"], capture_output=True, text=True)
                    return cp.stdout[:limit]
            return None
        if t == "rtf":
            raw = path.read_bytes()[:limit].decode("latin-1", "ignore")
            return re.sub(r"\\[a-z]+-?\d* ?|[{}]", " ", raw)
        if t == "doc":
            try:
                import olefile  # type: ignore
                with olefile.OleFileIO(str(path)) as o:
                    if o.exists("WordDocument"):
                        raw = o.openstream("WordDocument").read()
                        # crude: pull runs of printable text
                        return " ".join(re.findall(rb"[\x20-\x7e]{6,}", raw)).decode("latin-1")[:limit]
            except ImportError:
                return None
    except Exception:
        return None
    return None
