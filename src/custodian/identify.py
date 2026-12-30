# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Hailstorm contributors (custodian, 2026-12-28)
"""Content-based type identification.

Carved files carry the carver's *guess* as an extension. We re-identify every
file from its bytes and record two things separately (the "duck vs dog" rule
from the Hailstorm lab notes):

  * type_is       - what a parser proves the file to be (header/trailer/structure)
  * type_acts_like- what statistics suggest when nothing proves it (text ratio,
                    entropy); never promoted to type_is.

libmagic is used as a second opinion when python-magic is importable; the
built-in sniffers cover the formats that libmagic gets wrong or calls "data"
(GGUF, safetensors, OOXML subtypes, ONNX/pickle heuristics).
"""
from __future__ import annotations

import math
import re
import struct
import zipfile
from pathlib import Path

try:  # optional
    import magic as _magic  # type: ignore
    _MAGIC = _magic.Magic(mime=True)
except Exception:  # pragma: no cover
    _MAGIC = None

# class, type, expected extensions
CLASSES = {
    "jpeg": ("Images", ["jpg", "jpeg"]), "png": ("Images", ["png"]), "gif": ("Images", ["gif"]),
    "tiff": ("Images", ["tif", "tiff"]), "bmp": ("Images", ["bmp"]), "webp": ("Images", ["webp"]),
    "heic": ("Images", ["heic", "heif"]), "ico": ("Icons", ["ico"]), "svg": ("Images", ["svg"]),
    "pdf": ("Documents", ["pdf"]), "docx": ("Documents", ["docx"]), "xlsx": ("Spreadsheets", ["xlsx"]),
    "pptx": ("Presentations", ["pptx"]), "odt": ("Documents", ["odt"]), "ods": ("Spreadsheets", ["ods"]),
    "odp": ("Presentations", ["odp"]), "doc": ("Documents", ["doc"]), "xls": ("Spreadsheets", ["xls"]),
    "ppt": ("Presentations", ["ppt"]), "msg": ("Email", ["msg"]), "rtf": ("Documents", ["rtf"]),
    "eml": ("Email", ["eml"]), "mbox": ("Email", ["mbox"]), "pst": ("Email", ["pst"]),
    "zip": ("Archives", ["zip"]), "7z": ("Archives", ["7z"]), "rar": ("Archives", ["rar"]),
    "gzip": ("Archives", ["gz", "tgz"]), "bzip2": ("Archives", ["bz2"]), "xz": ("Archives", ["xz"]),
    "tar": ("Archives", ["tar"]), "jar": ("Archives", ["jar"]), "apk": ("Archives", ["apk"]),
    "mp4": ("Video", ["mp4", "m4v", "m4a", "mov", "3gp"]), "avi": ("Video", ["avi"]), "mkv": ("Video", ["mkv", "webm"]),
    "mp3": ("Audio", ["mp3"]), "wav": ("Audio", ["wav"]), "flac": ("Audio", ["flac"]), "ogg": ("Audio", ["ogg", "oga"]),
    "sqlite": ("Databases", ["db", "sqlite", "sqlite3"]), "hdf5": ("AI-Models", ["h5", "hdf5"]),
    "gguf": ("AI-Models", ["gguf"]), "safetensors": ("AI-Models", ["safetensors"]), "onnx": ("AI-Models", ["onnx"]),
    "pytorch": ("AI-Models", ["pt", "pth", "bin"]), "pickle": ("AI-Models", ["pkl", "pickle"]),
    "npy": ("AI-Models", ["npy"]), "npz": ("AI-Models", ["npz"]),
    "voc": ("Audio", ["voc"]), "lzh": ("Archives", ["lzh", "lha"]), "pcxlib": ("Images", ["pcl"]),
    "dos-mz": ("Executables", ["exe", "ovl", "com", "sys"]),
    "pe": ("Executables", ["exe", "dll", "sys"]), "elf": ("Executables", ["so", "elf", ""]), "macho": ("Executables", ["dylib", ""]),
    "python": ("Code", ["py"]), "javascript": ("Code", ["js", "mjs"]), "shell": ("Code", ["sh"]),
    "json": ("Data", ["json"]), "xml": ("Data", ["xml"]), "html": ("Documents", ["html", "htm"]),
    "csv": ("Data", ["csv"]), "markdown": ("Text", ["md"]), "text": ("Text", ["txt", "log"]),
    "ots": ("Attestations", ["ots"]), "pgp": ("Attestations", ["asc", "gpg", "sig"]),
    "unknown": ("_UNKNOWN", []),
}


def _ratio_printable(b: bytes) -> float:
    if not b:
        return 0.0
    printable = sum(1 for c in b if 32 <= c < 127 or c in (9, 10, 13))
    return printable / len(b)


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = [0] * 256
    for c in b:
        counts[c] += 1
    n = len(b)
    return -sum((c / n) * math.log2(c / n) for c in counts if c)


def _zip_subtype(path: Path) -> str:
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
    except Exception:
        return "zip"
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names): return "docx"
        if any(n.startswith("xl/") for n in names): return "xlsx"
        if any(n.startswith("ppt/") for n in names): return "pptx"
        return "zip"
    if "mimetype" in names:
        try:
            with zipfile.ZipFile(path) as z:
                mt = z.read("mimetype")[:80].decode("ascii", "ignore")
        except Exception:
            mt = ""
        if "opendocument.text" in mt: return "odt"
        if "opendocument.spreadsheet" in mt: return "ods"
        if "opendocument.presentation" in mt: return "odp"
    if "META-INF/MANIFEST.MF" in names:
        return "apk" if "AndroidManifest.xml" in names else "jar"
    if "AndroidManifest.xml" in names:
        return "apk"
    if any(n.endswith("data.pkl") for n in names) and any("/data/" in n for n in names):
        return "pytorch"          # torch.save zip container
    if any(n.endswith(".npy") for n in names) and all(n.endswith(".npy") for n in names):
        return "npz"
    return "zip"


def _ole_subtype(path: Path) -> str:
    try:
        import olefile  # type: ignore
        with olefile.OleFileIO(str(path)) as o:
            streams = {"/".join(s) for s in o.listdir()}
    except Exception:
        return "doc"
    if "WordDocument" in streams: return "doc"
    if "Workbook" in streams or "Book" in streams: return "xls"
    if "PowerPoint Document" in streams: return "ppt"
    if any(s.startswith("__substg1.0_") for s in streams): return "msg"
    return "doc"


def _mz_subtype(path: Path, head: bytes) -> str:
    """'pe' only when e_lfanew really leads to a PE signature; plain DOS programs keep other data at 0x3C."""
    if len(head) >= 64:
        off = struct.unpack("<I", head[60:64])[0]
        if off >= 4:
            with open(path, "rb") as fh:
                fh.seek(off)
                if fh.read(4) == b"PE\0\0":
                    return "pe"
    return "dos-mz"


def sniff(path: Path) -> dict:
    """Return {type_is, type_acts_like, mime_magic, entropy_head, printable}."""
    size = path.stat().st_size
    with open(path, "rb") as fh:
        head = fh.read(4096)
    out = {"type_is": None, "type_acts_like": None, "mime_magic": None,
           "entropy_head": round(entropy(head), 3), "printable": round(_ratio_printable(head), 3)}
    if _MAGIC is not None:
        try:
            out["mime_magic"] = _MAGIC.from_file(str(path))
        except Exception:
            pass

    t = None
    h = head
    if h[:3] == b"\xff\xd8\xff": t = "jpeg"
    elif h[:8] == b"\x89PNG\r\n\x1a\n": t = "png"
    elif h[:6] in (b"GIF87a", b"GIF89a"): t = "gif"
    elif h[:4] in (b"II*\x00", b"MM\x00*"): t = "tiff"
    elif h[:2] == b"BM" and size > 26: t = "bmp"
    elif h[:4] == b"RIFF" and h[8:12] == b"WEBP": t = "webp"
    elif h[:4] == b"RIFF" and h[8:12] == b"WAVE": t = "wav"
    elif h[:4] == b"RIFF" and h[8:12] == b"AVI ": t = "avi"
    elif h[4:8] == b"ftyp":
        brand = h[8:12]
        t = "heic" if brand in (b"heic", b"heix", b"mif1", b"msf1") else "mp4"
    elif h[:4] == b"\x1a\x45\xdf\xa3": t = "mkv"
    elif h[:4] == b"fLaC": t = "flac"
    elif h[:4] == b"OggS": t = "ogg"
    elif h[:3] == b"ID3" or (len(h) > 2 and h[0] == 0xFF and (h[1] & 0xE0) == 0xE0 and (h[1] & 0x06) != 0): t = "mp3"
    elif h[:5] == b"%PDF-": t = "pdf"
    elif h[:5] == b"{\\rtf": t = "rtf"
    elif h[:4] == b"PK\x03\x04": t = _zip_subtype(path)
    elif h[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1": t = _ole_subtype(path)
    elif h[:6] == b"7z\xbc\xaf\x27\x1c": t = "7z"
    elif h[:7] == b"Rar!\x1a\x07\x00" or h[:8] == b"Rar!\x1a\x07\x01\x00": t = "rar"
    elif h[:2] == b"\x1f\x8b": t = "gzip"
    elif h[:3] == b"BZh": t = "bzip2"
    elif h[:6] == b"\xfd7zXZ\x00": t = "xz"
    elif len(h) > 262 and h[257:262] == b"ustar": t = "tar"
    elif h[:16] == b"SQLite format 3\x00": t = "sqlite"
    elif h[:8] == b"\x89HDF\r\n\x1a\n": t = "hdf5"
    elif h[:4] == b"GGUF": t = "gguf"
    elif h[:4] == b"!BDN": t = "pst"
    elif h[:6] == b"\x93NUMPY": t = "npy"
    elif h[:2] == b"MZ": t = _mz_subtype(path, h)
    elif h[:20] == b"Creative Voice File\x1a": t = "voc"
    elif h[2:5] == b"-lh" and h[6:7] == b"-" and h[5:6] in b"01234567dx" and h[20:21] in (b"\x00", b"\x01", b"\x02"): t = "lzh"
    elif h.startswith(b"\x01\xcaCopyright (c) Genus Microprogramming"): t = "pcxlib"
    elif h[:4] == b"\x7fELF": t = "elf"
    elif h[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"): t = "macho"
    elif h[:4] == b"\x00\x00\x01\x00": t = "ico"
    elif h[:5] == b"\x00OpenTimestamps" or b"OpenTimestamps" in h[:32]: t = "ots"
    elif h[:1] == b"\x80" and len(h) > 2 and 2 <= h[1] <= 5: t = "pickle"
    if t is None and size >= 16 and _looks_safetensors(path, h): t = "safetensors"
    if t is None and _looks_onnx(h): t = "onnx"
    if t is None and h.startswith(b"-----BEGIN PGP"): t = "pgp"

    if t:
        out["type_is"] = t
        return out

    # nothing proved: statistical guess, kept separate
    pr = out["printable"]
    if pr >= 0.95:
        txt = head.decode("utf-8", "ignore")
        s = txt.lstrip()
        if s.startswith("{") or s.startswith("["): guess = "json"
        elif s.startswith("<?xml") or s.startswith("<"): guess = "html" if re.search(r"<html|<!doctype html", s, re.I) else "xml"
        elif s.startswith("#!") and ("python" in s[:60]): guess = "python"
        elif s.startswith("#!"): guess = "shell"
        elif re.search(r"^(import|from) \w+", s, re.M) or "def " in s: guess = "python"
        elif re.search(r"^(From |Return-Path:|Received:|Subject:)", s, re.M): guess = "eml"
        elif re.search(r"^#{1,6} ", s, re.M) or "](http" in s: guess = "markdown"
        elif s.count(",") > 3 and "\n" in s and all(l.count(",") >= 1 for l in s.splitlines()[:5] if l): guess = "csv"
        else: guess = "text"
        out["type_acts_like"] = guess
    elif out["entropy_head"] > 7.9:
        out["type_acts_like"] = "random-like"   # encrypted or strongly compressed; cannot tell which
    else:
        out["type_acts_like"] = "binary"
    return out


def _looks_safetensors(path: Path, head: bytes) -> bool:
    try:
        n = struct.unpack("<Q", head[:8])[0]
    except Exception:
        return False
    if n < 2 or n > 100_000_000 or n + 8 > path.stat().st_size:
        return False
    return head[8:9] == b"{"


def _looks_onnx(head: bytes) -> bool:
    # protobuf: field 1 (ir_version) varint, then producer_name string (field 2)
    if len(head) < 8 or head[0] != 0x08:
        return False
    return b"onnx" in head[:256].lower() or b"pytorch" in head[:256].lower() or (head[2:3] == b"\x12")


def final_type(info: dict) -> str:
    return info.get("type_is") or info.get("type_acts_like") or "unknown"


def class_for(t: str) -> str:
    if t in CLASSES:
        return CLASSES[t][0]
    if t in ("random-like",): return "_ENCRYPTED_OR_COMPRESSED"
    if t in ("binary",): return "_UNKNOWN"
    return "_UNKNOWN"


def ext_mismatch(t: str, ext: str) -> bool:
    if t not in CLASSES or t in ("text", "binary", "unknown"):
        return False
    allowed = CLASSES[t][1]
    if not ext:
        return False  # carved files with no extension are not a mismatch
    e = ext.lower().lstrip(".")
    if t == "pytorch" and e in ("zip",): return False
    if t == "zip" and e in ("docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk"): return False
    return e not in allowed


PHOTOREC_RE = re.compile(r"^(?P<prefix>[fbt])(?P<sector>\d{7,})(?:_(?P<title>.*?))?(?:\.(?P<ext>[^.]+))?$")


def photorec_name(name: str) -> dict | None:
    """f0017088.txt -> prefix f (file), b (kept despite detected damage), t (embedded thumbnail);
    sector relative to the partition start."""
    m = PHOTOREC_RE.match(name)
    if not m:
        return None
    return {"carve_prefix": m["prefix"], "carve_sector": int(m["sector"]), "carve_title": m["title"]}
