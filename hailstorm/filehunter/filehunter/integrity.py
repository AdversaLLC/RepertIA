"""Is a found file complete? Uses the same structure parsers as the carver.

Typical catches: half-downloaded GGUF/safetensors models (header promises more
tensor data than the file holds), models whose tail is all zeros (space was
preallocated but never written), JPEG/PNG/zip/PDF files cut short.
"""
from __future__ import annotations

from .scanner import human
from .structure import SIZERS, gguf_extent, zip_size_from_tail

ZIP_FAMILY = {"zip", "docx", "xlsx", "pptx", "odt", "ott", "ods", "ots", "odp", "otp", "odg",
              "epub", "jar", "apk", "keras", "npz"}
SIZER_FOR = {"gguf": "gguf", "safetensors": "safetensors", "7z": "7z", "png": "png", "jpeg": "jpeg",
             "gif": "gif", "bmp": "bmp", "wav": "riff", "webp": "riff", "avi": "riff", "sqlite": "sqlite"}
HEADER_SIZED = {"gguf", "safetensors", "7z", "bmp", "riff", "sqlite"}   # can report size > file
CHEAP_TYPES = {"gguf", "safetensors", "7z", "sqlite", "keras", "npz", "zip", "pytorch"}
CHECKABLE = ZIP_FAMILY | set(SIZER_FOR) | {"pdf", "pytorch"}


def check(path: str, typ: str, note: str, size: int) -> tuple[str, str]:
    """Return (status, message); status is ok | truncated | damaged | suspect | '' (not checkable)."""
    try:
        with open(path, "rb") as f:
            if typ in ZIP_FAMILY or (typ == "pytorch" and note.startswith("zip")):
                exp = zip_size_from_tail(f, size)
                if exp is None:
                    return "damaged", "no end-of-archive record: truncated or damaged"
            elif typ == "pdf":
                f.seek(max(0, size - 2048))
                if b"%%EOF" not in f.read():
                    return "damaged", "no %%EOF at the end: truncated or damaged"
                return "ok", ""
            elif typ in SIZER_FOR:
                key = SIZER_FOR[typ]
                exp = SIZERS[key](f, 0, 1 << 62 if key in HEADER_SIZED else size)
                if exp is None:
                    return "damaged", "structure damaged or truncated"
            else:
                return "", ""
            if typ == "gguf" and exp > size:
                ext = gguf_extent(f, 0)              # last-tensor padding is optional
                if ext and size >= ext[0]:
                    exp = size
            if exp > size:
                return "truncated", f"TRUNCATED: has {human(size)} of {human(exp)} ({size / exp:.0%})"
            if typ in ("gguf", "safetensors") and size > (1 << 20):
                f.seek(size - 4096)
                if not f.read(4096).strip(b"\0"):
                    return "suspect", "last 4 KB are all zeros: possibly preallocated, never fully downloaded"
            if exp < size:
                return "ok", f"{human(size - exp)} extra after the end"
            return "ok", "complete"
    except OSError as e:
        return "damaged", e.strerror or str(e)
