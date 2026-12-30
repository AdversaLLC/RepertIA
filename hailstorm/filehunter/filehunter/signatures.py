"""Content-based file type detection.

The file name is never trusted: every file is identified from its bytes.
The extension is used only to
  (a) flag files whose name lies about their content (renamed, no extension,
      Ollama blobs, half-finished downloads), and
  (b) break ties between plain-text dialects (Markdown vs .txt), which have
      no magic bytes at all.
"""
from __future__ import annotations

import json
import math
import os
import re
import struct
import zipfile
from collections import Counter
from dataclasses import dataclass

READ_SIZE = 16 * 1024                      # bytes read from the start of each file
SAFETENSORS_MAX_HEADER = 100 * 1024 * 1024
GGUF_META_SCAN_LIMIT = 256 * 1024 * 1024   # stop parsing GGUF metadata past this offset


@dataclass(frozen=True)
class FileType:
    key: str
    label: str
    category: str
    exts: tuple  # accepted extensions; the first one is canonical

    @property
    def ext(self) -> str:
        return self.exts[0] if self.exts else ""


AI, CODE, DOCS, IMG, ARC, MEDIA, OTHER = (
    "AI models", "Code & text", "Documents", "Images", "Archives", "Audio & video", "Other")
CATEGORY_ORDER = [AI, CODE, DOCS, IMG, ARC, MEDIA, OTHER]

_T = [
    # --- AI models -----------------------------------------------------------
    ("gguf", "GGUF model (llama.cpp / Ollama / LM Studio)", AI, [".gguf"]),
    ("ggml", "Legacy GGML / GGJT model", AI, [".bin", ".ggml"]),
    ("safetensors", "Safetensors weights", AI, [".safetensors", ".sft"]),
    ("pytorch", "PyTorch checkpoint", AI, [".pt", ".pth", ".bin", ".ckpt"]),
    ("pickle", "Pickle / joblib (unsafe to load)", AI, [".pkl", ".pickle", ".joblib", ".pt", ".pth", ".bin", ".ckpt"]),
    ("onnx", "ONNX model", AI, [".onnx"]),
    ("tflite", "TensorFlow Lite model", AI, [".tflite"]),
    ("keras", "Keras 3 model", AI, [".keras"]),
    ("hdf5", "HDF5 (Keras .h5 weights / data)", AI, [".h5", ".hdf5", ".he5"]),
    ("npy", "NumPy array", AI, [".npy"]),
    ("npz", "NumPy archive", AI, [".npz"]),
    # --- Code & text ---------------------------------------------------------
    ("python", "Python source", CODE, [".py", ".pyw", ".pyi"]),
    ("ipynb", "Jupyter notebook", CODE, [".ipynb"]),
    ("markdown", "Markdown", CODE, [".md", ".markdown", ".mdown", ".mkd"]),
    ("json", "JSON", CODE, [".json"]),
    ("html", "HTML / XML / SVG", CODE, [".html", ".htm", ".xhtml", ".xml", ".svg"]),
    ("code", "Other source code (JS, TS, Ruby, C, Go ...)", CODE, [
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".rb", ".c", ".h", ".cc", ".cpp", ".hpp",
        ".cs", ".java", ".kt", ".go", ".rs", ".swift", ".php", ".pl", ".pm", ".lua", ".r", ".jl",
        ".scala", ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd", ".sql", ".qml", ".pyx", ".pxd",
        ".dart", ".vue", ".css", ".scss", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".mf"]),
    ("txt", "Plain text", CODE, [".txt", ".text", ".log"]),
    # --- Documents -----------------------------------------------------------
    ("pdf", "PDF (incl. Illustrator .ai)", DOCS, [".pdf", ".ai"]),
    ("sqlite", "SQLite database", DOCS, [".sqlite", ".db", ".sqlite3", ".db3"]),
    ("doc", "Word 97-2003 (.doc)", DOCS, [".doc", ".dot"]),
    ("xls", "Excel 97-2003 (.xls)", DOCS, [".xls", ".xlt"]),
    ("ppt", "PowerPoint 97-2003 (.ppt)", DOCS, [".ppt", ".pps", ".pot"]),
    ("ole", "Other OLE file (.msg, .msi ...)", DOCS, [".msg", ".msi"]),
    ("docx", "Word (.docx)", DOCS, [".docx", ".docm", ".dotx"]),
    ("xlsx", "Excel (.xlsx)", DOCS, [".xlsx", ".xlsm", ".xltx"]),
    ("pptx", "PowerPoint (.pptx)", DOCS, [".pptx", ".pptm", ".potx"]),
    ("odt", "OpenDocument text (.odt)", DOCS, [".odt"]),
    ("ott", "OpenDocument text template (.ott)", DOCS, [".ott"]),
    ("ods", "OpenDocument spreadsheet (.ods)", DOCS, [".ods"]),
    ("ots", "OpenDocument spreadsheet template (.ots)", DOCS, [".ots"]),
    ("odp", "OpenDocument presentation (.odp)", DOCS, [".odp"]),
    ("otp", "OpenDocument presentation template (.otp)", DOCS, [".otp"]),
    ("odg", "OpenDocument drawing (.odg)", DOCS, [".odg"]),
    ("epub", "EPUB e-book", DOCS, [".epub"]),
    ("rtf", "Rich Text Format", DOCS, [".rtf"]),
    # --- Images --------------------------------------------------------------
    ("jpeg", "JPEG image", IMG, [".jpg", ".jpeg", ".jpe", ".jfif"]),
    ("png", "PNG image", IMG, [".png"]),
    ("gif", "GIF image", IMG, [".gif"]),
    ("webp", "WebP image", IMG, [".webp"]),
    ("bmp", "BMP image", IMG, [".bmp", ".dib"]),
    ("tiff", "TIFF image", IMG, [".tif", ".tiff"]),
    ("heic", "HEIC / HEIF / AVIF image", IMG, [".heic", ".heif", ".avif"]),
    # --- Archives ------------------------------------------------------------
    ("zip", "ZIP archive", ARC, [".zip"]),
    ("7z", "7-Zip archive", ARC, [".7z"]),
    ("rar", "RAR archive", ARC, [".rar"]),
    ("gzip", "gzip", ARC, [".gz", ".tgz"]),
    ("bzip2", "bzip2", ARC, [".bz2", ".tbz2"]),
    ("xz", "xz", ARC, [".xz", ".txz"]),
    ("zstd", "Zstandard", ARC, [".zst"]),
    ("tar", "tar archive", ARC, [".tar"]),
    ("jar", "Java archive", ARC, [".jar", ".war", ".ear"]),
    ("apk", "Android package", ARC, [".apk", ".aab"]),
    # --- Audio & video -------------------------------------------------------
    ("mp4", "MP4 / MOV / M4A", MEDIA, [".mp4", ".m4v", ".mov", ".m4a", ".3gp"]),
    ("mkv", "Matroska / WebM", MEDIA, [".mkv", ".webm", ".mka"]),
    ("mp3", "MP3 audio", MEDIA, [".mp3"]),
    ("wav", "WAV audio", MEDIA, [".wav"]),
    ("avi", "AVI video", MEDIA, [".avi"]),
    ("flac", "FLAC audio", MEDIA, [".flac"]),
    ("ogg", "Ogg audio/video", MEDIA, [".ogg", ".oga", ".ogv", ".opus"]),
    # --- Other ---------------------------------------------------------------
    ("unknown", "Unrecognised binary", OTHER, []),
    ("zeros", "Zero-filled file (no real data)", OTHER, []),
    ("empty", "Empty file (0 bytes)", OTHER, []),
    ("cloud", "Cloud-only placeholder (not downloaded)", OTHER, []),
    ("unreadable", "Unreadable (permission / I/O error)", OTHER, []),
]
TYPES = {k: FileType(k, label, cat, tuple(exts)) for k, label, cat, exts in _T}
UNCHECKED_TYPES = {"unknown", "empty", "cloud", "unreadable", "zeros"}

GGUF_FILE_TYPES = {
    0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 7: "Q8_0", 8: "Q5_0", 9: "Q5_1", 10: "Q2_K",
    11: "Q3_K_S", 12: "Q3_K_M", 13: "Q3_K_L", 14: "Q4_K_S", 15: "Q4_K_M", 16: "Q5_K_S",
    17: "Q5_K_M", 18: "Q6_K", 19: "IQ2_XXS", 20: "IQ2_XS", 21: "Q2_K_S", 22: "IQ3_XS",
    23: "IQ3_XXS", 24: "IQ1_S", 25: "IQ4_NL", 26: "IQ3_S", 27: "IQ3_M", 28: "IQ2_S",
    29: "IQ2_M", 30: "IQ4_XS", 31: "IQ1_M", 32: "BF16", 36: "TQ1_0", 37: "TQ2_0",
    38: "MXFP4_MOE", 39: "NVFP4", 40: "Q1_0",
}
# Legacy ggml magics are uint32 written little-endian, so the bytes read reversed.
GGML_MAGICS = {b"lmgg": "ggml (unversioned)", b"fmgg": "ggmf", b"tjgg": "ggjt",
               b"algg": "ggla (LoRA)", b"nsgg": "ggsn"}
TORCH_LEGACY_MAGIC = bytes.fromhex("80028a0a6cfc9c46f9206aa85019")  # pickle of torch MAGIC_NUMBER
CFB_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
HEIF_BRANDS = {b"heic", b"heix", b"heim", b"heis", b"hevc", b"hevx", b"mif1", b"msf1", b"avif", b"avis"}
ODF_MIMES = {
    "application/vnd.oasis.opendocument.text": "odt",
    "application/vnd.oasis.opendocument.text-template": "ott",
    "application/vnd.oasis.opendocument.spreadsheet": "ods",
    "application/vnd.oasis.opendocument.spreadsheet-template": "ots",
    "application/vnd.oasis.opendocument.presentation": "odp",
    "application/vnd.oasis.opendocument.presentation-template": "otp",
    "application/vnd.oasis.opendocument.graphics": "odg",
    "application/epub+zip": "epub",
}
ONNX_PRODUCERS = (b"pytorch", b"tf2onnx", b"skl2onnx", b"keras2onnx", b"onnxmltools",
                  b"OnnxMLTools", b"onnx", b"CNTK", b"optimum", b"paddle")


def real_ext(path: str) -> str:
    """Lower-case extension, or '' when the 'extension' is really part of the name
    (e.g. 'Llama-3.1-8B' -> '', not '.1-8b')."""
    e = os.path.splitext(os.path.basename(path))[1]
    return e.lower() if 1 < len(e) <= 16 and e[1:].isalnum() else ""


def detect(path: str, size: int | None = None) -> tuple[str, str]:
    """Return (type_key, note). Never raises: I/O problems give ('unreadable', reason)."""
    try:
        if size is None:
            size = os.path.getsize(path)
        if size == 0:
            return "empty", ""
        with open(path, "rb") as f:
            head = f.read(READ_SIZE)
            return _detect(f, head, size, real_ext(path))
    except OSError as e:
        return "unreadable", e.strerror or str(e)


def _detect(f, h: bytes, size: int, ext: str) -> tuple[str, str]:
    # AI model formats first: they are the focus and their magics are unambiguous.
    if h[:4] == b"GGUF":
        return "gguf", _gguf_note(f, size)
    if h[:4] in GGML_MAGICS:
        return "ggml", GGML_MAGICS[h[:4]]
    if h[:14] == TORCH_LEGACY_MAGIC:
        return "pytorch", "legacy (pre-1.6) format"
    if h[4:8] == b"TFL3":
        return "tflite", ""
    if h[:6] == b"\x93NUMPY":
        return "npy", ""
    for off in (0, 512, 1024, 2048):            # HDF5 may sit after a user block
        if h[off:off + 8] == HDF5_MAGIC:
            return "hdf5", ""
    note = _safetensors_note(f, h, size)
    if note is not None:
        return "safetensors", note

    # Containers
    if h[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return _zip_kind(f, h)
    if h[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z", ""
    if h[:7] == b"Rar!\x1a\x07":
        return "rar", ""
    if h[:2] == b"\x1f\x8b":
        return "gzip", ""
    if h[:3] == b"BZh" and h[3:4].isdigit():
        return "bzip2", ""
    if h[:6] == b"\xfd7zXZ\x00":
        return "xz", ""
    if h[:4] == b"\x28\xb5\x2f\xfd":
        return "zstd", ""
    if h[257:262] == b"ustar":
        return "tar", ""
    if h[:8] == CFB_MAGIC:
        return _ole_kind(f, h), ""
    if h[:16] == b"SQLite format 3\x00":
        return "sqlite", ""

    # Documents and media
    pdf_at = h.find(b"%PDF-", 0, 1024)
    if pdf_at == 0 or (pdf_at > 0 and _decode_text(h) is None):   # junk prefix allowed, but
        return "pdf", ""                                            # not text that mentions %PDF-
    if h[:3] == b"\xff\xd8\xff":
        return "jpeg", ""
    if h[:8] == b"\x89PNG\r\n\x1a\n":
        return "png", ""
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif", ""
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        return "webp", ""
    if h[:4] == b"RIFF" and h[8:12] == b"WAVE":
        return "wav", ""
    if h[:4] == b"RIFF" and h[8:12] == b"AVI ":
        return "avi", ""
    if h[:2] == b"BM" and len(h) >= 6 and struct.unpack_from("<I", h, 2)[0] == size:
        return "bmp", ""
    if h[:4] in (b"II*\x00", b"MM\x00*"):
        return "tiff", ""
    if h[4:8] == b"ftyp":
        return ("heic" if h[8:12] in HEIF_BRANDS else "mp4"), h[8:12].decode("latin-1").strip()
    if h[:4] == b"\x1a\x45\xdf\xa3":
        return "mkv", ""
    if h[:3] == b"ID3" or (ext == ".mp3" and len(h) > 1 and h[0] == 0xFF and h[1] & 0xE0 == 0xE0):
        return "mp3", ""
    if h[:4] == b"fLaC":
        return "flac", ""
    if h[:4] == b"OggS":
        return "ogg", ""
    if h[:5] == b"{\\rtf":
        return "rtf", ""

    # Weaker, heuristic model formats
    if _looks_like_onnx(h, ext):
        return "onnx", "" if ext == ".onnx" else "heuristic match"
    if _looks_like_pickle(f, h, size):
        return "pickle", "never unpickle files you don't trust"

    if not h.strip(b"\0"):
        f.seek(max(len(h), size - 65536))
        if not f.read(65536).strip(b"\0"):
            return "zeros", "start and end are all zero bytes"
    text = _decode_text(h)
    if text is not None:
        return _classify_text(text, ext), ""
    return "unknown", entropy_note(h) + " | starts " + h[:8].hex(" ")


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0 = constant, 8 = random)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def entropy_note(data: bytes) -> str:
    e = entropy(data)
    if e > 7.9:
        kind = "encrypted or compressed"
    elif e > 6.0:
        kind = "compressed/media-like"
    elif e < 2.0:
        kind = "sparse/repetitive"
    else:
        kind = "structured binary"
    return f"entropy {e:.2f} bits/byte ({kind})"


# --------------------------------------------------------------------------- GGUF
_GGUF_SCALAR = {0: "B", 1: "b", 2: "H", 3: "h", 4: "I", 5: "i", 6: "f", 7: "?",
                10: "Q", 11: "q", 12: "d"}


class _GGUFReader:
    def __init__(self, f, endian: str, v1: bool):
        self.f, self.e, self.v1 = f, endian, v1

    def _read(self, n: int) -> bytes:
        b = self.f.read(n)
        if len(b) != n:
            raise EOFError
        return b

    def unpack(self, fmt: str):
        return struct.unpack(self.e + fmt, self._read(struct.calcsize(fmt)))[0]

    def count(self) -> int:
        return self.unpack("I" if self.v1 else "Q")

    def string(self, skip: bool = False):
        n = self.count()
        if n > (1 << 24):
            raise ValueError("implausible string length")
        if skip:
            self.f.seek(n, 1)
            return None
        return self._read(n).decode("utf-8", "replace")

    def value(self, vt: int):
        if vt in _GGUF_SCALAR:
            return self.unpack(_GGUF_SCALAR[vt])
        if vt == 8:
            return self.string()
        if vt == 9:                              # array: skip it
            item_t, n = self.unpack("I"), self.count()
            if item_t in _GGUF_SCALAR:
                self.f.seek(struct.calcsize(_GGUF_SCALAR[item_t]) * n, 1)
            elif item_t == 8:
                for _ in range(n):
                    self.string(skip=True)
            else:
                raise ValueError("unsupported nested array")
            return None
        raise ValueError(f"unknown value type {vt}")


def _gguf_note(f, size: int) -> str:
    wanted = {"general.architecture", "general.name", "general.file_type",
              "split.no", "split.count"}
    try:
        f.seek(4)
        raw = f.read(4)
        version = struct.unpack("<I", raw)[0]
        endian = "<"
        if version > 0xFFFF:                     # big-endian GGUF
            endian, version = ">", struct.unpack(">I", raw)[0]
        r = _GGUFReader(f, endian, v1=(version == 1))
        n_tensors, n_kv = r.count(), r.count()
        found = {}
        for _ in range(min(n_kv, 100_000)):
            if f.tell() > min(size, GGUF_META_SCAN_LIMIT):
                break
            key = r.string()
            val = r.value(r.unpack("I"))
            if key in wanted:
                found[key] = val
        parts = [found.get("general.architecture"), found.get("general.name")]
        ft = found.get("general.file_type")
        if isinstance(ft, int):
            parts.append(GGUF_FILE_TYPES.get(ft, f"ftype {ft}"))
        if found.get("split.count"):
            parts.append(f"shard {int(found.get('split.no', 0)) + 1}/{found['split.count']}")
        parts.append(f"GGUF v{version}" + (" big-endian" if endian == ">" else ""))
        parts.append(f"{n_tensors} tensors")
        if f.tell() > size:
            parts.append("TRUNCATED - incomplete download?")
        return " | ".join(str(p) for p in parts if p not in (None, ""))
    except (EOFError, ValueError, struct.error, OverflowError, MemoryError):
        return "header truncated or damaged - incomplete download?"


# --------------------------------------------------------------------------- others
def _safetensors_note(f, h: bytes, size: int):
    if len(h) < 10 or h[8:9] != b"{":
        return None
    n = struct.unpack_from("<Q", h, 0)[0]
    if n < 2 or n > SAFETENSORS_MAX_HEADER or 8 + n > size:
        return None
    if 8 + n <= len(h):
        raw = h[8:8 + n]
    else:
        f.seek(8)
        raw = f.read(n)
    try:
        meta = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(meta, dict):
        return None
    tensors = [v for k, v in meta.items()
               if k != "__metadata__" and isinstance(v, dict) and "dtype" in v]
    if not tensors and "__metadata__" not in meta:
        return None
    dtypes = "/".join(sorted({str(t["dtype"]) for t in tensors}))
    return f"{len(tensors)} tensors {dtypes}".strip()


def _zip_kind(f, h: bytes) -> tuple[str, str]:
    # ODF and EPUB store an uncompressed 'mimetype' file first: readable from the
    # header alone, so this works even for truncated files.
    if h[30:38] == b"mimetype":
        n_name, n_extra = struct.unpack_from("<HH", h, 26)
        csize = struct.unpack_from("<I", h, 18)[0]
        start = 30 + n_name + n_extra
        mt = h[start:start + min(csize, 200)].decode("ascii", "replace").strip()
        if mt in ODF_MIMES:
            return ODF_MIMES[mt], ""
    try:
        f.seek(0)
        with zipfile.ZipFile(f) as zf:
            names = zf.namelist()
            mimetype = ""
            if "mimetype" in names:
                mimetype = zf.read("mimetype")[:200].decode("ascii", "replace").strip()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError,
            NotImplementedError, RuntimeError):
        # central directory lost: the local headers' file names still say what it is
        for marker, kind in ((b"word/document.xml", "docx"), (b"xl/workbook.xml", "xlsx"), (b"ppt/presentation.xml", "pptx"),
                             (b"data.pkl", "pytorch"), (b"AndroidManifest.xml", "apk"), (b"META-INF/MANIFEST.MF", "jar")):
            if marker in h:
                return kind, "damaged or incomplete (identified from local headers)"
        return "zip", "damaged or incomplete"
    s = set(names)
    if any(n == "data.pkl" or n.endswith("/data.pkl") for n in names):
        return "pytorch", "zip format"
    if "config.json" in s and any(n.endswith(".weights.h5") for n in names):
        return "keras", ""
    if "word/document.xml" in s:
        return "docx", ""
    if "xl/workbook.xml" in s:
        return "xlsx", ""
    if "ppt/presentation.xml" in s:
        return "pptx", ""
    if mimetype in ODF_MIMES:
        return ODF_MIMES[mimetype], ""
    if "AndroidManifest.xml" in s:
        return "apk", ""
    if "META-INF/MANIFEST.MF" in s:
        return "jar", ""
    if names and all(n.endswith(".npy") for n in names):
        return "npz", f"{len(names)} arrays"
    return "zip", f"{len(names)} entries"


def _ole_kind(f, h: bytes) -> str:
    """Tell .doc/.xls/.ppt apart by the stream names in the CFB root directory."""
    try:
        shift = struct.unpack_from("<H", h, 0x1E)[0]
        sector = 1 << shift if 7 <= shift <= 16 else 512
        dir_sid = struct.unpack_from("<I", h, 0x30)[0]
        f.seek((dir_sid + 1) * sector)
        d = f.read(sector * 4) + h
    except (struct.error, OSError, OverflowError, ValueError):
        d = h
    u = lambda s: s.encode("utf-16-le")
    if u("WordDocument") in d:
        return "doc"
    if u("PowerPoint Document") in d:
        return "ppt"
    if u("Workbook") in d or u("Book") in d:
        return "xls"
    return "ole"


def _looks_like_onnx(h: bytes, ext: str) -> bool:
    # ONNX is a bare protobuf: field 1 (ir_version) varint first.
    if len(h) < 4 or h[0] != 0x08 or not 1 <= h[1] <= 20:
        return False
    if ext == ".onnx":
        return True
    return h[2] in (0x12, 0x1A, 0x22, 0x28, 0x32, 0x3A) and any(p in h[:512] for p in ONNX_PRODUCERS)


def _looks_like_pickle(f, h: bytes, size: int) -> bool:
    if len(h) < 3 or h[0] != 0x80 or h[1] not in (2, 3, 4, 5):
        return False
    f.seek(size - 1)
    return f.read(1) == b"."                      # STOP opcode


# --------------------------------------------------------------------------- text
def _decode_text(buf: bytes):
    if buf.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return buf[: len(buf) // 2 * 2].decode("utf-16")
        except UnicodeDecodeError:
            return None
    if buf.startswith(b"\xef\xbb\xbf"):
        buf = buf[3:]
    if b"\x00" in buf:
        return None
    try:
        s = buf.decode("utf-8")
    except UnicodeDecodeError as e:
        if e.start >= len(buf) - 4:              # multibyte char cut by the read window
            s = buf[: e.start].decode("utf-8", "ignore")
        else:
            s = buf.decode("cp1252", "replace")  # legacy 8-bit text
    if not s:
        return None
    bad = sum(1 for c in s if (ord(c) < 32 and c not in "\t\n\r\f\v\b\x1b") or c == "�")
    return s if bad <= len(s) * 0.01 else None


_EXT_TO_TEXT = {e: k for k in ("python", "markdown", "json", "html", "txt", "ipynb", "code")
                for e in TYPES[k].exts}
_FENCE = re.compile(r"```.*?```", re.S)
_PY = re.compile(
    r"^(?:\s*(?:async\s+)?def\s+\w+\s*\(|\s*class\s+\w+\s*[(:]|\s*import\s+[\w.]+"
    r"|\s*from\s+[.\w]+\s+import\s|if\s+__name__\s*==\s*['\"]__main__['\"]"
    r"|\s*@[\w.]+\s*(?:\(|$)|\s*(?:elif|except|finally|try|else)\b[^\n]*:\s*$|\s*self\.\w+\s*=)",
    re.M)
_MD = re.compile(
    r"^(?:#{1,6}\s+\S|\s{0,3}(?:[-*+]|\d+\.)\s+\S|\s{0,3}```|\s{0,3}>\s|\|.+\|\s*$"
    r"|\s{0,3}(?:-{3,}|\*{3,})\s*$)|\[[^\]\n]+\]\([^)\s]+\)|\*\*[^*\n]+\*\*",
    re.M)


def _classify_text(s: str, ext: str) -> str:
    claimed = _EXT_TO_TEXT.get(ext)
    if claimed in ("json", "ipynb", "html", "code"):
        return claimed      # a .rb/.js/.ts file is not Python even if it has def/class/import
    stripped = s.lstrip("﻿ \t\r\n")
    low = stripped[:300].lower()
    if stripped[:1] in ("{", "["):
        if '"nbformat"' in s and '"cells"' in s:
            return "ipynb"
        try:
            json.loads(s)
            return "json"
        except ValueError:
            if claimed is None and re.match(r'[\[{]\s*"', stripped):
                return "json"                     # large JSON cut by the read window
    if low.startswith(("<!doctype html", "<html", "<?xml", "<svg")):
        return "html"
    first = stripped.split("\n", 1)[0]
    if first.startswith("#!") and "python" in first:
        return "python"
    py = len(_PY.findall(_FENCE.sub("", s)))
    md = len(_MD.findall(s))
    if claimed in ("python", "markdown"):
        return claimed
    if claimed == "txt":
        return "python" if py >= 5 and py > md else "txt"
    if py >= 3 and py * 2 >= md:
        return "python"
    if md >= 3:
        return "markdown"
    return "txt"
