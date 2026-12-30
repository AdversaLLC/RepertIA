"""Tell a genuine photo from a system icon, UI graphic, screenshot or thumbnail.

Evidence used (each recorded as a reason, so the verdict is explainable):
  * camera EXIF (Make/Model/ExposureTime/FNumber/ISO/DateTimeOriginal)  -> photo
  * container/type: .ico/.cur are icons by definition
  * pixel size: <=256 px squares and standard icon sizes -> icon; <=320 px -> thumbnail
  * standard screen resolutions / screenshot software tags   -> screenshot
  * colour richness (needs Pillow): photos have thousands of colours, icons few
  * where it was found: system/icon/cache folders (only a hint, never decisive alone)
No dependency is required; Pillow, if installed, adds the colour evidence.
"""
from __future__ import annotations

import os
import struct

ICON_SIZES = {16, 20, 24, 32, 40, 48, 64, 72, 96, 128, 180, 192, 256}
SCREENS = {(1920, 1080), (1366, 768), (1280, 720), (1280, 800), (1440, 900), (1536, 864), (1600, 900),
           (1680, 1050), (2560, 1440), (2560, 1600), (2880, 1800), (3024, 1964), (3456, 2234), (3840, 2160),
           (1170, 2532), (1179, 2556), (1284, 2778), (1290, 2796), (1080, 2400), (1080, 1920), (750, 1334)}
SYSTEM_HINTS = ("/windows/", "/system32/", "/syswow64/", "/program files", "/usr/share/icons", "/usr/share/pixmaps",
                "/icons/", "/node_modules/", "/site-packages/", "/.cache/", "/appdata/local/", "/thumbcache",
                "/.thumbnails/", "/cache2/", "/temporary internet files", "/resources/", "/assets/", "/res/drawable",
                "/applications/", ".app/contents/", "/winsxs/", "/fonts/")


def _dims(h: bytes):
    """(width, height, format) from the header bytes, no decoding."""
    if h[:8] == b"\x89PNG\r\n\x1a\n" and len(h) >= 24:
        return struct.unpack(">II", h[16:24]) + ("png",)
    if h[:6] in (b"GIF87a", b"GIF89a") and len(h) >= 10:
        return struct.unpack("<HH", h[6:10]) + ("gif",)
    if h[:2] == b"BM" and len(h) >= 26:
        w, hh = struct.unpack("<ii", h[18:26])
        return (abs(w), abs(hh), "bmp")
    if h[:4] == b"\x00\x00\x01\x00" and len(h) >= 22:          # ICO: first entry (0 means 256)
        w, hh = h[6] or 256, h[7] or 256
        return (w, hh, "ico")
    if h[:4] == b"\x00\x00\x02\x00" and len(h) >= 22:
        return (h[6] or 256, h[7] or 256, "cur")
    if h[:4] == b"RIFF" and h[8:12] == b"WEBP":
        c = h[12:16]
        if c == b"VP8 " and len(h) >= 30:
            return (struct.unpack("<H", h[26:28])[0] & 0x3FFF, struct.unpack("<H", h[28:30])[0] & 0x3FFF, "webp")
        if c == b"VP8L" and len(h) >= 25:
            b = int.from_bytes(h[21:25], "little")
            return ((b & 0x3FFF) + 1, ((b >> 14) & 0x3FFF) + 1, "webp")
        if c == b"VP8X" and len(h) >= 30:
            return (int.from_bytes(h[24:27], "little") + 1, int.from_bytes(h[27:30], "little") + 1, "webp")
    if h[:3] == b"\xff\xd8\xff":
        i = 2
        while i + 9 < len(h):
            if h[i] != 0xFF:
                i += 1
                continue
            m = h[i + 1]
            if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7:
                i += 2
                continue
            seg = struct.unpack(">H", h[i + 2:i + 4])[0]
            if m in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                hh, w = struct.unpack(">HH", h[i + 5:i + 9])
                return (w, hh, "jpeg")
            i += 2 + seg
        return (0, 0, "jpeg")
    return (0, 0, "")


_TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x9003: "taken", 0x829A: "exposure",
         0x829D: "fnumber", 0x8827: "iso", 0x920A: "focal", 0xA434: "lens"}


def exif(h: bytes) -> dict:
    """Minimal EXIF reader for JPEG APP1 (IFD0 + Exif sub-IFD)."""
    out = {}
    i = h.find(b"Exif\x00\x00")
    if i < 0 or i + 14 > len(h):
        return out
    t = h[i + 6:]
    e = "<" if t[:2] == b"II" else ">" if t[:2] == b"MM" else None
    if not e:
        return out

    def ifd(off, depth=0):
        if depth > 2 or off + 2 > len(t):
            return
        n = struct.unpack(e + "H", t[off:off + 2])[0]
        for k in range(min(n, 256)):
            p = off + 2 + 12 * k
            if p + 12 > len(t):
                return
            tag, typ, cnt = struct.unpack(e + "HHI", t[p:p + 8])
            val = t[p + 8:p + 12]
            if tag == 0x8769:
                ifd(struct.unpack(e + "I", val)[0], depth + 1)
            elif tag in _TAGS:
                if typ == 2:                                   # ASCII
                    vo = struct.unpack(e + "I", val)[0] if cnt > 4 else p + 8
                    out[_TAGS[tag]] = t[vo:vo + cnt].split(b"\0")[0].decode("latin1", "replace").strip()
                elif typ == 3:
                    out[_TAGS[tag]] = struct.unpack(e + "H", val[:2])[0]
                elif typ in (5, 10):
                    vo = struct.unpack(e + "I", val)[0]
                    if vo + 8 <= len(t):
                        a, b = struct.unpack(e + ("II" if typ == 5 else "ii"), t[vo:vo + 8])
                        out[_TAGS[tag]] = round(a / b, 4) if b else 0
                elif typ == 4:
                    out[_TAGS[tag]] = struct.unpack(e + "I", val)[0]

    ifd(struct.unpack(e + "I", t[4:8])[0])
    return out


def _colours(path: str):
    try:
        from PIL import Image
    except ImportError:
        return None
    try:
        with Image.open(path) as im:
            im.draft("RGB", (128, 128))
            im = im.convert("RGBA").resize((64, 64))
            px = list(im.getdata())
        return len(set(px)), any(a < 250 for *_, a in px)
    except Exception:
        return None


def classify(path: str, head: bytes | None = None) -> dict:
    """Return {kind, confidence, reasons, width, height, camera}.
    kind: photo | screenshot | icon | thumbnail | graphic | not-an-image"""
    if head is None:
        with open(path, "rb") as f:
            head = f.read(256 * 1024)
    w, h, fmt = _dims(head)
    if not fmt:
        return {"kind": "not-an-image", "confidence": 1.0, "reasons": [], "width": 0, "height": 0, "camera": ""}
    reasons, score = [], {"photo": 0.0, "screenshot": 0.0, "icon": 0.0, "thumbnail": 0.0, "graphic": 0.1}
    ex = exif(head) if fmt == "jpeg" else {}
    camera = " ".join(x for x in (ex.get("make", ""), ex.get("model", "")) if x).strip()
    if camera:
        score["photo"] += 3
        reasons.append(f"camera EXIF: {camera}")
    if any(k in ex for k in ("exposure", "fnumber", "iso", "focal")):
        score["photo"] += 2
        reasons.append("exposure settings in EXIF")
    if ex.get("taken"):
        score["photo"] += 0.5
        reasons.append(f"taken {ex['taken']}")
    sw = str(ex.get("software", "")).lower()
    name = os.path.basename(path).lower()
    if fmt in ("ico", "cur"):
        score["icon"] += 5
        reasons.append(f".{fmt} icon container")
    big, small = max(w, h), min(w, h)
    if w and h:
        if big <= 256 and (w == h or (w in ICON_SIZES and h in ICON_SIZES)):
            score["icon"] += 2.5
            reasons.append(f"{w}x{h}: icon-sized")
        elif big <= 320:
            score["thumbnail"] += 1.5
            reasons.append(f"{w}x{h}: thumbnail-sized")
        if (w, h) in SCREENS or (h, w) in SCREENS:
            score["screenshot"] += 2
            reasons.append(f"{w}x{h}: a screen resolution")
        if small >= 800 and fmt in ("jpeg", "webp"):
            score["photo"] += 1
            reasons.append("large photographic format")
    if "screenshot" in name or "screen shot" in name or "snip" in sw or "screenshot" in sw:
        score["screenshot"] += 3
        reasons.append("screenshot name/software tag")
    if fmt == "png" and not camera:
        score["screenshot"] += 0.5 if small >= 600 else 0
        score["graphic"] += 0.5
    col = _colours(path)
    if col:
        n, alpha = col
        if n > 1500:
            score["photo"] += 1.5
            reasons.append(f"{n} colours (photographic)")
        elif n < 64:
            score["icon"] += 1
            score["graphic"] += 1
            reasons.append(f"only {n} colours")
        if alpha:
            score["icon"] += 1
            reasons.append("transparency")
    low = "/" + path.replace("\\", "/").lower()
    if any(s in low for s in SYSTEM_HINTS):
        score["icon"] += 1
        score["thumbnail"] += 0.5
        reasons.append("found in a system/app/cache folder")
    kind = max(score, key=score.get)
    total = sum(score.values()) or 1
    return {"kind": kind, "confidence": round(score[kind] / total, 2), "reasons": reasons,
            "width": w, "height": h, "camera": camera}
