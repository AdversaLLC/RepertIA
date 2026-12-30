"""Suggest a readable name for a recovered file from its own content.

A carved file has no name left; it is called by its offset. Many files carry a
title inside. This reads it, and never renames anything: the suggestion is a
label in the manifest, with its basis. Reading is bounded, and every title is
treated as hostile text. Spec: docs/specs/003-names-and-document-text/spec.md.

The idea of naming a file from its content comes from autorename-pdf and
local_file_organizer; no code from either was read or used."""
import json, re, struct, zipfile

READ_LIMIT = 1 << 20        # bytes read from the head (and from the tail) of a file
MEMBER_LIMIT = 1 << 20      # largest Office metadata member that is opened
MAX_STEM = 80


def clean(title):
    """A safe file-name stem from untrusted text, or '' if nothing usable is left."""
    if not isinstance(title, str):
        return ""
    t = "".join(c if (c.isalnum() or c in " ._-()'&,+") else " " for c in title)
    t = " ".join(t.split()).strip(" .-_")
    return t[:MAX_STEM].rstrip(" .-_") if any(c.isalnum() for c in t) else ""


def _pdf_string(raw):
    """Decode a PDF literal string body: escapes, then UTF-16 (with BOM) or Latin-1."""
    out, i = bytearray(), 0
    esc = {b"n": 10, b"r": 13, b"t": 9, b"b": 8, b"f": 12}
    while i < len(raw):
        c = raw[i:i + 1]
        if c == b"\\" and i + 1 < len(raw):
            n = raw[i + 1:i + 2]
            if n in esc:
                out.append(esc[n])
                i += 2
            elif n.isdigit():
                m = re.match(rb"[0-7]{1,3}", raw[i + 1:i + 4])
                out.append(int(m.group(), 8) & 0xFF)
                i += 1 + len(m.group())
            else:
                out += n
                i += 2
        else:
            out += c
            i += 1
    b = bytes(out)
    return b[2:].decode("utf-16-be", "ignore") if b.startswith(b"\xfe\xff") else b.decode("latin-1")


def _pdf(head, tail):
    for blob in (tail, head):                       # the newest document information is nearest the end
        hits = list(re.finditer(rb"/Title\s*\(((?:\\.|[^\\()])*)\)", blob, re.S))
        if hits:
            return _pdf_string(hits[-1].group(1))
        hits = list(re.finditer(rb"/Title\s*<([0-9A-Fa-f\s]+)>", blob))
        if hits:
            h = re.sub(rb"\s", b"", hits[-1].group(1))
            b = bytes.fromhex((h + b"0" * (len(h) % 2)).decode())
            return b[2:].decode("utf-16-be", "ignore") if b.startswith(b"\xfe\xff") else b.decode("latin-1")
        m = re.search(rb"<dc:title>.*?<rdf:li[^>]*>([^<]{1,300})</rdf:li>", blob, re.S)
        if m:
            return m.group(1).decode("utf-8", "ignore")
    return ""


def _markdown(text):
    lines = text.splitlines()[:60]
    for i, line in enumerate(lines):
        m = re.match(r"\s{0,3}#{1,2}\s+(.+?)\s*#*\s*$", line)
        if m:
            return m.group(1)
        if i + 1 < len(lines) and line.strip() and re.match(r"\s{0,3}=+\s*$", lines[i + 1]):
            return line.strip()
    return ""


def _office(path, member):
    with zipfile.ZipFile(path) as z:
        info = z.getinfo(member)                    # KeyError if the member is not there
        if info.file_size > MEMBER_LIMIT:
            return ""
        with z.open(info) as f:
            xml = f.read(MEMBER_LIMIT + 1)
    m = re.search(rb"<dc:title[^>]*>([^<]{1,300})</dc:title>", xml)
    return m.group(1).decode("utf-8", "ignore") if m else ""


def _gguf(head):
    """general.name from the GGUF key/value block, without loading anything."""
    if len(head) < 24 or head[:4] != b"GGUF":
        return ""
    n_kv, pos = struct.unpack_from("<Q", head, 16)[0], 24
    size = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}

    def string(p):
        n = struct.unpack_from("<Q", head, p)[0]
        if n > 65536 or p + 8 + n > len(head):
            raise ValueError
        return head[p + 8:p + 8 + n], p + 8 + n

    def skip(t, p):
        if t in size:
            return p + size[t]
        if t == 8:
            return string(p)[1]
        if t == 9:
            et, cnt = struct.unpack_from("<IQ", head, p)
            p += 12
            if et in size:
                return p + size[et] * cnt
            for _ in range(cnt):
                p = skip(et, p)
            return p
        raise ValueError

    try:
        for _ in range(min(n_kv, 4096)):
            key, pos = string(pos)
            t = struct.unpack_from("<I", head, pos)[0]
            pos += 4
            if key == b"general.name" and t == 8:
                return string(pos)[0].decode("utf-8", "ignore")
            pos = skip(t, pos)
            if pos > len(head):
                break
    except (ValueError, struct.error):
        pass
    return ""


def _safetensors(head):
    if len(head) < 10:
        return ""
    n = struct.unpack_from("<Q", head, 0)[0]
    if not 2 <= n <= len(head) - 8:
        return ""
    try:
        meta = json.loads(head[8:8 + n]).get("__metadata__") or {}
    except (ValueError, AttributeError):
        return ""
    return next((str(meta[k]) for k in ("modelspec.title", "title", "name", "ss_output_name") if isinstance(meta.get(k), str) and meta[k].strip()), "")


def _python(text):
    m = re.match(r'(?:#![^\n]*\n)?(?:#[^\n]*\n|\s*\n)*\s*[ru]?("""|\'\'\')\s*([^\n]{3,120})', text)
    return m.group(2).split('"""')[0].split("'''")[0] if m else ""


OFFICE = {"docx": "docProps/core.xml", "xlsx": "docProps/core.xml", "pptx": "docProps/core.xml", "odt": "meta.xml", "ods": "meta.xml", "odp": "meta.xml"}
BASIS = {"pdf": "PDF document title", "markdown": "first Markdown heading", "html": "HTML title", "gguf": "GGUF general.name",
         "safetensors": "safetensors metadata", "python": "module docstring"}


def suggest(path, typ, ext):
    """(suggested file name, basis) for one recovered file, or ('', ''). Never raises on bad content."""
    try:
        if typ in OFFICE:
            title, basis = _office(path, OFFICE[typ]), "Office document title"
        elif typ in BASIS:
            with open(path, "rb") as f:
                head = f.read(READ_LIMIT)
                tail = b""
                if typ == "pdf":
                    f.seek(0, 2)
                    if f.tell() > READ_LIMIT:
                        f.seek(max(READ_LIMIT, f.tell() - READ_LIMIT))
                        tail = f.read(READ_LIMIT)
            text = head.decode("utf-8", "ignore")
            title = {"pdf": lambda: _pdf(head, tail), "markdown": lambda: _markdown(text),
                     "html": lambda: (re.search(r"<title[^>]*>([^<]{1,300})</title>", text, re.I | re.S) or [None, ""])[1],
                     "gguf": lambda: _gguf(head), "safetensors": lambda: _safetensors(head), "python": lambda: _python(text)}[typ]()
            basis = BASIS[typ]
        else:
            return "", ""
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, MemoryError):
        return "", ""
    stem = clean(title)
    return (stem + ext, basis) if stem else ("", "")
