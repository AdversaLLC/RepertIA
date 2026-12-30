#!/usr/bin/env python3
"""hailstorm identify PATH...: say what each input really is, from its bytes, before any carving.

Never trusts the extension. Reports the container type, how complete it is, what is missing, whether the name
disagrees with the content, and which inputs are byte-identical (so each is processed once). Read-only; deletes nothing.
"""
import argparse, csv, hashlib, os, struct, sys

HEAD = 1 << 16
FIELDS = ["path", "size", "sha256", "type", "complete", "missing", "name_mismatch", "process", "duplicate_of", "detail"]
EXT_OF = {"SWF": {".swf"}, "ZIP": {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".whl", ".egg", ".odt", ".ods", ".odp", ".epub"},
          "PDF": {".pdf"}, "PNG": {".png"}, "JPEG": {".jpg", ".jpeg", ".jpe"}, "GIF": {".gif"}, "7z": {".7z"}, "RAR": {".rar"},
          "gzip": {".gz", ".tgz"}, "SQLite": {".sqlite", ".sqlite3", ".db"}, "ELF": {"", ".so", ".o", ".elf", ".bin"}, "PE": {".exe", ".dll", ".sys"},
          "text": {".txt", ".md", ".py", ".json", ".csv", ".xml", ".html", ".htm", ".log", ".ini", ".cfg", ".yml", ".yaml", ".c", ".h", ".js", ".css", ".sh"}}
IMAGE_EXT = {".img", ".dd", ".raw", ".bin", ".001", ".iso", ".vol", ".part", ""}


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def ntfs(b, size):
    bps, spc_raw = struct.unpack_from("<H", b, 11)[0], b[13]
    spc = (1 << (256 - spc_raw)) if spc_raw > 0x80 and 256 - spc_raw <= 16 else spc_raw
    cluster = bps * spc
    if bps not in (512, 1024, 2048, 4096) or not cluster:
        return "NTFS", "no", "boot sector fields are not valid (damaged boot sector)", ""
    declared = struct.unpack_from("<Q", b, 0x28)[0] * bps
    mft, mirr = (struct.unpack_from("<Q", b, o)[0] * cluster for o in (0x30, 0x38))
    missing = []
    if mft >= size:
        missing.append(f"MFT (starts at byte {mft:,}, past the end)")
    if mirr >= size:
        missing.append(f"MFT mirror (starts at byte {mirr:,}, past the end)")
    if declared > size:
        missing.append(f"{declared - size:,} of {declared:,} bytes the volume declares")
    kind = "NTFS volume" if not missing else "NTFS fragment"
    return kind, "yes" if not missing else "no", "; ".join(missing), f"cluster {cluster} bytes; volume declares {declared:,} bytes"


def fat(b, size):
    bps, spc, reserved, nfats = struct.unpack_from("<H", b, 11)[0], b[13], struct.unpack_from("<H", b, 14)[0], b[16]
    if bps not in (512, 1024, 2048, 4096) or spc == 0 or spc & (spc - 1) or nfats == 0:
        return None
    total = struct.unpack_from("<H", b, 19)[0] or struct.unpack_from("<I", b, 32)[0]
    fatsz = struct.unpack_from("<H", b, 22)[0] or struct.unpack_from("<I", b, 36)[0]
    if not total or not fatsz:
        return None
    declared, tables_end = total * bps, (reserved + nfats * fatsz) * bps
    missing = []
    if tables_end > size:
        missing.append("part of the file allocation tables")
    if declared > size:
        missing.append(f"{declared - size:,} of {declared:,} bytes the volume declares")
    return ("FAT volume" if not missing else "FAT fragment"), "yes" if not missing else "no", "; ".join(missing), f"volume declares {declared:,} bytes"


def classify(head, size):
    """(type, complete, missing, detail). complete is yes, no or unknown."""
    b = head
    if len(b) >= 512 and b[3:11] == b"NTFS    ":
        return ntfs(b, size)
    if len(b) >= 512 and b[3:11] == b"EXFAT   ":
        declared = struct.unpack_from("<Q", b, 72)[0] << b[108] if b[108] < 13 else 0
        miss = f"{declared - size:,} of {declared:,} bytes the volume declares" if declared > size else ""
        return ("exFAT volume" if not miss else "exFAT fragment"), "no" if miss else "yes", miss, "exFAT is identified only; Hailstorm carves it as raw bytes"
    if len(b) >= 512 and b[510:512] == b"\x55\xaa" and (b[54:57] == b"FAT" or b[82:87] == b"FAT32" or b[0] in (0xEB, 0xE9)):
        r = fat(b, size)
        if r:
            return r
    if len(b) >= 1024 + 264 and b[1080:1082] == b"\x53\xef":
        blocks = struct.unpack_from("<I", b, 1028)[0] | (struct.unpack_from("<I", b, 1024 + 0x150)[0] << 32 if struct.unpack_from("<I", b, 1024 + 0x60)[0] & 0x80 else 0)
        bsize = 1024 << min(struct.unpack_from("<I", b, 1048)[0], 6)
        declared = blocks * bsize
        compat, incompat = struct.unpack_from("<I", b, 1024 + 0x5C)[0], struct.unpack_from("<I", b, 1024 + 0x60)[0]
        name = "ext4" if incompat & 0x40 else "ext3" if compat & 0x4 else "ext2"
        miss = f"{declared - size:,} of {declared:,} bytes the volume declares" if declared > size else ""
        return (f"{name} volume" if not miss else f"{name} fragment"), "no" if miss else "yes", miss, "ext is identified only; Hailstorm carves it as raw bytes"
    if len(b) >= 1024 and b[512:520] == b"EFI PART":
        return "GPT disk image", "unknown", "", "run `hailstorm info` for its partitions"
    if len(b) >= 512 and b[510:512] == b"\x55\xaa" and any(b[446 + 16 * i + 4] for i in range(4)):
        return "MBR disk image", "unknown", "", "run `hailstorm info` for its partitions"
    if b[:3] in (b"FWS", b"CWS", b"ZWS") and len(b) >= 8 and 1 <= b[3] <= 60:
        declared = struct.unpack_from("<I", b, 4)[0]
        if b[:3] == b"FWS":
            miss = f"{declared - size:,} of {declared:,} declared bytes" if declared > size else ""
            return "SWF", "no" if miss else "yes", miss, f"version {b[3]}, uncompressed"
        return "SWF", "unknown", "", f"version {b[3]}, compressed ({b[:3].decode()}); declared uncompressed size {declared:,}"
    for sig, name in ((b"PK\x03\x04", "ZIP"), (b"%PDF-", "PDF"), (b"\x89PNG\r\n\x1a\n", "PNG"), (b"\xff\xd8\xff", "JPEG"), (b"GIF87a", "GIF"), (b"GIF89a", "GIF"),
                      (b"7z\xbc\xaf\x27\x1c", "7z"), (b"Rar!\x1a\x07", "RAR"), (b"\x1f\x8b\x08", "gzip"), (b"SQLite format 3\x00", "SQLite"), (b"\x7fELF", "ELF")):
        if b.startswith(sig):
            return name, "unknown", "", "identified by its signature; completeness is checked when it is carved or verified"
    if b[:2] == b"MZ" and len(b) >= 64:
        pe = struct.unpack_from("<I", b, 60)[0]
        if pe + 4 <= len(b) and b[pe:pe + 4] == b"PE\0\0":
            return "PE", "unknown", "", "Windows program"
    if not b:
        return "empty", "yes", "", ""
    if not any(b.count(z) > len(b) // 2 for z in (b"\0",)) and b.strip(b"\0"):
        sample = b[:4096]
        if sum(c in b"\t\n\r" or 32 <= c < 127 or c >= 0x80 for c in sample) >= len(sample) * 0.97 and b"\0" not in sample:
            return "text", "unknown", "", ""
    if not b.strip(b"\0"):
        return "unknown", "unknown", "", f"first {len(b):,} bytes are all zero; may still hold carvable data further in"
    return "unknown", "unknown", "", "no known signature at the start; carve it as raw bytes"


def mismatch(path, typ):
    ext = os.path.splitext(path)[1].lower()
    base = typ.split(" ")[0]
    if base in ("NTFS", "FAT", "exFAT", "ext2", "ext3", "ext4", "GPT", "MBR"):
        return "" if ext in IMAGE_EXT else f"named {ext} but the content is {typ}"
    if typ in EXT_OF:
        return "" if ext in EXT_OF[typ] else f"named {ext or '(no extension)'} but the content is {typ}"
    claims = [t for t, exts in EXT_OF.items() if ext in exts and t not in ("ELF",)]
    return f"named {ext} (suggests {claims[0]}) but the content is {typ}" if claims and typ not in ("empty",) else ""


def expand(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                dirs.sort()
                for n in sorted(files):
                    yield os.path.join(root, n)
        else:
            yield p


def identify(paths):
    rows, first = [], {}
    for p in expand(paths):
        r = dict.fromkeys(FIELDS, "")
        r["path"] = p
        try:
            if os.path.islink(p) or not (os.path.isfile(p) or os.path.exists(p) and not os.path.isdir(p)):
                raise OSError("not a regular file" if os.path.lexists(p) else "does not exist")
            with open(p, "rb") as f:
                head = f.read(HEAD)
                size = f.seek(0, os.SEEK_END)
            r["size"], r["sha256"] = size, sha256_of(p)
            r["type"], r["complete"], r["missing"], r["detail"] = classify(head, size)
            r["name_mismatch"] = mismatch(p, r["type"])
            if r["sha256"] in first:
                r["process"], r["duplicate_of"] = "no", first[r["sha256"]]
            else:
                first[r["sha256"]] = p
                r["process"] = "yes"
        except OSError as e:
            r["type"], r["process"], r["detail"] = "unreadable", "no", str(e)
        rows.append(r)
    return rows


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+", help="files or folders")
    ap.add_argument("--csv", help="also write the table to this file")
    a = ap.parse_args()
    rows = identify(a.paths)
    for r in rows:
        line = f"{r['type']:<16} complete={r['complete'] or '-':<8} {r['path']}"
        print(line)
        for k, label in (("missing", "missing"), ("name_mismatch", "NAME"), ("duplicate_of", "same bytes as"), ("detail", "note")):
            if r[k]:
                print(f"{'':<17}{label}: {r[k]}")
    if a.csv:
        with open(a.csv, "w", newline="") as f:
            w = csv.DictWriter(f, FIELDS)
            w.writeheader()
            w.writerows(rows)
    todo = sum(r["process"] == "yes" for r in rows)
    kinds = {}
    for r in rows:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    print(f"\n{len(rows)} inputs: " + ", ".join(f"{n} {k}" for k, n in sorted(kinds.items(), key=lambda x: -x[1])))
    print(f"{todo} to process; {sum(bool(r['duplicate_of']) for r in rows)} are byte-identical copies of another input; "
          f"{sum(bool(r['name_mismatch']) for r in rows)} have a name that disagrees with their content; "
          f"{sum(r['type'] == 'unreadable' for r in rows)} unreadable. Nothing was changed or deleted.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
