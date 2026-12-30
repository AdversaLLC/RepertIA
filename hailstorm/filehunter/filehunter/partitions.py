"""List partitions (MBR / GPT) of a disk image or device and name their file systems."""
from __future__ import annotations

import struct
import uuid

GPT_TYPES = {
    "c12a7328-f81f-11d2-ba4b-00a0c93ec93b": "EFI system",
    "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7": "Microsoft basic data",
    "e3c9e316-0b5c-4db8-817d-f92df00215ae": "Microsoft reserved",
    "de94bba4-06d1-4d40-a16a-bfd50179d6ac": "Windows recovery",
    "0fc63daf-8483-4772-8e79-3d69d8477de4": "Linux filesystem",
    "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f": "Linux swap",
    "e6d6d379-f507-44c2-a23c-238f2a3df928": "Linux LVM",
    "a19d880f-05fc-4d3b-a006-743f0f84911e": "Linux RAID",
    "7c3457ef-0000-11aa-aa11-00306543ecac": "Apple APFS",
    "48465300-0000-11aa-aa11-00306543ecac": "Apple HFS+",
}
MBR_TYPES = {0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32 (LBA)", 0x06: "FAT16", 0x0E: "FAT16 (LBA)",
             0x83: "Linux", 0x82: "Linux swap", 0x8E: "Linux LVM", 0xAF: "HFS+", 0xEE: "GPT protective",
             0x05: "Extended", 0x0F: "Extended (LBA)", 0x27: "Windows recovery"}


def filesystem_at(f, off: int) -> str:
    """Name the file system that starts at byte offset `off` from its superblock magic."""
    def at(o, n):
        f.seek(off + o)
        return f.read(n)
    b = at(0, 4096)
    if len(b) < 512:
        return ""
    if b[3:11] == b"NTFS    ":
        return "NTFS"
    if b[3:11] == b"EXFAT   ":
        return "exFAT"
    if b[82:90] == b"FAT32   ":
        return "FAT32"
    if b[54:62] in (b"FAT12   ", b"FAT16   "):
        return b[54:59].decode()
    if b[32:36] == b"NXSB":
        return "APFS"
    if b[3:11] == b"-FVE-FS-":
        return "BitLocker (encrypted)"
    if b[:6] == b"LUKS\xba\xbe":
        return "LUKS (encrypted)"
    if b[:4] == b"XFSB":
        return "XFS"
    sb = at(1024, 1024)
    if len(sb) >= 64 and sb[56:58] == b"\x53\xef":
        compat = struct.unpack_from("<I", sb, 92)[0]
        incompat = struct.unpack_from("<I", sb, 96)[0]
        return "ext4" if incompat & 0x40 else "ext3" if compat & 0x4 else "ext2"
    if sb[:2] in (b"H+", b"HX"):
        return "HFS+"
    if at(65536 + 64, 8) == b"_BHRfS_M":
        return "btrfs"
    if at(32769, 5) == b"CD001":
        return "ISO 9660"
    if b[510:512] == b"\x55\xaa":
        return "boot sector (unknown FS)"
    return ""


def list_partitions(path: str, sector: int = 512):
    """Return [{index, scheme, type, start, size, fs, name}] ; a bare FS image gives one entry."""
    parts = []
    with open(path, "rb") as f:
        total = f.seek(0, 2)
        f.seek(0)
        mbr = f.read(512)
        if len(mbr) == 512 and mbr[510:512] == b"\x55\xaa" and filesystem_at(f, 0) in ("", "boot sector (unknown FS)"):
            entries = [struct.unpack_from("<B3xB3xII", mbr, 446 + 16 * i) for i in range(4)]
            if any(e[1] == 0xEE for e in entries):
                f.seek(sector)
                hdr = f.read(92)
                if hdr[:8] == b"EFI PART":
                    lba, count, esize = struct.unpack_from("<QII", hdr, 72)
                    f.seek(lba * sector)
                    table = f.read(count * esize)
                    for i in range(count):
                        e = table[i * esize:(i + 1) * esize]
                        if len(e) < 128 or e[:16] == b"\0" * 16:
                            continue
                        tguid = str(uuid.UUID(bytes_le=e[:16]))
                        first, last = struct.unpack_from("<QQ", e, 32)
                        name = e[56:128].decode("utf-16-le", "ignore").rstrip("\0")
                        start = first * sector
                        parts.append({"index": i + 1, "scheme": "GPT", "type": GPT_TYPES.get(tguid, tguid),
                                      "start": start, "size": (last - first + 1) * sector,
                                      "fs": filesystem_at(f, start), "name": name})
                    return parts
            for i, (_, ptype, lba, count) in enumerate(entries):
                if ptype and count:
                    start = lba * sector
                    parts.append({"index": i + 1, "scheme": "MBR", "type": MBR_TYPES.get(ptype, f"0x{ptype:02x}"),
                                  "start": start, "size": count * sector,
                                  "fs": filesystem_at(f, start), "name": ""})
            if parts:
                return parts
        fs = filesystem_at(f, 0)
        if fs:
            parts.append({"index": 0, "scheme": "none", "type": "whole image", "start": 0,
                          "size": total, "fs": fs, "name": ""})
    return parts
