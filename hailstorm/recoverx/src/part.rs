//! Partition tables (MBR/GPT), file-system identification, and a TestDisk-style
//! search for lost partitions when the table is gone or wrong.
use crate::disk::{u16le, u32le, u64le, Disk};

#[derive(Clone, Debug)]
pub struct Part {
    pub index: usize,
    pub scheme: &'static str, // MBR | GPT | none | found
    pub start: u64,
    pub size: u64,
    pub fs: String,
    pub note: String,
    pub boot: u64, // absolute offset of the boot sector to parse (backup if the main one is lost)
}

pub fn fs_at(d: &Disk, off: u64) -> String {
    let b = d.read_vec(off, 4096);
    if b.len() < 512 {
        return String::new();
    }
    let at = |o: usize, m: &[u8]| b.len() >= o + m.len() && &b[o..o + m.len()] == m;
    if at(3, b"NTFS    ") {
        return "NTFS".into();
    }
    if at(3, b"EXFAT   ") {
        return "exFAT".into();
    }
    if at(82, b"FAT32   ") {
        return "FAT32".into();
    }
    if at(54, b"FAT16   ") || at(54, b"FAT12   ") || (at(510, b"\x55\xaa") && fat_bpb_ok(&b)) {
        return if at(54, b"FAT12") { "FAT12".into() } else { "FAT16".into() };
    }
    if at(32, b"NXSB") {
        return "APFS".into();
    }
    if at(3, b"-FVE-FS-") {
        return "BitLocker".into();
    }
    if at(0, b"LUKS\xba\xbe") {
        return "LUKS".into();
    }
    if at(0, b"XFSB") {
        return "XFS".into();
    }
    let sb = d.read_vec(off + 1024, 1024);
    if sb.len() >= 100 && sb[56] == 0x53 && sb[57] == 0xEF {
        let incompat = u32le(&sb, 96);
        return if incompat & 0x40 != 0 { "ext4".into() } else { "ext2/3".into() };
    }
    if sb.len() >= 2 && (&sb[..2] == b"H+" || &sb[..2] == b"HX") {
        return "HFS+".into();
    }
    if d.read_vec(off + 65536 + 64, 8) == b"_BHRfS_M" {
        return "btrfs".into();
    }
    String::new()
}

fn fat_bpb_ok(b: &[u8]) -> bool {
    let bps = u16le(b, 11);
    let spc = b[13];
    matches!(bps, 512 | 1024 | 2048 | 4096) && spc.is_power_of_two() && b[16] >= 1 && b[16] <= 2 && u16le(b, 14) > 0
}

/// Size in bytes a file system says it occupies (to chain backup boot sectors).
pub fn fs_size(d: &Disk, off: u64, fs: &str) -> Option<u64> {
    let b = d.read_vec(off, 512);
    if b.len() < 512 {
        return None;
    }
    match fs {
        "NTFS" => Some((u64le(&b, 0x28) + 1) * u16le(&b, 11) as u64),
        "FAT32" | "FAT16" | "FAT12" => {
            let n = if u16le(&b, 19) != 0 { u16le(&b, 19) as u64 } else { u32le(&b, 32) as u64 };
            Some(n * u16le(&b, 11) as u64)
        }
        "exFAT" => Some(u64le(&b, 72) << b[108]),
        "ext4" | "ext2/3" => {
            let sb = d.read_vec(off + 1024, 1024);
            Some(u32le(&sb, 4) as u64 * (1024u64 << u32le(&sb, 24)))
        }
        _ => None,
    }
}

pub fn table(d: &Disk) -> Vec<Part> {
    let mut parts = Vec::new();
    let mbr = d.read_vec(0, 512);
    if mbr.len() == 512 && &mbr[510..] == b"\x55\xaa" && fs_at(d, 0).is_empty() {
        let ents: Vec<(u8, u64, u64)> = (0..4)
            .map(|i| {
                let e = &mbr[446 + 16 * i..462 + 16 * i];
                (e[4], u32le(e, 8) as u64, u32le(e, 12) as u64)
            })
            .collect();
        if ents.iter().any(|e| e.0 == 0xEE) {
            let h = d.read_vec(512, 92);
            if h.len() == 92 && &h[..8] == b"EFI PART" {
                let (lba, count, esz) = (u64le(&h, 72), u32le(&h, 80) as usize, u32le(&h, 84) as usize);
                let tbl = d.read_vec(lba * 512, count * esz);
                for i in 0..count {
                    let e = &tbl[i * esz..((i + 1) * esz).min(tbl.len())];
                    if e.len() < 128 || e[..16].iter().all(|&x| x == 0) {
                        continue;
                    }
                    let (first, last) = (u64le(e, 32), u64le(e, 40));
                    let name: String = char::decode_utf16(e[56..128].chunks(2).map(|c| u16le(c, 0)))
                        .map(|c| c.unwrap_or('?'))
                        .take_while(|&c| c != '\0')
                        .collect();
                    let start = first * 512;
                    parts.push(Part {
                        index: i + 1,
                        scheme: "GPT",
                        start,
                        size: (last - first + 1) * 512,
                        fs: fs_at(d, start),
                        note: name,
                        boot: start,
                    });
                }
                return parts;
            }
        }
        for (i, &(t, lba, n)) in ents.iter().enumerate() {
            if t != 0 && n != 0 && t != 0x05 && t != 0x0F {
                let start = lba * 512;
                parts.push(Part { index: i + 1, scheme: "MBR", start, size: n * 512, fs: fs_at(d, start), note: format!("type 0x{t:02x}"), boot: start });
            }
        }
        if !parts.is_empty() {
            return parts;
        }
    }
    let fs = fs_at(d, 0);
    if !fs.is_empty() {
        parts.push(Part { index: 0, scheme: "none", start: 0, size: d.size, fs, note: "whole image".into(), boot: 0 });
    }
    parts
}

/// TestDisk-style "Quick Search": look for file-system boot sectors / superblocks
/// on 1 MiB and old 63-sector boundaries; NTFS also keeps a backup boot sector
/// in its last sector, from which a lost volume's start can be rebuilt.
pub fn search_lost(d: &Disk, known: &[Part]) -> Vec<Part> {
    let mut found: Vec<Part> = Vec::new();
    let covered = |off: u64, found: &Vec<Part>| {
        known.iter().chain(found.iter()).any(|p| off >= p.start && off < p.start + p.size.max(1))
    };
    let mut cands: Vec<u64> = (0..d.size / (1 << 20)).map(|m| m << 20).collect();
    cands.extend((1..(d.size / 512 / 63).min(1 << 16)).map(|c| c * 63 * 512));
    cands.sort_unstable();
    cands.dedup();
    for off in cands {
        if covered(off, &found) {
            continue;
        }
        let fs = fs_at(d, off);
        if fs.is_empty() || fs == "BitLocker" {
            continue;
        }
        let size = fs_size(d, off, &fs).unwrap_or(0);
        if size == 0 || off + size > d.size + (1 << 20) {
            continue;
        }
        found.push(Part { index: 0, scheme: "found", start: off, size, fs, note: "boot sector found".into(), boot: off });
    }
    // NTFS backup boot sectors live in the volume's last sector: check every sector, in big chunks.
    const CH: u64 = 8 << 20;
    let mut base = 0u64;
    while base < d.size {
        let buf = d.read_vec(base, CH as usize);
        let mut i = 0usize;
        while i + 512 <= buf.len() {
            let off = base + i as u64;
            if &buf[i + 3..i + 11] == b"NTFS    " && &buf[i + 510..i + 512] == b"\x55\xaa" && !covered(off, &found) {
                let bps = u16le(&buf, i + 11) as u64;
                let sz = (u64le(&buf, i + 0x28) + 1) * bps;
                if let Some(start) = (off + bps).checked_sub(sz) {
                    if start != off && !covered(start, &found) && start % 512 == 0 {
                        found.push(Part {
                            index: 0,
                            scheme: "found",
                            start,
                            size: sz,
                            fs: "NTFS".into(),
                            note: "rebuilt from NTFS backup boot sector (main boot sector lost)".into(),
                            boot: off,
                        });
                    }
                }
            }
            i += 512;
        }
        if buf.len() < CH as usize {
            break;
        }
        base += CH;
    }
    found
}
