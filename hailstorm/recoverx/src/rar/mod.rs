//! RAR 1.5–4.x and RAR5 structure walker, salvager and rebuilder (clean-room).
//!
//! Sources: the public RAR archive-format notes (block layouts, vint, CRC rules)
//! plus the behaviour recovered from Remo Repair RAR (see RESEARCH_JOURNAL.md,
//! E1–E9): walk blocks, step over a recognised block by its size, and on an
//! unrecognised header advance ONE byte and retry (resync). Then rebuild an
//! archive from the blocks that survived.
//!
//! Where we differ on purpose: a candidate header is only accepted when its
//! header CRC matches (RAR5: CRC32; RAR4: low 16 bits of CRC32). Remo's
//! acceptance test is UNKNOWN (E10). The CRC gate keeps the false-accept rate
//! per candidate at about 2^-32 (RAR5) or 2^-16 (RAR4), after a cheap type and
//! size prefilter.
//!
//! Decompression is NOT implemented. Stored (method 0) entries are verified
//! by data CRC and can be extracted; compressed entries are listed, kept in
//! the rebuilt archive, and marked "compressed-unverified".
pub(crate) mod codec;
mod rebuild;
mod report;
mod v4;
mod v5;

pub use codec::crc32_update;
pub use rebuild::rebuild;
pub use report::{summary, to_json};

use crate::disk::{u16le, Disk};
use v4::{cand4, parse4};
use v5::{cand5, main5_flags, parse5, MAX_HDR5, RESYNC_MAX_HDR};

pub const SIG5: &[u8; 8] = b"Rar!\x1a\x07\x01\x00";
pub const SIG4: &[u8; 7] = b"Rar!\x1a\x07\x00";
/// Overlap between resync windows: at least one maximum resync header, so
/// every candidate checked in a window has its whole header inside it.
const OVERLAP: usize = 64 * 1024 + 32;

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Ok,
    CrcMismatch,
    Truncated,
    CompressedUnverified,
    Encrypted,
    Dir,
    Split,
}

impl Status {
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Ok => "ok",
            Status::CrcMismatch => "crc-mismatch",
            Status::Truncated => "truncated",
            Status::CompressedUnverified => "compressed-unverified",
            Status::Encrypted => "encrypted",
            Status::Dir => "dir",
            Status::Split => "split",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    pub is_dir: bool,
    pub method: u8, // 0 = store .. 5 = best (RAR4 0x30..0x35 normalised)
    pub packed: u64,
    pub unpacked: u64,
    pub crc: Option<u32>,
    pub encrypted: bool,
    pub solid: bool,
    pub split_before: bool,
    pub split_after: bool,
    pub service: bool, // RAR5 service header / RAR4 NEWSUB (CMT, QO, RR, ...)
    pub data_off: u64,
    pub status: Status,
}

#[derive(Clone, Debug)]
pub struct Block {
    pub off: u64,
    pub hdr_len: u64,  // header bytes, including CRC and size fields
    pub data_len: u64, // payload after the header
    pub btype: u64,
    pub entry: Option<Entry>,
    /// field values are plausible beyond the CRC (RAR4 file headers only;
    /// always true otherwise)
    pub sane: bool,
}

impl Block {
    pub fn end(&self) -> u64 {
// data_len comes from the file and can be any u64: never let it wrap
        self.off.saturating_add(self.hdr_len).saturating_add(self.data_len)
    }
}

#[derive(Debug, Default)]
pub struct Report {
    pub version: u8, // 4 or 5; 0 = no signature
    pub sig_off: u64,
    pub file_len: u64,
    pub volume: bool,
    pub volume_number: Option<u64>,
    pub solid: bool,
    pub recovery_record: bool,
    pub locked: bool,
    pub encrypted_headers: bool,
    pub main_found: bool,
    pub end_found: bool,
    pub blocks: Vec<Block>,
    pub damaged: Vec<(u64, u64)>, // [start, end) byte ranges skipped by resync
}

pub fn find_sig(d: &Disk) -> Option<(u8, u64)> {
    // SFX stubs put the signature after an executable; search the whole source
    let p5 = d.find(SIG5, 0, d.size);
    let p4 = d.find(SIG4, 0, d.size);
    match (p5, p4) {
        (Some(a), Some(b)) if b < a => Some((4, b)),
        (Some(a), _) => Some((5, a)),
        (None, Some(b)) => Some((4, b)),
        _ => None,
    }
}

/// Walk all blocks. Recognised block -> jump by its size (Remo E3).
/// Unrecognised -> advance 1 byte and retry (Remo E4), but accept a candidate
/// only when its header CRC matches. Positions are clamped to EOF (E5).
pub fn walk(d: &Disk) -> Report {
    walk_with(d, true)
}

/// `fast = false` is the literal Remo rule (try every byte); `fast = true`
/// skips offsets the prefilter proves the parser would reject. The test
/// `prefilter_is_exact` checks both give identical reports.
pub fn walk_with(d: &Disk, fast: bool) -> Report {
    let mut r = Report { file_len: d.size, ..Default::default() };
    let Some((ver, so)) = find_sig(d) else { return r };
    r.version = ver;
    r.sig_off = so;
    let len = d.size;
    let mut pos = so + if ver == 5 { 8 } else { 0 }; // RAR4 marker is itself a block
    let mut bad_start: Option<u64> = None;
    while pos < len {
        let cap = if bad_start.is_some() { RESYNC_MAX_HDR } else { MAX_HDR5 };
        let b = if ver == 5 { parse5(d, pos, len, cap) } else { parse4(d, pos, len, bad_start.is_some()) };
        match b {
            // RAR4's 16-bit header CRC lets about 1 random candidate in 65,536
            // through; measured on random junk that is ~0.6 false blocks per MiB,
            // and a false block with a random 32-bit data size jumps over real
            // blocks. After damage we therefore also require plausible fields
            // and, for a block that carries data, that the next block parses too.
            Some(b) if bad_start.is_some() && !accept_after_damage(d, &b, ver, len) => {
                pos = if fast { next_candidate(d, pos + 1, ver, len) } else { pos + 1 };
            }
            Some(b) => {
                if let Some(s) = bad_start.take() {
                    r.damaged.push((s, pos));
                }
                match (ver, b.btype) {
                    (5, 1) | (4, 0x73) => {
                        r.main_found = true;
                        let h = d.read_vec(b.off, b.hdr_len as usize);
                        if ver == 5 {
                            // archive flags follow type/flags/[extra]/[data] vints
                            if let Some(af) = main5_flags(&h) {
                                r.volume |= af.0 & 0x01 != 0;
                                r.solid |= af.0 & 0x04 != 0;
                                r.recovery_record |= af.0 & 0x08 != 0;
                                r.locked |= af.0 & 0x10 != 0;
                                r.volume_number = af.1;
                            }
                        } else {
                            let f = u16le(&h, 3);
                            r.volume |= f & 0x01 != 0;
                            r.locked |= f & 0x04 != 0;
                            r.solid |= f & 0x08 != 0;
                            r.recovery_record |= f & 0x40 != 0;
                            r.encrypted_headers |= f & 0x80 != 0;
                        }
                    }
                    (5, 4) => r.encrypted_headers = true,
                    (5, 5) | (4, 0x7b) => r.end_found = true,
                    (4, 0x78) => r.recovery_record = true,
                    _ => {}
                }
                let end = b.end().min(len);
                let stop = r.encrypted_headers || r.end_found;
                r.blocks.push(b);
                if stop {
                    break; // encrypted headers: nothing more is readable without the key
                }
                pos = end.max(pos + 1);
            }
            None => {
                if bad_start.is_none() {
                    bad_start = Some(pos);
                }
                // resync (Remo E4: +1 byte), sped up by skipping positions that
                // cannot pass the cheap type/size prefilter
                pos = if fast { next_candidate(d, pos + 1, ver, len) } else { pos + 1 };
            }
        }
    }
    if let Some(s) = bad_start {
        r.damaged.push((s, len));
    }
    r
}

/// Extra conditions for the first block found after damage.
/// - Main and encryption headers are never accepted after damage.
/// - An end-of-archive block counts only if it really ends the file; a false
///   one would stop the walk and would truncate the rebuilt archive.
/// - RAR4: fields must be plausible, and a block that carries data must be
///   followed by another valid block (or end exactly at EOF). The 16-bit CRC
///   alone let ~0.6 false blocks per MiB of junk through, and a false 32-bit
///   data size jumps over real blocks.
fn accept_after_damage(d: &Disk, b: &Block, ver: u8, len: u64) -> bool {
    // main and encryption headers exist only right after the signature; a false
    // one after damage would flip archive-wide flags (a false RAR4 main header
    // with flag 0x80 "encrypted headers" stopped a 64 MiB test walk)
    if (ver == 5 && (b.btype == 1 || b.btype == 4)) || (ver == 4 && (b.btype == 0x73 || b.btype == 0x72)) {
        return false;
    }
    let is_end = (ver == 5 && b.btype == 5) || (ver == 4 && b.btype == 0x7b);
    if is_end {
        return b.end() == len;
    }
    if ver == 4 {
        return b.sane && (b.data_len == 0 || b.end() == len || parse4(d, b.end(), len, false).is_some());
    }
    true
}

/// Next offset >= `from` whose bytes could start a header of this version.
/// Same acceptance set as stepping 1 byte at a time: it only skips offsets
/// that the parser would reject anyway, so results are identical, just faster.
fn next_candidate(d: &Disk, from: u64, ver: u8, len: u64) -> u64 {
    const WIN: u64 = 256 << 10;
    let mut p = from;
    while p < len {
        let n = (len - p).min(WIN + OVERLAP as u64);
        let w = d.read_vec(p, n as usize);
        let at_eof = p + w.len() as u64 >= len;
        // keep an overlap at least one max resync header long, so every
        // candidate checked here has its whole header inside the window
        let lim = if at_eof { w.len() } else { w.len().saturating_sub(OVERLAP).max(1) };
        for i in 0..lim {
            let ok = if ver == 5 { cand5(&w, i, p + i as u64, len) } else { cand4(&w, i, p + i as u64, len) };
            if ok {
                return p + i as u64;
            }
        }
        if at_eof || w.is_empty() {
            return len;
        }
        p += lim as u64;
    }
    len
}

/// Give every entry a status. Stored data is CRC-checked by streaming it.
pub fn verify(d: &Disk, r: &mut Report) {
    let len = r.file_len;
    let solid = r.solid;
    for b in r.blocks.iter_mut() {
        let Some(e) = b.entry.as_mut() else { continue };
        e.solid |= solid;
        e.status = if e.is_dir {
            Status::Dir
        } else if e.data_off.saturating_add(e.packed) > len {
            Status::Truncated
        } else if e.encrypted {
            Status::Encrypted
        } else if e.split_before || e.split_after {
            Status::Split
        } else if e.method != 0 {
            Status::CompressedUnverified
        } else {
            match e.crc {
                None => Status::Ok, // no checksum stored (RAR5 may use BLAKE2 extra instead)
                Some(want) => {
                    let mut c = 0u32;
                    let mut off = e.data_off;
                    let end = e.data_off + e.packed;
                    let mut buf = vec![0u8; 1 << 20];
                    while off < end {
                        let n = ((end - off) as usize).min(buf.len());
                        d.read_at(off, &mut buf[..n]);
                        c = crc32_update(c, &buf[..n]);
                        off += n as u64;
                    }
                    if c == want { Status::Ok } else { Status::CrcMismatch }
                }
            }
        };
    }
}

#[cfg(test)]
mod tests {
    use super::codec::{crc32, put_vint, vint};
    use super::rebuild::end_block;
    use super::*;
    use crate::disk::u32le;
    #[test]
    fn crc32_known_vector() {
        // standard check value for "123456789"
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
    #[test]
    fn vint_roundtrip() {
        for v in [0u64, 1, 127, 128, 300, 16383, 16384, u32::MAX as u64, u64::MAX >> 1] {
            let mut b = Vec::new();
            put_vint(&mut b, v);
            assert_eq!(vint(&b, 0), Some((v, b.len())));
        }
        assert_eq!(vint(&[0x80; 11], 0), None); // over 10 bytes is invalid
    }
    /// Needs the rarfile fixtures: RAR_FIXTURES=<rarfile>/test/files cargo test -- --include-ignored
    #[test]
    #[ignore = "needs RAR_FIXTURES"]
    fn prefilter_is_exact() {
        let dir = std::env::var("RAR_FIXTURES").expect("set RAR_FIXTURES to rarfile/test/files");
        let tmp = std::env::temp_dir().join("rx_prefilter");
        let _ = std::fs::create_dir_all(&tmp);
        let mut n = 0;
        for ent in std::fs::read_dir(&dir).unwrap().flatten() {
            let p = ent.path();
            if p.extension().is_none_or(|e| e != "rar") {
                continue;
            }
            let mut b = std::fs::read(&p).unwrap();
            // damage a byte every 37 bytes after the signature to force resyncs
            for i in (20..b.len()).step_by(37) {
                b[i] ^= 0x5a;
            }
            let f = tmp.join(p.file_name().unwrap());
            std::fs::write(&f, &b).unwrap();
            let d = Disk::open(f.to_str().unwrap()).unwrap();
            let (a, z) = (walk_with(&d, true), walk_with(&d, false));
            assert_eq!(a.damaged, z.damaged, "{}", p.display());
            assert_eq!(a.blocks.len(), z.blocks.len(), "{}", p.display());
            n += 1;
        }
        assert!(n > 30);
    }
    #[test]
    fn huge_data_size_does_not_wrap() {
        let b = Block { off: 16, hdr_len: 28, data_len: u64::MAX, btype: 2, entry: None, sane: true };
        assert_eq!(b.end(), u64::MAX);
    }
    #[test]
    fn end_blocks_self_validate() {
        let e5 = end_block(5);
        assert_eq!(u32le(&e5, 0), crc32(&e5[4..]));
        let e4 = end_block(4);
        assert_eq!(u16le(&e4, 0), (crc32(&e4[2..]) & 0xffff) as u16);
    }
}
