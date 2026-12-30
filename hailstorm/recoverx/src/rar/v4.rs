//! RAR 1.5-4.x block parsing and its resync acceptance test.
use super::codec::crc32;
use super::{Block, Entry, Status};
use super::SIG4;
use crate::disk::{u16le, u32le, Disk};

/// RAR4 headers are at most 64 KiB by format (u16 size); real ones are tens to
/// hundreds of bytes. During resync we cap them at 4 KiB and check the cheap
/// file-header fields BEFORE the CRC: with a 64 KiB cap, random junk passed the
/// type test at 4% of offsets and each cost ~32 KiB of CRC (0.3 MiB/s).
pub(super) const RESYNC_MAX_HDR4: usize = 4096;

/// The header-CRC forms a RAR 1.5-4.x header may use (`h` = the whole header):
/// CRC32 of bytes 2..end, low 16 bits; old main headers checksum only bytes
/// 2..13; RAR 1.5/2.x file headers with an embedded comment (flag 0x08)
/// checksum only up to the end of the file name; the marker block is fixed.
fn crc_ok4(h: &[u8], want: u16) -> bool {
    let c16 = |b: &[u8]| (crc32(b) & 0xffff) as u16;
    let (ty, flags) = (h[2], u16le(h, 3));
    if c16(&h[2..]) == want || (ty == 0x72 && want == 0x6152) {
        return true;
    }
    if ty == 0x73 {
        return h.len() >= 13 && c16(&h[2..13]) == want;
    }
    if (ty == 0x74 || ty == 0x7a) && flags & 0x08 != 0 && h.len() >= 32 {
        let name_end = if flags & 0x100 != 0 { 40 } else { 32 } + u16le(h, 26) as usize;
        return name_end <= h.len() && c16(&h[2..name_end]) == want;
    }
    false
}

/// Field plausibility of a RAR4 file/newsub header (bytes from the block start).
pub(super) fn sane4_file(h: &[u8]) -> bool {
    if h.len() < 32 {
        return false;
    }
    let flags = u16le(h, 3);
    let base = if flags & 0x100 != 0 { 40 } else { 32 };
    let nsize = u16le(h, 26) as usize;
    h[15] <= 5 && (0x30..=0x35).contains(&h[25]) && nsize > 0 && (13..=50).contains(&h[24]) && base + nsize <= u16le(h, 5) as usize
}

// ---------- RAR 1.5–4.x ----------
pub(super) fn parse4(d: &Disk, pos: u64, file_len: u64, resync: bool) -> Option<Block> {
    if pos + 7 > file_len {
        return None;
    }
    let h7 = d.read_vec(pos, 11);
    let want = u16le(&h7, 0);
    let ty = h7[2];
    let flags = u16le(&h7, 3);
    let hsize = u16le(&h7, 5) as u64;
    if !(0x72..=0x7b).contains(&ty) || hsize < 7 || pos + hsize > file_len {
        return None;
    }
    if resync && hsize as usize > RESYNC_MAX_HDR4 {
        return None;
    }
    let h = d.read_vec(pos, hsize as usize);
    if resync && (ty == 0x74 || ty == 0x7a) && !sane4_file(&h) {
        return None;
    }
    if !crc_ok4(&h, want) {
        return None;
    }
    let mut add = if flags & 0x8000 != 0 && h.len() >= 11 { u32le(&h, 7) as u64 } else { 0 };
    let mut blk = Block { off: pos, hdr_len: hsize, data_len: 0, btype: ty as u64, entry: None, sane: ty != 0x72 || pos == 0 || d.read_vec(pos, 7) == SIG4 };
    if (ty == 0x74 || ty == 0x7a) && h.len() >= 32 {
        let mut packed = u32le(&h, 7) as u64;
        let mut unp = u32le(&h, 11) as u64;
        let file_crc = u32le(&h, 16);
        let method = h[25];
        let nsize = u16le(&h, 26) as usize;
        let mut no = 32usize;
        if flags & 0x100 != 0 && h.len() >= 40 {
            packed |= (u32le(&h, 32) as u64) << 32;
            unp |= (u32le(&h, 36) as u64) << 32;
            no = 40;
        }
        add = packed;
        let raw = h.get(no..no + nsize)?;
        blk.sane = h[15] <= 5 && (0x30..=0x35).contains(&method) && nsize > 0 && (13..=50).contains(&h[24]);
        let name = if flags & 0x200 != 0 { decode_unicode_name(raw) } else { String::from_utf8_lossy(raw).into_owned() };
        let name = name.replace('\\', "/");
        blk.entry = Some(Entry {
            name,
            is_dir: flags & 0xe0 == 0xe0,
            method: method.saturating_sub(0x30),
            packed,
            unpacked: unp,
            crc: Some(file_crc),
            encrypted: flags & 0x04 != 0,
            solid: flags & 0x10 != 0,
            split_before: flags & 0x01 != 0,
            split_after: flags & 0x02 != 0,
            service: ty == 0x7a,
            data_off: pos + hsize,
            status: Status::Ok,
        });
    }
    blk.data_len = add;
    Some(blk)
}

/// RAR 2.9+/3.x "unicode in ascii" filename: `ascii \0 encoded`. The encoded
/// part is a high byte followed by 2-bit opcodes, four per flag byte:
/// 0 = low byte only, 1 = low byte + high byte, 2 = full 16-bit LE char,
/// 3 = run: length L; if L&0x80, copy (L&0x7f)+2 chars from the ascii part
/// adding a correction byte, else copy L+2 chars verbatim.
pub fn decode_unicode_name(raw: &[u8]) -> String {
    let Some(z) = raw.iter().position(|&c| c == 0) else {
        return String::from_utf8_lossy(raw).into_owned();
    };
    let ascii = &raw[..z];
    let enc = &raw[z + 1..];
    if enc.is_empty() {
        return String::from_utf8_lossy(ascii).into_owned();
    }
    let high = enc[0] as u16;
    let mut out: Vec<u16> = Vec::new();
    let (mut ep, mut flags, mut fbits) = (1usize, 0u8, 0u32);
    while ep < enc.len() {
        if fbits == 0 {
            flags = enc[ep];
            ep += 1;
            fbits = 8;
        }
        fbits -= 2;
        let op = (flags >> fbits) & 3;
        match op {
            0 => {
                let Some(&c) = enc.get(ep) else { break };
                ep += 1;
                out.push(c as u16);
            }
            1 => {
                let Some(&c) = enc.get(ep) else { break };
                ep += 1;
                out.push(c as u16 | (high << 8));
            }
            2 => {
                let (Some(&lo), Some(&hi)) = (enc.get(ep), enc.get(ep + 1)) else { break };
                ep += 2;
                out.push(lo as u16 | ((hi as u16) << 8));
            }
            _ => {
                let Some(&l) = enc.get(ep) else { break };
                ep += 1;
                if l & 0x80 != 0 {
                    let Some(&corr) = enc.get(ep) else { break };
                    ep += 1;
                    for _ in 0..((l & 0x7f) as usize + 2) {
                        let p = out.len();
                        let a = *ascii.get(p).unwrap_or(&0);
                        out.push((a.wrapping_add(corr) as u16) | (high << 8));
                    }
                } else {
                    for _ in 0..(l as usize + 2) {
                        let p = out.len();
                        out.push(*ascii.get(p).unwrap_or(&0) as u16);
                    }
                }
            }
        }
    }
    String::from_utf16_lossy(&out)
}

/// Same for RAR4: type range, size >= 7, then the CRC16 forms parse4 accepts.
pub(super) fn cand4(w: &[u8], i: usize, abs: u64, len: u64) -> bool {
    if abs + 7 > len {
        return false;
    }
    let Some(&t) = w.get(i + 2) else { return false };
    if !(0x72..=0x7b).contains(&t) {
        return false;
    }
    if i + 7 > w.len() {
        return false;
    }
    let hs = u16le(w, i + 5) as usize;
    if hs < 7 || hs > RESYNC_MAX_HDR4 || abs + hs as u64 > len || i + hs > w.len() {
        return false;
    }
    let h = &w[i..i + hs];
    if (t == 0x74 || t == 0x7a) && !sane4_file(h) {
        return false;
    }
    crc_ok4(h, u16le(w, i))
}
