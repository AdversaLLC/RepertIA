//! RAR5 block parsing and its resync acceptance test.
use super::codec::{crc32, vint};
use super::{Block, Entry, Status};
use crate::disk::{u32le, Disk};

/// The format caps a RAR5 header at 2 MiB.
pub(super) const MAX_HDR5: u64 = 2 * 1024 * 1024;
/// While resyncing through damage we only accept headers up to 64 KiB and
/// with header flags < 0x80 (all defined RAR5 header flags fit in 7 bits).
/// Random bytes pass a 3-byte size vint + type check about 1 in 400 offsets,
/// and checking a 2 MiB candidate header costs 2 MiB of CRC, so without this
/// cap resync is quadratic in practice (measured: 8 MiB of junk took 52 s).
pub(super) const RESYNC_MAX_HDR: u64 = 64 * 1024;

// ---------- RAR5 ----------
pub(super) fn parse5(d: &Disk, pos: u64, file_len: u64, max_hdr: u64) -> Option<Block> {
    if pos + 7 > file_len {
        return None;
    }
    let head = d.read_vec(pos, 4 + 10 + 4);
    let want = u32le(&head, 0);
    let (hsize, vl) = vint(&head, 4)?;
    if hsize < 2 || hsize > max_hdr {
        return None;
    }
    // cheap prefilter: header type is the first vint of the header body
    let ty = *head.get(4 + vl)?;
    if !(1..=5).contains(&ty) {
        return None;
    }
    let hdr_total = 4 + vl as u64 + hsize;
    if pos + hdr_total > file_len {
        return None;
    }
    let h = d.read_vec(pos, hdr_total as usize);
    if crc32(&h[4..]) != want {
        return None;
    }
    let b = &h[4 + vl..]; // header body
    let mut o = 0usize;
    let (btype, n) = vint(b, o)?;
    o += n;
    let (hflags, n) = vint(b, o)?;
    o += n;
    if max_hdr == RESYNC_MAX_HDR && hflags >= 0x80 {
        return None;
    }
    let mut extra = 0u64;
    let mut data = 0u64;
    if hflags & 0x01 != 0 {
        let (v, n) = vint(b, o)?;
        extra = v;
        o += n;
    }
    if hflags & 0x02 != 0 {
        let (v, n) = vint(b, o)?;
        data = v;
        o += n;
    }
    let mut blk = Block { off: pos, hdr_len: hdr_total, data_len: data, btype, entry: None, sane: true };
    if btype == 2 || btype == 3 {
        let (fflags, n) = vint(b, o)?;
        o += n;
        let (unp, n) = vint(b, o)?;
        o += n;
        let (_attr, n) = vint(b, o)?;
        o += n;
        if fflags & 0x02 != 0 {
            o += 4; // mtime
        }
        let crc = if fflags & 0x04 != 0 {
            let c = u32le(b.get(o..o + 4)?, 0);
            o += 4;
            Some(c)
        } else {
            None
        };
        let (comp, n) = vint(b, o)?;
        o += n;
        let (_host, n) = vint(b, o)?;
        o += n;
        let (nlen, n) = vint(b, o)?;
        o += n;
        let name = String::from_utf8_lossy(b.get(o..o + nlen as usize)?).into_owned();
        o += nlen as usize;
        // extra area: records of (size vint, type vint, data); type 1 = encryption
        let mut encrypted = false;
        let mut version: Option<u64> = None;
        if extra > 0 {
            let start = b.len().saturating_sub(extra as usize).max(o);
            let mut p = start;
            while p < b.len() {
                let Some((rs, n1)) = vint(b, p) else { break };
                let Some((rt, _)) = vint(b, p + n1) else { break };
                if rt == 1 {
                    encrypted = true;
                }
                if rt == 4 {
                    // file version record: flags vint, version vint (RAR4 shows it as name;N)
                    let q = p + n1 + vint(b, p + n1).map(|x| x.1).unwrap_or(0);
                    if let Some((_vf, n2)) = vint(b, q) {
                        if let Some((ver, _)) = vint(b, q + n2) {
                            version = Some(ver);
                        }
                    }
                }
                p += n1 + rs as usize;
                if rs == 0 {
                    break;
                }
            }
        }
        let name = match version {
            Some(v) => format!("{name};{v}"),
            None => name,
        };
        blk.entry = Some(Entry {
            name,
            is_dir: fflags & 0x01 != 0,
            method: ((comp >> 7) & 7) as u8,
            packed: data,
            unpacked: unp,
            crc,
            encrypted,
            solid: comp & 0x40 != 0,
            split_before: hflags & 0x08 != 0,
            split_after: hflags & 0x10 != 0,
            service: btype == 3,
            data_off: pos + hdr_total,
            status: Status::Ok,
        });
    }
    Some(blk)
}

/// Exact in-window version of parse5's acceptance test (type, size, flags
/// sanity, then CRC32). Returns true when the bytes pass, or when the header
/// runs past the window so only the real parser can decide.
pub(super) fn cand5(w: &[u8], i: usize, abs: u64, len: u64) -> bool {
    if abs + 7 > len {
        return false;
    }
    let Some((hs, vl)) = vint(w, i + 4) else { return false };
    if !(2..=RESYNC_MAX_HDR).contains(&hs) {
        return false;
    }
    let Some(&t) = w.get(i + 4 + vl) else { return false };
    if !(1..=5).contains(&t) {
        return false;
    }
    let Some(&f) = w.get(i + 5 + vl) else { return false };
    if f >= 0x80 {
        return false;
    }
    let end = i + 4 + vl + hs as usize;
    if end > w.len() {
        return false; // past EOF (the overlap guarantees this only happens at EOF)
    }
    crc32(&w[i + 4..end]) == u32le(w, i)
}

pub(super) fn main5_flags(h: &[u8]) -> Option<(u64, Option<u64>)> {
    let (_, vl) = vint(h, 4)?;
    let mut o = 4 + vl;
    let (_t, n) = vint(h, o)?;
    o += n;
    let (hf, n) = vint(h, o)?;
    o += n;
    if hf & 1 != 0 {
        o += vint(h, o)?.1;
    }
    if hf & 2 != 0 {
        o += vint(h, o)?.1;
    }
    let (af, n) = vint(h, o)?;
    o += n;
    let vol = if af & 0x02 != 0 { vint(h, o).map(|x| x.0) } else { None };
    Some((af, vol))
}
