//! Rebuild an archive from the blocks that survived (Remo E7).
use super::codec::{crc32, put_vint};
use super::{Block, Report, SIG5};
use crate::disk::Disk;

/// End-of-archive block for each version.
pub fn end_block(ver: u8) -> Vec<u8> {
    if ver == 5 {
        let mut body = Vec::new();
        put_vint(&mut body, 5); // type
        put_vint(&mut body, 0); // header flags
        put_vint(&mut body, 0); // end-of-archive flags
        let mut sz = Vec::new();
        put_vint(&mut sz, body.len() as u64);
        let mut crcd = sz.clone();
        crcd.extend_from_slice(&body);
        let mut out = crc32(&crcd).to_le_bytes().to_vec();
        out.extend_from_slice(&crcd);
        out
    } else {
        // type 0x7b, flags 0x4000 (old-version-compatible), size 7
        let mut h = vec![0u8, 0, 0x7b, 0x00, 0x40, 7, 0];
        let c = (crc32(&h[2..]) & 0xffff) as u16;
        h[0..2].copy_from_slice(&c.to_le_bytes());
        h
    }
}

/// Rebuild: signature + every recognised block (in order), minus the ones
/// `drop` rejects, plus an end block if the original lost its own (Remo E7).
pub fn rebuild(d: &Disk, r: &Report, out: &mut dyn std::io::Write, drop: &dyn Fn(&Block) -> bool) -> std::io::Result<(u64, usize, usize)> {
    let mut written = 0u64;
    let (mut kept, mut dropped) = (0usize, 0usize);
    if r.version == 5 {
        out.write_all(SIG5)?;
        written += 8;
    }
    let mut buf = vec![0u8; 1 << 20];
    for b in &r.blocks {
        if drop(b) {
            dropped += 1;
            continue;
        }
        let end = b.end().min(r.file_len);
        let mut off = b.off;
        while off < end {
            let n = ((end - off) as usize).min(buf.len());
            d.read_at(off, &mut buf[..n]);
            out.write_all(&buf[..n])?;
            off += n as u64;
            written += n as u64;
        }
        kept += 1;
    }
    if !r.end_found && !r.encrypted_headers {
        let e = end_block(r.version);
        out.write_all(&e)?;
        written += e.len() as u64;
    }
    Ok((written, kept, dropped))
}
