//! NTFS: read the Master File Table directly and recover deleted files with their
//! names, folder paths and every fragment.
//!
//! Logic (seen in TestDisk/ntfs-3g strings and the WinHex "NTFS FILE Record" template):
//!   boot sector -> cluster size, MFT location, record size
//!   MFT record 0 ($MFT) -> run list of the MFT itself
//!   every record: "FILE" signature, apply update-sequence fix-ups, flags bit 0 = in use
//!   $FILE_NAME (0x30): parent record + sequence, name, namespace
//!   $DATA (0x80, unnamed): resident bytes, or a run list (fragments) + sizes
//!   record 6 ($Bitmap): which clusters are currently allocated (= possibly overwritten)
use crate::disk::{u16le, u32le, u64le, Disk};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
pub struct Run {
    pub lcn: Option<u64>, // None = sparse (reads as zeros)
    pub len: u64,         // clusters
}

pub enum Data {
    None,
    Resident(Vec<u8>),
    Runs { runs: Vec<Run>, init: u64 },
    Unsupported(&'static str),
}

pub struct Entry {
    pub rec: u64,
    pub seq: u16,
    pub in_use: bool,
    pub is_dir: bool,
    pub name: String,
    pub parent: u64,
    pub parent_seq: u16,
    pub size: u64,
    pub data: Data,
    pub mtime: u64, // Windows FILETIME
}

struct Piece {
    start_vcn: u64,
    runs: Vec<Run>,
    size: Option<u64>,
    init: Option<u64>,
    flags: u16,
    resident: Option<Vec<u8>>,
}

pub struct Ntfs<'a> {
    pub d: &'a Disk,
    pub base: u64,
    pub bps: u64,
    pub cluster: u64,
    pub rec_size: u64,
    pub total_clusters: u64,
    mft_runs: Vec<Run>,
    mft_size: u64,
    bitmap: Vec<u8>,
}

pub fn parse_runlist(b: &[u8]) -> Vec<Run> {
    let mut runs = Vec::new();
    let (mut i, mut lcn) = (0usize, 0i64);
    while i < b.len() && b[i] != 0 {
        let h = b[i];
        let (ls, os) = ((h & 0x0F) as usize, (h >> 4) as usize);
        if ls == 0 || ls > 8 || os > 8 || i + 1 + ls + os > b.len() {
            break;
        }
        let mut len = 0u64;
        for k in 0..ls {
            len |= (b[i + 1 + k] as u64) << (8 * k);
        }
        if os == 0 {
            runs.push(Run { lcn: None, len });
        } else {
            let mut off = 0i64;
            for k in 0..os {
                off |= (b[i + 1 + ls + k] as i64) << (8 * k);
            }
            let shift = 64 - 8 * os as u32; // sign-extend
            off = (off << shift) >> shift;
            lcn += off;
            if lcn < 0 {
                break;
            }
            runs.push(Run { lcn: Some(lcn as u64), len });
        }
        i += 1 + ls + os;
    }
    runs
}

/// Apply update-sequence fix-ups in place; false if a sector was torn.
fn fixup(rec: &mut [u8], stride: usize) -> bool {
    if rec.len() < 8 || stride < 2 {
        return false;
    }
    let (uo, uc) = (u16le(rec, 4) as usize, u16le(rec, 6) as usize);
    if uc < 2 || uo + uc * 2 > rec.len() {
        return false;
    }
    let usn = [rec[uo], rec[uo + 1]];
    for k in 1..uc {
        let p = k * stride - 2;
        if p + 2 > rec.len() {
            break;
        }
        if rec[p..p + 2] != usn {
            return false;
        }
        rec[p] = rec[uo + 2 * k];
        rec[p + 1] = rec[uo + 2 * k + 1];
    }
    true
}

struct Parsed {
    in_use: bool,
    is_dir: bool,
    seq: u16,
    base: u64,
    names: Vec<(u64, u16, u8, String)>, // parent rec, parent seq, namespace, name
    pieces: Vec<Piece>,
    mtime: u64,
}

fn parse_record(rec: &mut [u8], stride: usize) -> Option<Parsed> {
    // a record read from past the end of the source is short or empty: that is "no record", never a crash
    if rec.len() < 0x30 || &rec[..4] != b"FILE" || stride < 2 || !fixup(rec, stride) {
        return None;
    }
    let flags = u16le(rec, 0x16);
    let mut p = Parsed {
        in_use: flags & 1 != 0,
        is_dir: flags & 2 != 0,
        seq: u16le(rec, 0x10),
        base: u64le(rec, 0x20) & 0xFFFF_FFFF_FFFF,
        names: vec![],
        pieces: vec![],
        mtime: 0,
    };
    let used = (u32le(rec, 0x18) as usize).min(rec.len());
    let mut off = u16le(rec, 0x14) as usize;
    while off + 16 <= used {
        let t = u32le(rec, off);
        if t == 0xFFFF_FFFF {
            break;
        }
        let len = u32le(rec, off + 4) as usize;
        if len < 16 || off + len > used {
            break;
        }
        let a = &rec[off..off + len];
        let nonres = a[8] != 0;
        let name_len = a[9];
        let aflags = u16le(a, 12);
        if !nonres && len >= 24 {
            let (cl, co) = (u32le(a, 16) as usize, u16le(a, 20) as usize);
            if co + cl <= len {
                let c = &a[co..co + cl];
                match t {
                    0x10 if c.len() >= 16 => p.mtime = u64le(c, 8),
                    0x30 if c.len() >= 66 => {
                        let pref = u64le(c, 0);
                        let n = c[64] as usize;
                        if 66 + 2 * n <= c.len() {
                            let name = String::from_utf16_lossy(
                                &c[66..66 + 2 * n].chunks(2).map(|x| u16le(x, 0)).collect::<Vec<_>>(),
                            );
                            p.names.push((pref & 0xFFFF_FFFF_FFFF, (pref >> 48) as u16, c[65], name));
                        }
                    }
                    0x80 if name_len == 0 => p.pieces.push(Piece {
                        start_vcn: 0,
                        runs: vec![],
                        size: Some(cl as u64),
                        init: Some(cl as u64),
                        flags: aflags,
                        resident: Some(c.to_vec()),
                    }),
                    _ => {}
                }
            }
        } else if nonres && t == 0x80 && name_len == 0 && len >= 64 {
            let ro = u16le(a, 32) as usize;
            let svcn = u64le(a, 16);
            p.pieces.push(Piece {
                start_vcn: svcn,
                runs: if ro < len { parse_runlist(&a[ro..]) } else { vec![] },
                size: (svcn == 0).then(|| u64le(a, 48)),
                init: (svcn == 0).then(|| u64le(a, 56)),
                flags: aflags,
                resident: None,
            });
        }
        off += len;
    }
    Some(p)
}

impl<'a> Ntfs<'a> {
    /// `boot` = absolute offset of the boot sector to trust (normally == base;
    /// the volume's last sector when the main boot sector is destroyed).
    pub fn open(d: &'a Disk, base: u64, boot: u64) -> Option<Ntfs<'a>> {
        let b = d.read_vec(boot, 512);
        if b.len() < 512 || &b[3..11] != b"NTFS    " {
            return None;
        }
        // every field below comes from a boot sector that may be damaged or belong to a cut-off fragment
        let bps = u16le(&b, 11) as u64;
        if !matches!(bps, 512 | 1024 | 2048 | 4096) {
            return None;
        }
        let spc_raw = b[13];
        let spc = if spc_raw > 0x80 {
            let sh = 256 - spc_raw as u32;
            if sh > 16 {
                return None;
            }
            1u64 << sh
        } else {
            spc_raw as u64
        };
        let cluster = bps * spc;
        if cluster == 0 || cluster > (2 << 20) {
            return None;
        }
        let crec = b[0x40] as i8;
        let rec_size = if crec < 0 {
            let sh = -(crec as i32) as u32;
            if sh > 16 {
                return None;
            }
            1u64 << sh
        } else {
            crec as u64 * cluster
        };
        if !(256..=65536).contains(&rec_size) {
            return None;
        }
        let total_clusters = (u64le(&b, 0x28)) / spc.max(1);
        let mft_lcn = u64le(&b, 0x30);
        // the MFT (and its mirror) must start inside the source; in a volume fragment they often do not
        let inside = |lcn: u64| lcn.checked_mul(cluster).and_then(|o| o.checked_add(base)).is_some_and(|o| o < d.size);
        if !inside(mft_lcn) && !inside(u64le(&b, 0x38)) {
            return None;
        }
        let mut fs = Ntfs { d, base, bps, cluster, rec_size, total_clusters, mft_runs: vec![], mft_size: 0, bitmap: vec![] };
        // record 0 describes the MFT itself (fall back to $MFTMirr if it is damaged)
        let at = |lcn: u64| base.wrapping_add(lcn.wrapping_mul(cluster));
        let mut rec0 = if inside(mft_lcn) { d.read_vec(at(mft_lcn), rec_size as usize) } else { Vec::new() };
        let mut parsed = parse_record(&mut rec0, bps as usize);
        if parsed.is_none() {
            let mirr = u64le(&b, 0x38);
            rec0 = if inside(mirr) { d.read_vec(at(mirr), rec_size as usize) } else { Vec::new() };
            parsed = parse_record(&mut rec0, bps as usize);
        }
        let p0 = parsed?;
        let pc = p0.pieces.into_iter().find(|p| p.start_vcn == 0 && p.resident.is_none())?;
        fs.mft_size = pc.size?.min(d.size); // an MFT cannot be larger than the source it sits in
        fs.mft_runs = pc.runs;
        // $Bitmap (record 6)
        let mut r6 = fs.read_stream(&fs.mft_runs, 6 * rec_size, rec_size as usize);
        if let Some(p6) = parse_record(&mut r6, bps as usize) {
            if let Some(pc) = p6.pieces.into_iter().find(|p| p.start_vcn == 0) {
                let n = pc.size.unwrap_or(0).min(d.size).min(1 << 28) as usize;
                fs.bitmap = match pc.resident {
                    Some(v) => v,
                    None => fs.read_stream(&pc.runs, 0, n),
                };
            }
        }
        Some(fs)
    }

    /// Read `len` bytes at byte offset `off` of a non-resident stream.
    pub fn read_stream(&self, runs: &[Run], off: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut vpos = 0u64; // byte position of current run start in the stream
        for r in runs {
            let rlen = r.len * self.cluster;
            let (s, e) = (vpos.max(off), (vpos + rlen).min(off + len as u64));
            if s < e {
                if let Some(lcn) = r.lcn {
                    let disk_off = self.base + lcn * self.cluster + (s - vpos);
                    let dst = &mut out[(s - off) as usize..(e - off) as usize];
                    self.d.read_at(disk_off, dst);
                }
            }
            vpos += rlen;
            if vpos >= off + len as u64 {
                break;
            }
        }
        out
    }

    pub fn is_allocated(&self, lcn: u64) -> bool {
        let (i, b) = ((lcn / 8) as usize, lcn % 8);
        self.bitmap.get(i).is_some_and(|x| x >> b & 1 == 1)
    }

    pub fn has_bitmap(&self) -> bool {
        !self.bitmap.is_empty()
    }

    /// Read every MFT record; deleted ones included.
    pub fn entries(&self) -> Vec<Entry> {
        let n = self.mft_size / self.rec_size;
        let mut parsed: Vec<Option<Parsed>> = Vec::new();
        let chunk_recs = ((4u64 << 20) / self.rec_size).max(1);
        let mut i = 0u64;
        while i < n {
            let k = chunk_recs.min(n - i);
            let mut buf = self.read_stream(&self.mft_runs, i * self.rec_size, (k * self.rec_size) as usize);
            for r in buf.chunks_mut(self.rec_size as usize) {
                parsed.push(parse_record(r, self.bps as usize));
            }
            i += k;
        }
        // extension records hand their $DATA fragments to the base record
        let mut extra: HashMap<u64, Vec<Piece>> = HashMap::new();
        for (idx, p) in parsed.iter_mut().enumerate() {
            if let Some(p) = p {
                if p.base != 0 && p.base != idx as u64 {
                    extra.entry(p.base).or_default().append(&mut p.pieces);
                }
            }
        }
        let mut out = Vec::new();
        for (idx, p) in parsed.into_iter().enumerate() {
            let Some(mut p) = p else { continue };
            if p.base != 0 && p.base != idx as u64 {
                continue;
            }
            if let Some(mut more) = extra.remove(&(idx as u64)) {
                p.pieces.append(&mut more);
            }
            // best name: Win32 (1), Win32+DOS (3), POSIX (0) before DOS 8.3 (2)
            let Some(name) = p.names.iter().min_by_key(|n| if n.2 == 2 { 1 } else { 0 }).cloned() else { continue };
            p.pieces.sort_by_key(|x| x.start_vcn);
            let (mut size, mut data) = (0u64, Data::None);
            if let Some(first) = p.pieces.first() {
                size = first.size.unwrap_or(0);
                if first.flags & 0x4000 != 0 {
                    data = Data::Unsupported("encrypted (EFS)");
                } else if first.flags & 0x0001 != 0 {
                    data = Data::Unsupported("NTFS-compressed");
                } else if let Some(r) = &first.resident {
                    data = Data::Resident(r.clone());
                } else {
                    let init = first.init.unwrap_or(size);
                    let runs = p.pieces.iter().flat_map(|x| x.runs.iter().copied()).collect();
                    data = Data::Runs { runs, init };
                }
            }
            out.push(Entry {
                rec: idx as u64,
                seq: p.seq,
                in_use: p.in_use,
                is_dir: p.is_dir,
                name: name.3,
                parent: name.0,
                parent_seq: name.1,
                size,
                data,
                mtime: p.mtime,
            });
        }
        out
    }

    /// Fraction of a deleted file's clusters that are now allocated to something else.
    pub fn overwritten(&self, runs: &[Run]) -> (u64, u64) {
        let (mut used, mut total) = (0u64, 0u64);
        for r in runs {
            if let Some(l) = r.lcn {
                for c in l..l + r.len {
                    total += 1;
                    if self.is_allocated(c) {
                        used += 1;
                    }
                }
            }
        }
        (used, total)
    }

    /// Stream a file's bytes to `sink` (bytes past the initialized size read as zeros).
    pub fn copy_data(&self, data: &Data, size: u64, sink: &mut dyn FnMut(&[u8])) {
        match data {
            Data::Resident(v) => sink(&v[..(size as usize).min(v.len())]),
            Data::Runs { runs, init } => {
                let mut pos = 0u64;
                const CH: u64 = 4 << 20;
                while pos < size {
                    let n = CH.min(size - pos);
                    let mut buf = self.read_stream(runs, pos, n as usize);
                    if pos + n > *init {
                        let z = (init.saturating_sub(pos) as usize).min(buf.len());
                        buf[z..].fill(0);
                    }
                    sink(&buf);
                    pos += n;
                }
            }
            _ => {}
        }
    }
}

/// Build "dir/sub/name" for every entry; a parent whose record was re-used by a
/// different file (sequence mismatch) makes the path an orphan.
pub fn paths(entries: &[Entry]) -> HashMap<u64, String> {
    let by: HashMap<u64, &Entry> = entries.iter().map(|e| (e.rec, e)).collect();
    let mut out = HashMap::new();
    for e in entries {
        let mut parts = vec![e.name.clone()];
        let (mut cur, mut want_seq) = (e.parent, e.parent_seq);
        let mut orphan = false;
        for _ in 0..256 {
            if cur == 5 {
                break;
            }
            match by.get(&cur) {
                Some(p) if p.seq == want_seq || (!p.in_use && p.seq == want_seq.wrapping_add(1)) => {
                    parts.push(p.name.clone());
                    cur = p.parent;
                    want_seq = p.parent_seq;
                }
                _ => {
                    orphan = true;
                    break;
                }
            }
        }
        if orphan {
            parts.push(format!("$Orphan/parent-{cur}"));
        }
        parts.reverse();
        out.insert(e.rec, parts.join("/"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runlist_with_sparse_and_negative_offset() {
        // 0x21: len 1 byte, off 2 bytes ; 0x01: sparse ; 0x11 with negative offset
        let b = [0x21, 0x10, 0x00, 0x01, 0x01, 0x05, 0x11, 0x04, 0xF0, 0x00];
        let r = parse_runlist(&b);
        assert_eq!(r.len(), 3);
        assert_eq!((r[0].lcn, r[0].len), (Some(256), 16));
        assert_eq!((r[1].lcn, r[1].len), (None, 5));
        assert_eq!((r[2].lcn, r[2].len), (Some(240), 4)); // 256 - 16
    }
    #[test]
    fn fixup_detects_torn_sector() {
        let mut rec = vec![0u8; 1024];
        rec[..4].copy_from_slice(b"FILE");
        rec[4] = 48; rec[6] = 3; // usa at 48, 3 words
        rec[48] = 0xAB; rec[49] = 0xCD; rec[50] = 1; rec[51] = 2; rec[52] = 3; rec[53] = 4;
        rec[510] = 0xAB; rec[511] = 0xCD; rec[1022] = 0xAB; rec[1023] = 0xCD;
        assert!(fixup(&mut rec.clone(), 512));
        let mut ok = rec.clone(); fixup(&mut ok, 512);
        assert_eq!(&ok[510..512], &[1, 2]);
        rec[1022] = 0; // torn second sector
        assert!(!fixup(&mut rec, 512));
    }
}
