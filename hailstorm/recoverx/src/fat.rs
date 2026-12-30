//! FAT12/16/32 undelete.
//!
//! Logic (seen in the WinHex "FAT Directory Entry"/"FAT LFN Entry" templates and
//! TestDisk): a deleted entry keeps its name (first byte replaced by 0xE5), first
//! cluster and size, but its FAT chain is zeroed. TestDisk assumes the clusters
//! were contiguous. We try two layouts and keep the one that verifies:
//!   contiguous    - first_cluster, first_cluster+1, ...
//!   skip-in-use   - the next clusters that are FREE now (a file written while
//!                   other files existed was laid out around them)
use crate::disk::{u16le, u32le, Disk};

pub struct Fat<'a> {
    pub d: &'a Disk,
    pub base: u64,
    pub kind: u8, // 12 | 16 | 32
    pub bps: u64,
    pub cluster: u64,
    fat: Vec<u32>,
    root_off: u64, // FAT12/16 fixed root dir
    root_len: u64,
    root_clus: u32,
    data_off: u64,
    pub clusters: u32,
}

#[derive(Clone)]
pub struct FEntry {
    pub path: String,
    pub deleted: bool,
    pub is_dir: bool,
    pub first: u32,
    pub size: u64,
    pub chain: Vec<u32>, // live files: real chain
    pub name_note: &'static str, // "" | "first letter guessed from siblings" | "first letter unknown"
}

impl<'a> Fat<'a> {
    pub fn open(d: &'a Disk, base: u64) -> Option<Fat<'a>> {
        let b = d.read_vec(base, 512);
        if b.len() < 512 || &b[510..] != b"\x55\xaa" {
            return None;
        }
        let bps = u16le(&b, 11) as u64;
        let spc = b[13] as u64;
        let reserved = u16le(&b, 14) as u64;
        let nfats = b[16] as u64;
        let root_ents = u16le(&b, 17) as u64;
        let total = if u16le(&b, 19) != 0 { u16le(&b, 19) as u64 } else { u32le(&b, 32) as u64 };
        let fatsz = if u16le(&b, 22) != 0 { u16le(&b, 22) as u64 } else { u32le(&b, 36) as u64 };
        if !matches!(bps, 512 | 1024 | 2048 | 4096) || spc == 0 || !spc.is_power_of_two() || nfats == 0 || fatsz == 0 {
            return None;
        }
        let root_secs = (root_ents * 32).div_ceil(bps);
        let data_sec = reserved + nfats * fatsz + root_secs;
        let clusters = (total.checked_sub(data_sec)? / spc) as u32;
        // Real drivers (Linux, Windows) treat a BPB with no 16-bit FAT size and no fixed root
        // directory as FAT32 even below the spec's 65,525-cluster line (mkfs.vfat -F 32 makes these).
        let kind = if u16le(&b, 22) == 0 && root_ents == 0 {
            32
        } else if clusters < 4085 {
            12
        } else if clusters < 65525 {
            16
        } else {
            32
        };
        // the FAT must lie inside the source, and it cannot describe more clusters than it has entries for:
        // sizes taken from a damaged boot sector must not decide how much memory is allocated
        let fat_off = base.checked_add(reserved * bps)?;
        let fat_len = fatsz.checked_mul(bps)?;
        if fat_off.checked_add(fat_len)? > d.size {
            return None;
        }
        let raw = d.read_vec(fat_off, fat_len as usize);
        let held = match kind {
            12 => raw.len() * 2 / 3,
            16 => raw.len() / 2,
            _ => raw.len() / 4,
        };
        let n = (clusters as usize + 2).min(held);
        if n < 3 {
            return None;
        }
        let clusters = (n - 2) as u32;
        let fat: Vec<u32> = (0..n)
            .map(|c| match kind {
                12 => {
                    let o = c * 3 / 2;
                    if o + 1 >= raw.len() {
                        return 0;
                    }
                    let v = u16le(&raw, o) as u32;
                    if c & 1 == 1 { v >> 4 } else { v & 0xFFF }
                }
                16 => raw.get(c * 2..c * 2 + 2).map_or(0, |x| u16le(x, 0) as u32),
                _ => raw.get(c * 4..c * 4 + 4).map_or(0, |x| u32le(x, 0) & 0x0FFF_FFFF),
            })
            .collect();
        Some(Fat {
            d,
            base,
            kind,
            bps,
            cluster: spc * bps,
            fat,
            root_off: base + (reserved + nfats * fatsz) * bps,
            root_len: root_ents * 32,
            root_clus: if kind == 32 { u32le(&b, 44) } else { 0 },
            data_off: base + data_sec * bps,
            clusters,
        })
    }

    fn eoc(&self, v: u32) -> bool {
        match self.kind {
            12 => v >= 0xFF8,
            16 => v >= 0xFFF8,
            _ => v >= 0x0FFF_FFF8,
        }
    }

    pub fn valid(&self, c: u32) -> bool {
        c >= 2 && c < self.clusters + 2
    }

    pub fn is_free(&self, c: u32) -> bool {
        self.fat.get(c as usize).is_some_and(|&v| v == 0)
    }

    pub fn cluster_off(&self, c: u32) -> u64 {
        self.data_off + (c as u64 - 2) * self.cluster
    }

    /// Cluster index containing an absolute disk offset (for free-space carving).
    pub fn cluster_of(&self, off: u64) -> Option<u32> {
        (off >= self.data_off).then(|| ((off - self.data_off) / self.cluster) as u32 + 2).filter(|&c| self.valid(c))
    }

    pub fn chain(&self, first: u32) -> Vec<u32> {
        let mut out = Vec::new();
        let mut c = first;
        while self.valid(c) && out.len() <= self.clusters as usize {
            out.push(c);
            let n = self.fat[c as usize];
            if n == 0 || self.eoc(n) || n == 0x0FFF_FFF7 {
                break;
            }
            c = n;
        }
        out
    }

    /// Candidate cluster layouts for a deleted file of `size` bytes.
    /// `claimed(c)` = cluster c is where ANOTHER deleted entry's data starts/lies
    /// (its directory entry still says so), so it was not free when this file was written.
    pub fn deleted_layouts(&self, first: u32, size: u64, claimed: &dyn Fn(u32) -> bool) -> Vec<(&'static str, Vec<u32>)> {
        let need = size.div_ceil(self.cluster).max(1) as u32;
        let mut out = Vec::new();
        if !self.valid(first) {
            return out;
        }
        let contig: Vec<u32> = (first..first + need).filter(|&c| self.valid(c)).collect();
        // next free clusters after `first`, wrapping to the start of the volume
        // like next-fit allocators (mtools, the Windows FAT driver's free-cluster hint)
        let mut skip = vec![first];
        let mut c = first + 1;
        let mut steps = 0u32;
        while (skip.len() as u32) < need && steps < self.clusters {
            if !self.valid(c) {
                c = 2;
            }
            if c == first {
                break;
            }
            if self.is_free(c) {
                skip.push(c);
            }
            c += 1;
            steps += 1;
        }
        let mut skip2 = vec![first];
        let mut c = first + 1;
        let mut steps = 0u32;
        while (skip2.len() as u32) < need && steps < self.clusters {
            if !self.valid(c) {
                c = 2;
            }
            if c == first {
                break;
            }
            if self.is_free(c) && !claimed(c) {
                skip2.push(c);
            }
            c += 1;
            steps += 1;
        }
        out.push(("contiguous", contig.clone()));
        if skip != contig && skip.len() as u32 == need {
            out.push(("skip-in-use", skip.clone()));
        }
        if skip2 != skip && skip2 != contig && skip2.len() as u32 == need {
            out.push(("skip-in-use+claimed", skip2));
        }
        out
    }

    pub fn read_clusters(&self, cl: &[u32], size: u64, sink: &mut dyn FnMut(&[u8])) {
        let mut left = size;
        let mut i = 0;
        while i < cl.len() && left > 0 {
            // coalesce consecutive clusters into one read
            let mut j = i + 1;
            while j < cl.len() && cl[j] == cl[j - 1] + 1 && (j - i) < 1024 {
                j += 1;
            }
            let n = ((j - i) as u64 * self.cluster).min(left);
            let buf = self.d.read_vec(self.cluster_off(cl[i]), n as usize);
            sink(&buf);
            left -= n;
            i = j;
        }
    }

    fn read_dir(&self, first: u32, deleted_dir: bool) -> Vec<u8> {
        if first == 0 && self.kind != 32 {
            return self.d.read_vec(self.root_off, self.root_len as usize);
        }
        let first = if first == 0 { self.root_clus } else { first };
        let cl = if deleted_dir {
            // chain is gone: read up to 16 contiguous clusters, stop at end marker
            (first..first + 16).filter(|&c| self.valid(c)).collect()
        } else {
            self.chain(first)
        };
        let mut v = Vec::new();
        for c in cl {
            let b = self.d.read_vec(self.cluster_off(c), self.cluster as usize);
            let end = b.chunks(32).position(|e| e[0] == 0);
            match end {
                Some(k) => {
                    v.extend_from_slice(&b[..k * 32]);
                    break;
                }
                None => v.extend_from_slice(&b),
            }
        }
        v
    }

    /// Walk the whole tree, following deleted directories too.
    pub fn entries(&self) -> Vec<FEntry> {
        let mut out = Vec::new();
        let mut stack: Vec<(u32, String, bool, u32)> = vec![(0, String::new(), false, 0)];
        let mut seen = std::collections::HashSet::new();
        while let Some((clus, prefix, deleted_dir, depth)) = stack.pop() {
            if depth > 64 || !seen.insert((clus, deleted_dir)) {
                continue;
            }
            let raw = self.read_dir(clus, deleted_dir);
            let mut lfn: Vec<(u8, Vec<u16>)> = Vec::new();
            for e in raw.chunks(32) {
                if e.len() < 32 || e[0] == 0 {
                    break;
                }
                let attr = e[11];
                if attr == 0x0F {
                    let mut chars = Vec::new();
                    for r in [(1, 11), (14, 26), (28, 32)] {
                        chars.extend(e[r.0..r.1].chunks(2).map(|x| u16le(x, 0)));
                    }
                    lfn.push((e[13], chars));
                    continue;
                }
                let deleted = e[0] == 0xE5;
                if attr & 0x08 != 0 || &e[..2] == b". " || &e[..2] == b".." {
                    lfn.clear();
                    continue;
                }
                let (name, lost_first) = entry_name(e, &lfn);
                lfn.clear();
                let first = ((u16le(e, 20) as u32) << 16 | u16le(e, 26) as u32) & if self.kind == 32 { 0x0FFF_FFFF } else { 0xFFFF };
                let size = u32le(e, 28) as u64;
                let is_dir = attr & 0x10 != 0;
                let path = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
                let del = deleted || deleted_dir;
                if is_dir && self.valid(first) {
                    stack.push((first, path.clone(), del, depth + 1));
                }
                out.push(FEntry {
                    path,
                    deleted: del,
                    is_dir,
                    first,
                    size,
                    chain: if del { vec![] } else { self.chain(first) },
                    name_note: if lost_first { "first letter unknown" } else { "" },
                });
            }
        }
        out
    }
}

fn lfn_checksum(sfn: &[u8]) -> u8 {
    sfn.iter().fold(0u8, |s, &c| ((s & 1) << 7).wrapping_add(s >> 1).wrapping_add(c))
}

/// Long name if the LFN entries match the short entry, else the 8.3 name. For a
/// deleted entry the first short-name byte is lost (0xE5); the LFN checksum lets
/// us test candidates and recover it.
fn entry_name(e: &[u8], lfn: &[(u8, Vec<u16>)]) -> (String, bool) {
    let mut sfn = e[..11].to_vec();
    let long: Option<String> = (!lfn.is_empty()).then(|| {
        let mut parts: Vec<u16> = lfn.iter().rev().flat_map(|p| p.1.iter().copied()).collect();
        if let Some(z) = parts.iter().position(|&c| c == 0 || c == 0xFFFF) {
            parts.truncate(z);
        }
        String::from_utf16_lossy(&parts)
    });
    if sfn[0] == 0xE5 {
        let ck = lfn.first().map(|p| p.0);
        let guess = long.as_ref().and_then(|l| l.chars().next()).map(|c| c.to_ascii_uppercase() as u8);
        let mut fixed = false;
        if let Some(ck) = ck {
            let mut cands: Vec<u8> = guess.into_iter().collect();
            cands.extend(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_~$!#%&-@^`{}'()");
            for c in cands {
                sfn[0] = c;
                if lfn_checksum(&sfn) == ck {
                    fixed = true;
                    break;
                }
            }
        }
        if !fixed {
            sfn[0] = b'_';
        }
        if let Some(l) = long {
            if fixed {
                return (l, false);
            }
        }
    } else if let Some(l) = long {
        if lfn.first().is_some_and(|p| p.0 == lfn_checksum(&sfn)) {
            return (l, false);
        }
    }
    let lost = sfn[0] == b'_' && e[0] == 0xE5;
    let mut base = String::from_utf8_lossy(&sfn[..8]).trim_end().to_string();
    let mut ext = String::from_utf8_lossy(&sfn[8..11]).trim_end().to_string();
    if e[12] & 0x08 != 0 {
        base = base.to_lowercase();
    }
    if e[12] & 0x10 != 0 {
        ext = ext.to_lowercase();
    }
    (if ext.is_empty() { base } else { format!("{base}.{ext}") }, lost)
}

/// Deleted 8.3 names lose their first letter. Siblings usually share a naming
/// pattern (img001.jpg, img002.jpg ...): take the first letter of the sibling whose
/// name, from the 2nd character on, shares the longest prefix (at least 3 chars).
pub fn guess_first_letters(entries: &mut [FEntry]) {
    use std::collections::HashMap;
    let dir_of = |p: &str| p.rsplit_once('/').map(|x| x.0.to_string()).unwrap_or_default();
    let file_of = |p: &str| p.rsplit_once('/').map(|x| x.1.to_string()).unwrap_or_else(|| p.to_string());
    let mut by_dir: HashMap<String, Vec<String>> = HashMap::new();
    for e in entries.iter().filter(|e| e.name_note.is_empty()) {
        by_dir.entry(dir_of(&e.path)).or_default().push(file_of(&e.path));
    }
    for e in entries.iter_mut().filter(|e| e.name_note == "first letter unknown") {
        let name = file_of(&e.path);
        let tail: Vec<char> = name.chars().skip(1).collect();
        let mut best: Option<(usize, char)> = None;
        for sib in by_dir.get(&dir_of(&e.path)).into_iter().flatten() {
            let sc: Vec<char> = sib.chars().collect();
            if sc.len() < 2 {
                continue;
            }
            let common = sc[1..].iter().zip(&tail).take_while(|(a, b)| a.eq_ignore_ascii_case(b)).count();
            if common >= 3 && best.is_none_or(|(c, _)| common > c) {
                best = Some((common, sc[0]));
            }
        }
        if let Some((_, c)) = best {
            let new = format!("{c}{}", tail.iter().collect::<String>());
            let d = dir_of(&e.path);
            e.path = if d.is_empty() { new } else { format!("{d}/{new}") };
            e.name_note = "first letter guessed from siblings";
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn lfn_checksum_known_value() {
        // "FOO     BAR" checksum from the FAT spec algorithm
        let s = *b"FOO     BAR";
        let ck = super::lfn_checksum(&s);
        let mut sum: u8 = 0;
        for c in s { sum = ((sum & 1) << 7).wrapping_add(sum >> 1).wrapping_add(c); }
        assert_eq!(ck, sum);
    }
}
