//! Imaging that survives bad sectors (clean-room; idea from ArtPlus F5
//! "create a card image that skips bad sectors", method shaped like GNU
//! ddrescue's published algorithm: fast copy pass, then a trim pass).
//!
//! Pass 1 copies in big blocks; a block that fails is zero-filled, marked
//! '*' (non-trimmed) and skipped, so the drive is not hammered.
//! Pass 2 re-reads each failed block one sector at a time; good sectors
//! become '+', the rest '-' (bad) and stay zero in the image.
//! The map file uses GNU ddrescue's format (pos size status, hex), so it can
//! be resumed by us or inspected with ddrescuelog.
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::Path;

pub const SECTOR: u64 = 512;

pub trait Source {
    fn size(&self) -> u64;
    /// One read attempt; a bad area returns Err.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize>;
}

pub struct FileSource {
    f: File,
    size: u64,
}
impl FileSource {
    pub fn open(p: &str) -> io::Result<Self> {
        use std::io::Seek;
        let mut f = File::open(p)?;
        let size = f.seek(io::SeekFrom::End(0))?;
        Ok(FileSource { f, size })
    }
}
impl Source for FileSource {
    fn size(&self) -> u64 {
        self.size
    }
    #[cfg(unix)]
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        self.f.read_at(buf, off)
    }
    #[cfg(windows)]
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.f.seek_read(buf, off)
    }
}

/// Test hook (`recoverx image --inject-bad LBA,LBA-LBA`): wraps a real source
/// and fails reads that touch the listed sectors with EIO, so the whole
/// pipeline can be fault-tested where dm-error / scsi_debug are unavailable.
pub struct Injected<S: Source> {
    pub inner: S,
    pub bad: std::collections::BTreeSet<u64>,
}
impl<S: Source> Source for Injected<S> {
    fn size(&self) -> u64 {
        self.inner.size()
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
        let first = off / SECTOR;
        let last = (off + buf.len().max(1) as u64 - 1) / SECTOR;
        if self.bad.range(first..=last).next().is_some() {
            return Err(io::Error::from_raw_os_error(5));
        }
        self.inner.read_at(off, buf)
    }
}
pub fn parse_lbas(s: &str) -> Result<std::collections::BTreeSet<u64>, String> {
    let mut out = std::collections::BTreeSet::new();
    for part in s.split(',').filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-') {
            let a: u64 = a.trim().parse().map_err(|_| format!("bad LBA {part}"))?;
            let b: u64 = b.trim().parse().map_err(|_| format!("bad LBA {part}"))?;
            out.extend(a..=b);
        } else {
            out.insert(part.trim().parse().map_err(|_| format!("bad LBA {part}"))?);
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum St {
    NonTried, // '?'
    NonTrimmed, // '*'
    Bad,      // '-'
    Good,     // '+'
}
impl St {
    fn ch(self) -> char {
        match self {
            St::NonTried => '?',
            St::NonTrimmed => '*',
            St::Bad => '-',
            St::Good => '+',
        }
    }
    fn from(c: char) -> Option<St> {
        Some(match c {
            '?' => St::NonTried,
            '*' | '/' => St::NonTrimmed,
            '-' => St::Bad,
            '+' => St::Good,
            _ => return None,
        })
    }
}

/// Sorted, non-overlapping, coalesced ranges covering [0, size).
#[derive(Clone, Debug)]
pub struct Map {
    pub size: u64,
    pub r: Vec<(u64, u64, St)>, // (pos, len, status)
}
impl Map {
    pub fn new(size: u64) -> Self {
        Map { size, r: vec![(0, size, St::NonTried)] }
    }
    pub fn set(&mut self, pos: u64, len: u64, st: St) {
        if len == 0 {
            return;
        }
        let end = pos + len;
        let mut out = Vec::with_capacity(self.r.len() + 2);
        for &(p, l, s) in &self.r {
            let e = p + l;
            if e <= pos || p >= end {
                out.push((p, l, s));
                continue;
            }
            if p < pos {
                out.push((p, pos - p, s));
            }
            if e > end {
                out.push((end, e - end, s));
            }
        }
        out.push((pos, len, st));
        out.sort_by_key(|x| x.0);
        let mut m: Vec<(u64, u64, St)> = Vec::with_capacity(out.len());
        for x in out {
            if let Some(last) = m.last_mut() {
                if last.2 == x.2 && last.0 + last.1 == x.0 {
                    last.1 += x.1;
                    continue;
                }
            }
            m.push(x);
        }
        self.r = m;
    }
    pub fn bytes(&self, st: St) -> u64 {
        self.r.iter().filter(|x| x.2 == st).map(|x| x.1).sum()
    }
    pub fn write(&self, path: &Path, current: u64, phase: char) -> io::Result<()> {
        let tmp = path.with_extension("map.tmp");
        let mut f = File::create(&tmp)?;
        writeln!(f, "# Mapfile. Created by recoverx image (GNU ddrescue format)")?;
        writeln!(f, "# current_pos  current_status  current_pass")?;
        writeln!(f, "0x{current:08X}     {phase}               1")?;
        writeln!(f, "#      pos        size  status")?;
        for &(p, l, s) in &self.r {
            writeln!(f, "0x{p:08X}  0x{l:08X}  {}", s.ch())?;
        }
        f.sync_all()?;
        std::fs::rename(tmp, path) // atomic replace: a crash never leaves a half map
    }
    pub fn read(path: &Path, size: u64) -> io::Result<Map> {
        let f = File::open(path)?;
        let mut m = Map::new(size);
        let mut status_line_seen = false;
        for line in io::BufReader::new(f).lines() {
            let line = line?;
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = t.split_whitespace().collect();
            if !status_line_seen {
                status_line_seen = true; // first data line = current_pos line
                continue;
            }
            if parts.len() >= 3 {
                let p = u64::from_str_radix(parts[0].trim_start_matches("0x"), 16).map_err(|e| io::Error::other(e.to_string()))?;
                let l = u64::from_str_radix(parts[1].trim_start_matches("0x"), 16).map_err(|e| io::Error::other(e.to_string()))?;
                if p.checked_add(l).is_none_or(|e| e > m.size) {
                    return Err(io::Error::other(format!("map range 0x{p:X}+0x{l:X} is past the source size {}: wrong map for this source?", m.size)));
                }
                if let Some(s) = parts[2].chars().next().and_then(St::from) {
                    m.set(p, l, s);
                }
            }
        }
        Ok(m)
    }
}

pub struct Stats {
    pub good: u64,
    pub bad: u64,
    pub read_errors: u64,
    pub bad_ranges: Vec<(u64, u64)>,
}

fn try_read(src: &dyn Source, off: u64, buf: &mut [u8], retries: u32) -> io::Result<()> {
    let mut last = None;
    for _ in 0..=retries {
        let mut done = 0;
        let mut err = None;
        while done < buf.len() {
            match src.read_at(off + done as u64, &mut buf[done..]) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        match err {
            None if done == buf.len() => return Ok(()),
            None => {
                buf[done..].fill(0); // short read at end of source
                return Ok(());
            }
            Some(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("read failed")))
}

/// Image `src` into `out` (a file the caller created at full size), guided
/// and updated by `map`. `on_progress` is called after each map change so the
/// caller can persist it.
pub fn run(src: &dyn Source, out: &File, map: &mut Map, block: u64, retries: u32, on_progress: &mut dyn FnMut(&Map, u64, char)) -> io::Result<Stats> {
    let mut errors = 0u64;
    let mut buf = vec![0u8; block as usize];
    // pass 1: copy every non-tried area in big blocks, skipping failures
    let todo: Vec<(u64, u64)> = map.r.iter().filter(|x| x.2 == St::NonTried).map(|x| (x.0, x.1)).collect();
    for (p, l) in todo {
        let mut off = p;
        while off < p + l {
            let n = block.min(p + l - off);
            let b = &mut buf[..n as usize];
            match try_read(src, off, b, 0) {
                Ok(()) => {
                    write_at(out, off, b)?;
                    map.set(off, n, St::Good);
                }
                Err(_) => {
                    errors += 1;
                    b.fill(0);
                    write_at(out, off, b)?;
                    map.set(off, n, St::NonTrimmed);
                }
            }
            off += n;
            on_progress(map, off, '?');
        }
    }
    // pass 2: sector by sector inside every failed block
    let todo: Vec<(u64, u64)> = map.r.iter().filter(|x| x.2 == St::NonTrimmed).map(|x| (x.0, x.1)).collect();
    let mut sec = vec![0u8; SECTOR as usize];
    for (p, l) in todo {
        let mut off = p;
        while off < p + l {
            let n = SECTOR.min(p + l - off);
            let b = &mut sec[..n as usize];
            match try_read(src, off, b, retries) {
                Ok(()) => {
                    write_at(out, off, b)?;
                    map.set(off, n, St::Good);
                }
                Err(_) => {
                    errors += 1;
                    map.set(off, n, St::Bad); // image keeps zeros there
                }
            }
            off += n;
        }
        on_progress(map, p + l, '*');
    }
    let bad_ranges = map.r.iter().filter(|x| x.2 == St::Bad).map(|x| (x.0, x.1)).collect();
    Ok(Stats { good: map.bytes(St::Good), bad: map.bytes(St::Bad), read_errors: errors, bad_ranges })
}

#[cfg(unix)]
fn write_at(f: &File, off: u64, b: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    f.write_all_at(b, off)
}
#[cfg(windows)]
fn write_at(f: &File, off: u64, b: &[u8]) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    let mut done = 0;
    while done < b.len() {
        done += f.seek_write(&b[done..], off + done as u64)?;
    }
    Ok(())
}

pub fn open_out(p: &Path, size: u64, resume: bool) -> io::Result<File> {
    let f = OpenOptions::new().read(true).write(true).create(true).truncate(!resume).open(p)?;
    f.set_len(size)?;
    Ok(f)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// In-memory source whose listed sectors always fail (or fail N times).
    pub struct Faulty {
        pub data: Vec<u8>,
        pub bad: HashSet<u64>,       // LBAs that never read
        pub flaky: HashSet<u64>,     // LBAs that fail the first read only
        pub flaky_seen: std::sync::Mutex<HashSet<u64>>,
        pub reads: AtomicU64,
    }
    impl Source for Faulty {
        fn size(&self) -> u64 {
            self.data.len() as u64
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            let n = buf.len().min(self.data.len().saturating_sub(off as usize));
            let first = off / SECTOR;
            let last = (off + n.max(1) as u64 - 1) / SECTOR;
            for lba in first..=last {
                if self.bad.contains(&lba) {
                    return Err(io::Error::from_raw_os_error(5)); // EIO
                }
                if self.flaky.contains(&lba) {
                    let mut s = self.flaky_seen.lock().unwrap();
                    if s.insert(lba) {
                        return Err(io::Error::from_raw_os_error(5));
                    }
                }
            }
            buf[..n].copy_from_slice(&self.data[off as usize..off as usize + n]);
            Ok(n)
        }
    }

    pub fn faulty(size: usize, bad: &[u64], flaky: &[u64]) -> Faulty {
        let data: Vec<u8> = (0..size).map(|i| (i as u32).wrapping_mul(2654435761).to_le_bytes()[1]).collect();
        Faulty { data, bad: bad.iter().copied().collect(), flaky: flaky.iter().copied().collect(), flaky_seen: Default::default(), reads: AtomicU64::new(0) }
    }

    fn image(src: &Faulty, retries: u32) -> (Vec<u8>, Map, Stats) {
        let dir = std::env::temp_dir().join(format!("rx_img_{}_{}", std::process::id(), src.bad.len() * 31 + src.flaky.len()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("out.img");
        let f = open_out(&p, src.size(), false).unwrap();
        let mut m = Map::new(src.size());
        let st = run(src, &f, &mut m, 64 * 1024, retries, &mut |_, _, _| {}).unwrap();
        (std::fs::read(&p).unwrap(), m, st)
    }

    #[test]
    fn bad_sectors_are_zero_and_mapped_everything_else_exact() {
        let bad = [3u64, 4, 200, 1023];
        let src = faulty(1 << 20, &bad, &[]);
        let (img, m, st) = image(&src, 0);
        assert_eq!(img.len(), src.data.len());
        for lba in 0..(src.data.len() as u64 / SECTOR) {
            let r = (lba * SECTOR) as usize..((lba + 1) * SECTOR) as usize;
            if bad.contains(&lba) {
                assert!(img[r].iter().all(|&b| b == 0), "bad lba {lba} not zeroed");
            } else {
                assert_eq!(&img[r.clone()], &src.data[r], "lba {lba} differs");
            }
        }
        assert_eq!(st.bad, 4 * SECTOR);
        assert_eq!(st.good + st.bad, src.size());
        assert_eq!(st.bad_ranges, vec![(3 * SECTOR, 2 * SECTOR), (200 * SECTOR, SECTOR), (1023 * SECTOR, SECTOR)]);
        assert!(m.r.iter().all(|x| x.2 == St::Good || x.2 == St::Bad));
    }

    #[test]
    fn retry_recovers_flaky_sectors() {
        let src = faulty(256 * 1024, &[10], &[20, 21]);
        let (_, _, st0) = image(&src, 0);
        // pass 1's block read fails on LBA 10 before it ever touches 20/21, so
        // with 0 retries each flaky sector fails its one sector read: 3 bad
        assert_eq!(st0.bad, 3 * SECTOR);
        let src = faulty(256 * 1024, &[10], &[20, 21]);
        let (img, _, st) = image(&src, 2);
        assert_eq!(st.bad, SECTOR);
        assert_eq!(&img[20 * 512..22 * 512], &src.data[20 * 512..22 * 512]);
    }

    #[test]
    fn clean_source_is_one_pass_and_byte_exact() {
        let src = faulty(3 * 64 * 1024 + 100, &[], &[]); // odd tail
        let (img, m, st) = image(&src, 0);
        assert_eq!(img, src.data);
        assert_eq!(st.read_errors, 0);
        assert_eq!(m.r, vec![(0, src.size(), St::Good)]);
    }

    #[test]
    fn map_roundtrip_and_resume_only_redoes_unfinished() {
        let src = faulty(512 * 1024, &[7], &[]);
        let dir = std::env::temp_dir().join(format!("rx_map_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mp = dir.join("x.map");
        let mut m = Map::new(src.size());
        m.set(0, 128 * 1024, St::Good);
        m.set(4096, 512, St::NonTrimmed);
        m.write(&mp, 0, '?').unwrap();
        let back = Map::read(&mp, src.size()).unwrap();
        assert_eq!(back.r, m.r);
        // resume from that map: only the '?' and '*' areas are read
        let p = dir.join("r.img");
        let f = open_out(&p, src.size(), true).unwrap();
        let mut mm = back;
        let st = run(&src, &f, &mut mm, 64 * 1024, 0, &mut |_, _, _| {}).unwrap();
        assert_eq!(st.bad, 0); // LBA 7 lies in the area already marked good, never re-read
        assert!(src.reads.load(Ordering::Relaxed) < 20);
    }

    #[test]
    fn map_for_a_bigger_source_is_refused() {
        let dir = std::env::temp_dir().join(format!("rx_mapsz_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let mp = dir.join("big.map");
        Map::new(1 << 20).write(&mp, 0, '?').unwrap();
        assert!(Map::read(&mp, 1 << 20).is_ok());
        assert!(Map::read(&mp, 4096).is_err());
    }
    #[test]
    fn map_set_coalesces() {
        let mut m = Map::new(10_000);
        m.set(0, 5000, St::Good);
        m.set(5000, 5000, St::Good);
        assert_eq!(m.r, vec![(0, 10_000, St::Good)]);
        m.set(100, 10, St::Bad);
        assert_eq!(m.r.len(), 3);
        assert_eq!(m.bytes(St::Bad), 10);
    }
}
