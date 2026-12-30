//! Read-only access to an image file or a raw device, by absolute byte offset.
use std::fs::File;
use std::io::{self, Seek, SeekFrom};

pub struct Disk {
    f: File,
    pub size: u64,
}

impl Disk {
    pub fn open(path: &str) -> io::Result<Disk> {
        let mut f = File::open(path)?;
        let size = f.seek(SeekFrom::End(0))?; // works for block devices (metadata len is 0 there)
        Ok(Disk { f, size })
    }

    #[cfg(unix)]
    fn pread(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::unix::fs::FileExt;
        self.f.read_at(buf, off)
    }

    #[cfg(windows)]
    fn pread(&self, buf: &mut [u8], off: u64) -> io::Result<usize> {
        use std::os::windows::fs::FileExt;
        self.f.seek_read(buf, off)
    }

    /// Fill as much of `buf` as the source holds from `off`; returns bytes read.
    /// Read errors (bad sectors) are turned into zero-filled gaps, so one bad
    /// sector never aborts a recovery.
    pub fn read_at(&self, off: u64, buf: &mut [u8]) -> usize {
        let mut done = 0;
        while done < buf.len() {
            match self.pread(&mut buf[done..], off + done as u64) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    // skip one 512-byte sector, leaving zeros
                    let skip = (512 - ((off + done as u64) % 512) as usize).min(buf.len() - done);
                    for b in &mut buf[done..done + skip] {
                        *b = 0;
                    }
                    done += skip;
                }
            }
        }
        done
    }

    pub fn read_vec(&self, off: u64, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        let got = self.read_at(off, &mut v);
        v.truncate(got);
        v
    }

    /// First offset of `needle` in [start, limit), or None.
    pub fn find(&self, needle: &[u8], start: u64, limit: u64) -> Option<u64> {
        const CHUNK: usize = 8 << 20;
        let mut pos = start;
        let mut tail: Vec<u8> = Vec::new();
        while pos < limit {
            let n = ((limit - pos) as usize).min(CHUNK);
            let buf = self.read_vec(pos, n);
            if buf.is_empty() {
                return None;
            }
            let mut data = std::mem::take(&mut tail);
            let tl = data.len() as u64;
            data.extend_from_slice(&buf);
            if let Some(i) = memfind(&data, needle) {
                return Some(pos - tl + i as u64);
            }
            let keep = needle.len().saturating_sub(1).min(data.len());
            tail = data[data.len() - keep..].to_vec();
            pos += buf.len() as u64;
        }
        None
    }
}

pub fn memfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        match hay[i..hay.len() - needle.len() + 1].iter().position(|&b| b == first) {
            None => return None,
            Some(p) => {
                i += p;
                if &hay[i..i + needle.len()] == needle {
                    return Some(i);
                }
                i += 1;
            }
        }
    }
    None
}

pub fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
pub fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
pub fn u16be(b: &[u8], o: usize) -> u16 {
    u16::from_be_bytes([b[o], b[o + 1]])
}
pub fn u32be(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(b[o..o + 4].try_into().unwrap())
}

pub fn human(n: u64) -> String {
    let mut v = n as f64;
    for u in ["B", "KB", "MB", "GB", "TB"] {
        if v < 1024.0 || u == "TB" {
            return if u == "B" { format!("{n} B") } else { format!("{v:.1} {u}") };
        }
        v /= 1024.0;
    }
    format!("{v:.1} PB")
}
