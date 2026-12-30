//! Where does a file really end? Format parsers used to carve exactly and to
//! verify that recovered files are complete. Port of filehunter's structure.py.
//!
//! sizer(disk, start, limit) -> Some(size) | None. Header-sized formats may
//! return a size reaching past `limit` (that signals truncation).
use crate::disk::{u16be, u16le, u32be, u32le, u64le, Disk};
use crate::rar::codec::crc32;

pub type Sizer = fn(&Disk, u64, u64) -> Option<u64>;

const GGML_BLOCKS: &[(u32, u64, u64)] = &[
    (0, 1, 4), (1, 1, 2), (2, 32, 18), (3, 32, 20), (6, 32, 22), (7, 32, 24), (8, 32, 34),
    (9, 32, 40), (10, 256, 84), (11, 256, 110), (12, 256, 144), (13, 256, 176), (14, 256, 210),
    (15, 256, 292), (16, 256, 66), (17, 256, 74), (18, 256, 98), (19, 256, 50), (20, 32, 18),
    (21, 256, 110), (22, 256, 82), (23, 256, 136), (24, 1, 1), (25, 1, 2), (26, 1, 4),
    (27, 1, 8), (28, 1, 8), (29, 256, 56), (30, 1, 2), (34, 256, 54), (35, 256, 66),
    (39, 32, 17), (40, 64, 36), (41, 128, 18),
];
const MAX_SANE: u64 = 1 << 50;

/// Sequential reader over the disk used by the GGUF parser.
struct Cur<'a> {
    d: &'a Disk,
    pos: u64,
    limit: u64,
}
impl Cur<'_> {
    fn take(&mut self, n: usize) -> Option<Vec<u8>> {
        if self.pos + n as u64 > self.limit {
            return None;
        }
        let v = self.d.read_vec(self.pos, n);
        if v.len() != n {
            return None;
        }
        self.pos += n as u64;
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        self.take(4).map(|b| u32le(&b, 0))
    }
    fn u64(&mut self) -> Option<u64> {
        self.take(8).map(|b| u64le(&b, 0))
    }
    fn skip(&mut self, n: u64) -> Option<()> {
        self.pos = self.pos.checked_add(n)?;
        (self.pos <= self.limit).then_some(())
    }
    fn string(&mut self) -> Option<Vec<u8>> {
        let n = self.u64()?;
        if n > 1 << 24 {
            return None;
        }
        self.take(n as usize)
    }
}

fn scalar_size(t: u32) -> Option<u64> {
    Some(match t {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4 | 5 | 6 => 4,
        10 | 11 | 12 => 8,
        _ => return None,
    })
}

/// (end of last tensor relative to start, alignment)
pub fn gguf_extent(d: &Disk, start: u64) -> Option<(u64, u64)> {
    let mut c = Cur { d, pos: start, limit: d.size.min(start + (1 << 40)) };
    if c.take(4)? != b"GGUF" {
        return None;
    }
    let version = c.u32()?;
    if version != 2 && version != 3 {
        return None; // v1 (2023, short-lived) used 32-bit counts; not supported
    }
    let (n_t, n_kv) = (c.u64()?, c.u64()?);
    if n_t > 10_000_000 || n_kv > 1_000_000 {
        return None;
    }
    let mut alignment = 32u64;
    for _ in 0..n_kv {
        let key = c.string()?;
        let vt = c.u32()?;
        match vt {
            8 => {
                c.string()?;
            }
            9 => {
                let (it, n) = (c.u32()?, c.u64()?);
                if it == 8 {
                    for _ in 0..n {
                        let l = c.u64()?;
                        c.skip(l)?;
                    }
                } else {
                    c.skip(scalar_size(it)?.checked_mul(n)?)?;
                }
            }
            t => {
                let sz = scalar_size(t)?;
                let v = c.take(sz as usize)?;
                if key == b"general.alignment" && sz == 4 {
                    alignment = u32le(&v, 0).max(1) as u64;
                }
            }
        }
    }
    let mut end = 0u64;
    for _ in 0..n_t {
        c.string()?;
        let nd = c.u32()?;
        if nd > 8 {
            return None;
        }
        let mut n = 1u64;
        for _ in 0..nd {
            n = n.checked_mul(c.u64()?)?;
        }
        let (tt, off) = (c.u32()?, c.u64()?);
        let &(_, per, bytes) = GGML_BLOCKS.iter().find(|b| b.0 == tt)?;
        end = end.max(off.checked_add(n / per * bytes)?);
    }
    let header = c.pos - start;
    let size = header.div_ceil(alignment) * alignment + end;
    (size < MAX_SANE).then_some((size, alignment))
}

pub fn gguf(d: &Disk, start: u64, _limit: u64) -> Option<u64> {
    let (end, a) = gguf_extent(d, start)?;
    Some(end.div_ceil(a) * a) // writers pad the last tensor to the alignment
}

pub fn safetensors(d: &Disk, start: u64, _limit: u64) -> Option<u64> {
    let h = d.read_vec(start, 10);
    if h.len() < 10 || &h[8..10] != b"{\"" {
        return None;
    }
    let n = u64le(&h, 0);
    if !(2..=100 << 20).contains(&n) {
        return None;
    }
    let hdr = d.read_vec(start + 8, n as usize);
    let text = std::str::from_utf8(&hdr).ok()?;
    if !text.trim_end().ends_with('}') {
        return None;
    }
    // max end of every "data_offsets":[begin,end]
    let mut max_end = 0u64;
    let mut found = false;
    for part in text.split("\"data_offsets\"").skip(1) {
        let inner = part.split('[').nth(1)?.split(']').next()?;
        let end: u64 = inner.split(',').nth(1)?.trim().parse().ok()?;
        max_end = max_end.max(end);
        found = true;
    }
    (found || text.contains("__metadata__")).then_some(8 + n + max_end)
}

pub fn zip(d: &Disk, start: u64, limit: u64) -> Option<u64> {
    let mut pos = start + 30;
    loop {
        let e = d.find(b"PK\x05\x06", pos, limit)?;
        let r = d.read_vec(e, 22);
        if r.len() < 22 {
            return None;
        }
        let (cd_size, cd_off, comment) = (u32le(&r, 12) as u64, u32le(&r, 16) as u64, u16le(&r, 20) as u64);
        let ok = if cd_off == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF { zip64_ok(d, start, e) } else { e.checked_sub(cd_size) == Some(start + cd_off) };
        if ok {
            return Some(e + 22 + comment - start);
        }
        pos = e + 4;
    }
}

/// zip64: the 20-byte locator sits right before the end record and gives the
/// offset of the zip64 end record, which must end exactly where the locator starts.
fn zip64_ok(d: &Disk, start: u64, eocd: u64) -> bool {
    let Some(loc) = eocd.checked_sub(20) else { return false };
    let l = d.read_vec(loc, 20);
    if l.len() < 20 || &l[..4] != b"PK\x06\x07" {
        return false;
    }
    let Some(rec) = start.checked_add(u64le(&l, 8)) else { return false };
    let r = d.read_vec(rec, 12);
    r.len() == 12 && &r[..4] == b"PK\x06\x06" && rec.checked_add(12).and_then(|x| x.checked_add(u64le(&r, 4))) == Some(loc)
}

/// For verifying a whole zip-family file: its end record sits in the last 64 KB.
pub fn zip_from_tail(d: &Disk, start: u64, size: u64) -> Option<u64> {
    let n = size.min(65535 + 22);
    let tail = d.read_vec(start + size - n, n as usize);
    let i = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    if i + 22 > tail.len() {
        return None;
    }
    Some(size - n + i as u64 + 22 + u16le(&tail, i + 20) as u64)
}

pub fn sevenzip(d: &Disk, start: u64, _l: u64) -> Option<u64> {
    let h = d.read_vec(start, 32);
    if h.len() < 32 || &h[..6] != b"7z\xbc\xaf\x27\x1c" || crc32(&h[12..32]) != u32le(&h, 8) {
        return None; // the start header carries its own CRC: a mismatch is not a 7z start
    }
    let t = 32u64.checked_add(u64le(&h, 12))?.checked_add(u64le(&h, 20))?;
    (t > 32 && t < MAX_SANE).then_some(t)
}

/// The 7z start header also stores the CRC of the end header, which is the last thing in the file.
fn sevenzip_end_ok(d: &Disk, start: u64) -> bool {
    let h = d.read_vec(start, 32);
    if h.len() < 32 {
        return false;
    }
    let (off, n) = (u64le(&h, 12), u64le(&h, 20));
    if n == 0 || n > 256 << 20 {
        return false;
    }
    let Some(at) = start.checked_add(32).and_then(|x| x.checked_add(off)) else { return false };
    let b = d.read_vec(at, n as usize);
    b.len() as u64 == n && crc32(&b) == u32le(&h, 28)
}

pub fn sqlite(d: &Disk, start: u64, _l: u64) -> Option<u64> {
    let h = d.read_vec(start, 100);
    if h.len() < 100 || &h[..16] != b"SQLite format 3\0" {
        return None;
    }
    let mut page = u16be(&h, 16) as u64;
    if page == 1 {
        page = 65536;
    }
    if page < 512 || !page.is_power_of_two() {
        return None;
    }
    let pages = u32be(&h, 28) as u64;
    (pages > 0 && u32be(&h, 24) == u32be(&h, 92)).then_some(page * pages)
}

pub fn png(d: &Disk, start: u64, limit: u64) -> Option<u64> {
    if d.read_vec(start, 8) != b"\x89PNG\r\n\x1a\n" {
        return None;
    }
    let mut pos = start + 8;
    while pos + 12 <= limit {
        let h = d.read_vec(pos, 8);
        if h.len() < 8 {
            return None;
        }
        let len = u32be(&h, 0) as u64;
        if !h[4..8].iter().all(|c| c.is_ascii_alphabetic()) || len > 0x7FFF_FFFF {
            return None;
        }
        pos += 12 + len;
        if &h[4..8] == b"IEND" {
            return Some(pos - start);
        }
    }
    None
}

pub fn jpeg(d: &Disk, start: u64, limit: u64) -> Option<u64> {
    if d.read_vec(start, 3) != b"\xff\xd8\xff" {
        return None;
    }
    let mut pos = start + 2;
    let mut mpf: Option<(u64, Vec<u8>)> = None; // (file offset of the MP header, its bytes)
    while pos + 2 <= limit {
        let m = d.read_vec(pos, ((limit - pos) as usize).min(4));
        if m.len() < 2 || m[0] != 0xFF {
            return None;
        }
        let mk = m[1];
        if mk == 0xFF {
            pos += 1;
            continue;
        }
        if mk == 0xD9 {
            let end = pos + 2;
            let all = mpf.and_then(|(base, b)| mpf_end(d, base, &b, end, limit)).unwrap_or(end);
            return Some(all - start);
        }
        if mk == 0xD8 && pos > start {
            return None; // a second start-of-image: this walk has run into another JPEG
        }
        if (0xD0..=0xD8).contains(&mk) || mk == 0x01 {
            pos += 2;
            continue;
        }
        if m.len() < 4 {
            return None;
        }
        let seg = u16be(&m, 2) as u64;
        if seg < 2 {
            return None;
        }
        if mk == 0xE2 && mpf.is_none() && seg >= 14 {
            let b = d.read_vec(pos + 4, (seg - 2) as usize);
            if b.starts_with(b"MPF\0") {
                mpf = Some((pos + 8, b[4..].to_vec()));
            }
        }
        pos += 2 + seg;
        if mk != 0xDA {
            continue;
        }
        // entropy-coded scan data: next marker that is not stuffing/restart
        let mut found = None;
        while pos < limit && found.is_none() {
            let buf = d.read_vec(pos, ((limit - pos) as usize).min(1 << 20));
            if buf.len() < 2 {
                return None;
            }
            let mut i = 0;
            while i + 1 < buf.len() {
                // Compressed image data cannot hold the start of another file. If one
                // begins at a sector boundary, this JPEG's tail was overwritten.
                if (pos + i as u64).is_multiple_of(512) && intruder(d, &buf[i..], pos + i as u64, true) {
                    return None;
                }
                if buf[i] == 0xFF {
                    let n = buf[i + 1];
                    if n != 0 && !(0xD0..=0xD7).contains(&n) && n != 0xFF {
                        found = Some(pos + i as u64);
                        break;
                    }
                }
                i += 1;
            }
            if found.is_none() {
                pos += buf.len() as u64 - 1;
            }
        }
        pos = found?;
    }
    None
}

/// Multi-Picture Format (CIPA DC-007): several JPEGs in one file, used by MPO
/// stereo/burst files and by Ultra HDR photos (main image + gain map). The first
/// image carries an index of every image's size and offset. Returns the end of
/// the last image, but only if every indexed image starts with a JPEG marker and
/// the last one ends with EOI; otherwise the caller keeps the first image's end.
fn mpf_end(d: &Disk, base: u64, b: &[u8], first_end: u64, limit: u64) -> Option<u64> {
    let le = match b.get(..4)? {
        b"II*\0" => true,
        b"MM\0*" => false,
        _ => return None,
    };
    let u16 = |o: usize| b.get(o..o + 2).map(|x| if le { u16le(x, 0) } else { u16be(x, 0) });
    let u32 = |o: usize| b.get(o..o + 4).map(|x| if le { u32le(x, 0) } else { u32be(x, 0) });
    let ifd = u32(4)? as usize;
    let n = u16(ifd)? as usize;
    let mut end = first_end;
    for i in 0..n.min(32) {
        let e = ifd + 2 + 12 * i;
        if u16(e)? != 0xB002 {
            continue; // MP Entry: 16 bytes per image
        }
        let (count, at) = (u32(e + 4)? as usize, u32(e + 8)? as usize);
        if count % 16 != 0 || count / 16 > 256 {
            return None;
        }
        for k in 0..count / 16 {
            let (size, off) = (u32(at + 16 * k + 4)? as u64, u32(at + 16 * k + 8)? as u64);
            if off == 0 {
                continue; // the first image
            }
            let (s, e2) = (base + off, base + off + size);
            if s < first_end || e2 > limit || size < 4 || d.read_vec(s, 2) != b"\xff\xd8" {
                return None;
            }
            end = end.max(e2);
        }
    }
    (end > first_end && d.read_vec(end - 2, 2) == b"\xff\xd9").then_some(end)
}

pub fn gif(d: &Disk, start: u64, limit: u64) -> Option<u64> {
    let h = d.read_vec(start, 13);
    if h.len() < 13 || !(&h[..6] == b"GIF87a" || &h[..6] == b"GIF89a") {
        return None;
    }
    let mut pos = start + 13;
    if h[10] & 0x80 != 0 {
        pos += 3 * (2u64 << (h[10] & 7));
    }
    let sub = |mut p: u64| -> Option<u64> {
        while p < limit {
            let b = *d.read_vec(p, 1).first()?;
            p += 1 + b as u64;
            if b == 0 {
                return Some(p);
            }
        }
        None
    };
    while pos < limit {
        match *d.read_vec(pos, 1).first()? {
            0x3B => return Some(pos + 1 - start),
            0x21 => pos = sub(pos + 2)?,
            0x2C => {
                let dsc = d.read_vec(pos, 10);
                if dsc.len() < 10 {
                    return None;
                }
                pos += 10;
                if dsc[9] & 0x80 != 0 {
                    pos += 3 * (2u64 << (dsc[9] & 7));
                }
                pos = sub(pos + 1)?;
            }
            _ => return None,
        }
    }
    None
}

pub fn bmp(d: &Disk, start: u64, _l: u64) -> Option<u64> {
    let h = d.read_vec(start, 30);
    if h.len() < 30 || &h[..2] != b"BM" {
        return None;
    }
    let (size, pixels, dib) = (u32le(&h, 2) as u64, u32le(&h, 10) as u64, u32le(&h, 14));
    // reserved words are zero, pixel data starts after both headers and inside the file
    if u32le(&h, 6) != 0 || pixels < 14 + dib as u64 || pixels >= size {
        return None;
    }
    let (planes, bpp) = if dib == 12 { (u16le(&h, 22), u16le(&h, 24)) } else { (u16le(&h, 26), u16le(&h, 28)) };
    (matches!(dib, 12 | 40 | 52 | 56 | 64 | 108 | 124) && planes == 1 && matches!(bpp, 1 | 4 | 8 | 16 | 24 | 32)).then_some(size).filter(|&s| s > 26)
}

pub fn riff(d: &Disk, start: u64, _l: u64) -> Option<u64> {
    let h = d.read_vec(start, 16);
    if h.len() < 16 || &h[..4] != b"RIFF" || !matches!(&h[8..12], b"WAVE" | b"WEBP" | b"AVI ") {
        return None;
    }
    if !h[12..16].iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ') {
        return None; // the first chunk id follows the form type
    }
    let n = u32le(&h, 4) as u64;
    (n >= 12).then_some(8 + n)
}

/// PDF size. A PDF ends `startxref <N> %%EOF`, where N is the offset (from the
/// start of the file) of its cross-reference table or stream, and a file
/// saved incrementally has several such endings. We take the LAST `%%EOF`
/// whose N really points at `xref` or an `n g obj` object inside this file.
/// A bare `%%EOF` in later, unrelated data (source code, a text about PDF)
/// fails that check and is ignored; the old rule (last `%%EOF` before the next
/// `%PDF-`) let one 22 KB PDF swallow 31 MB in tests/text_bench.py.
/// If no ending validates (damaged xref), fall back to the first `%%EOF`.
pub fn pdf(d: &Disk, start: u64, limit: u64) -> Option<u64> {
    if d.read_vec(start, 5) != b"%PDF-" {
        return None;
    }
    let stop = limit.min(start + (512 << 20));
    let stop = d.find(b"%PDF-", start + 5, stop).unwrap_or(stop);
    let (mut first, mut valid, mut pos) = (None, None, start);
    while let Some(i) = d.find(b"%%EOF", pos, stop) {
        first.get_or_insert(i);
        if pdf_xref_ok(d, start, i) {
            valid = Some(i);
        }
        pos = i + 5;
    }
    let mut end = valid.or(first)? + 5;
    let eol = d.read_vec(end, 2);
    if eol.starts_with(b"\r\n") {
        end += 2;
    } else if eol.first().is_some_and(|&c| c == b'\n' || c == b'\r') {
        end += 1;
    }
    Some(end - start)
}

/// Does the `startxref <N>` just before the `%%EOF` at `eof` point at a
/// cross-reference table (`xref`) or stream (`n g obj`) of the PDF at `start`?
fn pdf_xref_ok(d: &Disk, start: u64, eof: u64) -> bool {
    let from = eof.saturating_sub(48).max(start);
    let tail = d.read_vec(from, (eof - from) as usize);
    // lossy: the bytes before `startxref` can be the tail of a compressed xref stream
    let t = String::from_utf8_lossy(&tail);
    let Some(k) = t.rfind("startxref") else { return false };
    let num = t[k + 9..].trim();
    let Ok(n) = num.parse::<u64>() else { return false };
    if n == 0 || start + n >= eof {
        return false; // 0 is the placeholder in the first section of a linearized file
    }
    let at = d.read_vec(start + n, 24);
    let at = String::from_utf8_lossy(&at);
    let at = at.trim_start();
    if at.starts_with("xref") {
        return true;
    }
    let mut w = at.split_ascii_whitespace();
    matches!((w.next().map(|x| x.parse::<u64>().is_ok()), w.next().map(|x| x.parse::<u64>().is_ok()), w.next()), (Some(true), Some(true), Some(o)) if o.starts_with("obj"))
}

/// HDF5 (Keras .h5 / .hdf5 models): the superblock stores the end-of-file
/// address. v0: offsets at 24 (v1: 28) = base, free-space, EOF; v2/v3: at 12 =
/// base, extension, EOF. Size-of-offsets is byte 13 (v0/v1) or 9 (v2/v3).
fn hdf5(d: &Disk, off: u64, limit: u64) -> Option<u64> {
    let h = d.read_vec(off, 64);
    if h.len() < 56 {
        return None;
    }
    let ver = h[8];
    let (so, at) = match ver {
        0 => (h[13] as usize, 24),
        1 => (h[13] as usize, 28),
        2 | 3 => (h[9] as usize, 12),
        _ => return None,
    };
    if so != 8 && so != 4 {
        return None;
    }
    let rd = |p: usize| -> Option<u64> {
        let b = h.get(p..p + so)?;
        Some(b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64))
    };
    let base = rd(at)?;
    let eof = rd(at + 2 * so)?;
    let size = base.checked_add(eof)?;
    (size >= 64 && off.checked_add(size)? <= limit).then_some(size)
}

/// Is this sector boundary the start of some other file? `w` is the data from
/// the boundary on. True for a known signature whose own size rule accepts it,
/// and (when `text` is set) for 64 bytes of plain ASCII text, which compressed
/// data does not produce (chance about (97/256)^64).
fn intruder(d: &Disk, w: &[u8], off: u64, text: bool) -> bool {
    if text && w.len() >= 64 && w[..64].iter().all(|&b| matches!(b, 9 | 10 | 13) || (0x20..0x7f).contains(&b)) {
        return true;
    }
    SIGNATURES.iter().any(|(key, magic, max)| {
        w.starts_with(magic)
            && match *key {
                "jpeg" | "png" | "gif" | "pdf" | "sqlite" | "7z" | "hdf5" => true, // long or self-checking magic
                k => sizer(k).is_some_and(|f| f(d, off, d.size.min(off.saturating_add(*max))).is_some()),
            }
    })
}

/// Every PNG chunk carries a CRC-32 of its type and data. All of them matching proves the whole file.
fn png_crcs_ok(d: &Disk, start: u64, size: u64) -> bool {
    let (mut pos, end) = (start + 8, start + size);
    while pos + 12 <= end {
        let h = d.read_vec(pos, 8);
        if h.len() < 8 {
            return false;
        }
        let len = u32be(&h, 0) as u64;
        if pos + 12 + len > end {
            return false;
        }
        let mut c = crate::rar::codec::crc32_update(0, &h[4..8]);
        let mut at = pos + 8;
        while at < pos + 8 + len {
            let b = d.read_vec(at, (pos + 8 + len - at).min(1 << 20) as usize);
            if b.is_empty() {
                return false;
            }
            c = crate::rar::codec::crc32_update(c, &b);
            at += b.len() as u64;
        }
        let stored = d.read_vec(pos + 8 + len, 4);
        if stored.len() < 4 || u32be(&stored, 0) != c {
            return false;
        }
        pos += 12 + len;
    }
    pos == end
}

/// A GIF has no checksums. Its end is taken as proven unless another file starts at a sector boundary inside it.
fn no_intruder(d: &Disk, start: u64, size: u64) -> bool {
    let mut off = (start + 1).div_ceil(512) * 512;
    while off < start + size {
        let w = d.read_vec(off, 16);
        if intruder(d, &w, off, false) {
            return false;
        }
        off += 512;
    }
    true
}

/// Does the file's own structure prove where it ends?
/// true:  every chunk CRC matches (png), or the marker walk reached the end
///        marker with no other file starting inside (jpeg, gif),
///        or an offset stored at the end matches the start (zip, pdf),
///        or a CRC of the last bytes matches (7z).
/// false: the size is a number read from the header (riff, bmp, sqlite, gguf,
///        safetensors, hdf5). If the header is wrong or the tail was overwritten,
///        that range runs into other files, so the carver keeps scanning inside it.
pub fn end_proven(d: &Disk, start: u64, size: u64, key: &str) -> bool {
    match key {
        "zip" | "jpeg" => true, // zip: stored offsets match; jpeg: the scan walk rejects intruders itself
        "png" => png_crcs_ok(d, start, size),
        "gif" => no_intruder(d, start, size),
        "7z" => sevenzip_end_ok(d, start),
        "pdf" => {
            let end = start + size;
            let from = end.saturating_sub(16).max(start);
            let t = d.read_vec(from, (end - from) as usize);
            t.windows(5).rposition(|w| w == b"%%EOF").is_some_and(|i| pdf_xref_ok(d, start, from + i as u64))
        }
        _ => false,
    }
}

/// Carving signatures: (sizer key, magic at offset 0, maximum size).
pub const SIGNATURES: &[(&str, &[u8], u64)] = &[
    ("gguf", b"GGUF", 1 << 40),
    ("zip", b"PK\x03\x04", 8 << 30),
    ("7z", b"7z\xbc\xaf\x27\x1c", 64 << 30),
    ("sqlite", b"SQLite format 3\0", 64 << 30),
    ("pdf", b"%PDF-", 2 << 30),
    ("jpeg", b"\xff\xd8\xff", 256 << 20),
    ("png", b"\x89PNG\r\n\x1a\n", 256 << 20),
    ("gif", b"GIF87a", 64 << 20),
    ("gif", b"GIF89a", 64 << 20),
    ("riff", b"RIFF", 4 << 30),
    ("bmp", b"BM", 256 << 20),
    ("hdf5", b"\x89HDF\r\n\x1a\n", 1 << 40),
];

pub fn sizer(key: &str) -> Option<Sizer> {
    Some(match key {
        "gguf" => gguf,
        "safetensors" => safetensors,
        "zip" => zip,
        "7z" => sevenzip,
        "sqlite" => sqlite,
        "pdf" => pdf,
        "jpeg" => jpeg,
        "png" => png,
        "gif" => gif,
        "riff" => riff,
        "bmp" => bmp,
        "hdf5" => hdf5,
        _ => return None,
    })
}

/// Verify a recovered byte range [start, start+size) by its own structure.
/// Returns "complete", "truncated", "damaged" or "" when the type has no check.
pub fn verify(d: &Disk, start: u64, size: u64, kind: &str) -> &'static str {
    let limit = start + size;
    let exp = match kind {
        "zip" | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "ots" | "ott" | "odp" | "epub" | "pytorch" => {
            zip_from_tail(d, start, size)
        }
        "wav" | "webp" | "avi" => riff(d, start, limit),
        "pdf" => {
            let t = d.read_vec(limit.saturating_sub(2048).max(start), (size.min(2048)) as usize);
            return if crate::disk::memfind(&t, b"%%EOF").is_some() { "complete" } else { "damaged" };
        }
        "gguf" => match gguf_extent(d, start) {
            Some((end, _)) if size >= end => return "complete",
            Some(_) => return "truncated",
            None => None,
        },
        k => match sizer(k) {
            Some(f) => f(d, start, if matches!(k, "safetensors" | "7z" | "sqlite" | "bmp") { u64::MAX } else { limit }),
            None => return "",
        },
    };
    match exp {
        None => "damaged",
        Some(e) if e > size => "truncated",
        Some(_) => "complete",
    }
}
