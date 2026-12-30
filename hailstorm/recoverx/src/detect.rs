//! Identify a recovered file's real type from its first bytes (never from a name).

/// Returns (type key, canonical extension).
pub fn identify(h: &[u8]) -> (&'static str, &'static str) {
    let s = |o: usize, m: &[u8]| h.len() >= o + m.len() && &h[o..o + m.len()] == m;
    if s(0, b"GGUF") {
        return ("gguf", "gguf");
    }
    if h.len() > 10 && &h[8..10] == b"{\"" {
        let n = u64::from_le_bytes(h[..8].try_into().unwrap());
        if n > 1 && n < 100 << 20 {
            return ("safetensors", "safetensors");
        }
    }
    if s(0, b"\xff\xd8\xff") {
        return ("jpeg", "jpg");
    }
    if s(0, b"\x89PNG\r\n\x1a\n") {
        return ("png", "png");
    }
    if s(0, b"GIF87a") || s(0, b"GIF89a") {
        return ("gif", "gif");
    }
    if s(0, b"%PDF-") {
        return ("pdf", "pdf");
    }
    if s(0, b"PK\x03\x04") {
        if s(30, b"mimetype") {
            let rest = &h[38.min(h.len())..h.len().min(140)];
            let t = String::from_utf8_lossy(rest);
            for (m, k, e) in [
                ("opendocument.spreadsheet-template", "ots", "ots"),
                ("opendocument.spreadsheet", "ods", "ods"),
                ("opendocument.text-template", "ott", "ott"),
                ("opendocument.text", "odt", "odt"),
                ("opendocument.presentation", "odp", "odp"),
                ("epub+zip", "epub", "epub"),
            ] {
                if t.contains(m) {
                    return (k, e);
                }
            }
        }
        let name = |p: &[u8]| super::disk::memfind(h, p).is_some();
        if name(b"word/") {
            return ("docx", "docx");
        }
        if name(b"xl/") {
            return ("xlsx", "xlsx");
        }
        if name(b"ppt/") {
            return ("pptx", "pptx");
        }
        if name(b"data.pkl") {
            return ("pytorch", "pt");
        }
        return ("zip", "zip");
    }
    if s(0, b"7z\xbc\xaf\x27\x1c") {
        return ("7z", "7z");
    }
    if s(0, b"SQLite format 3\0") {
        return ("sqlite", "sqlite");
    }
    if s(0, b"RIFF") && s(8, b"WAVE") {
        return ("wav", "wav");
    }
    if s(0, b"RIFF") && s(8, b"WEBP") {
        return ("webp", "webp");
    }
    if s(0, b"RIFF") && s(8, b"AVI ") {
        return ("avi", "avi");
    }
    if s(4, b"ftyp") {
        return ("mp4", "mp4");
    }
    if s(0, b"ID3") {
        return ("mp3", "mp3");
    }
    if s(0, b"Rar!\x1a\x07") {
        return ("rar", "rar");
    }
    if s(0, b"\x1f\x8b") {
        return ("gzip", "gz");
    }
    if s(0, b"\xfd7zXZ\0") {
        return ("xz", "xz");
    }
    if s(0, b"BM") && h.len() >= 18 && matches!(super::disk::u32le(h, 14), 12 | 40 | 52 | 56 | 64 | 108 | 124) {
        return ("bmp", "bmp");
    }
    if s(0, b"\x89HDF\r\n\x1a\n") {
        return ("hdf5", "h5");
    }
    if s(0, b"\x7fELF") {
        return ("elf", "elf");
    }
    if s(0, b"MZ") {
        return ("exe", "exe");
    }
    if s(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return ("ole", "doc");
    }
    if !h.is_empty() && h.iter().all(|&b| b == 0) {
        return ("zeros", "bin");
    }
    if !h.is_empty() && std::str::from_utf8(&h[..h.len().min(4096)]).is_ok_and(|t| {
        t.chars().filter(|c| c.is_control() && !"\n\r\t".contains(*c)).count() * 100 <= t.len()
    }) {
        return ("text", "txt");
    }
    ("unknown", "bin")
}
