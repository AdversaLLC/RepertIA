//! Signature carving with exact sizes from format structure.
//! PhotoRec-style: headers are only accepted on block boundaries (the file
//! system's cluster size when known). DMDE-style: optionally only in clusters the
//! file system marks free, so live files are never re-carved.
use crate::detect::identify;
use crate::disk::Disk;
use crate::structure::{end_proven, safetensors, sizer, SIGNATURES};

pub struct Hit {
    pub offset: u64,
    pub size: u64,
    pub kind: &'static str,
    pub ext: &'static str,
    /// The file's structure proves where it ends (see structure::end_proven).
    /// When false the size is a header field, and scanning continues inside the range.
    pub proven: bool,
    /// Set for an extra text hit: offset of the longer text hit this one lies inside.
    pub inside: Option<u64>,
}

/// Does this look like the first bytes of a text file? Used only at cluster
/// boundaries inside a longer text run, where stale text from an older file
/// can run straight into the start of the next one. Patterns were measured on
/// 12,000 real text files (docs/sdd-round2): about half start with one of
/// them, and 0.25% of interior cluster boundaries match by chance.
pub fn file_start(w: &[u8]) -> bool {
    const STARTS: &[&[u8]] = &[
        b"<?xml", b"<!DOCTYPE", b"<!doctype", b"<html", b"<svg", b"/*", b"//", b"\"\"\"", b"'''", b"r\"\"\"",
        b"# ", b"#\n", b"#!", b"#if", b"#include", b"#pragma", b"#define", b"import ", b"from ", b"package ", b"use ",
        b"module", b"namespace ", b"using ", b"\"use strict\"", b"'use strict'", b"export ", b"const ", b"function ",
        b"{\n", b"{\r", b"{\"", b"[\n", b"[{", b"[\"", b"---\n",
    ];
    STARTS.iter().any(|p| w.starts_with(p))
}

/// Bytes allowed in a text file: tab, LF, FF, CR, printable ASCII, and UTF-8 lead/continuation bytes.
fn text_byte(b: u8) -> bool {
    matches!(b, 9 | 10 | 12 | 13) || (0x20..0x7f).contains(&b) || b >= 0x80
}

/// Pick an extension for carved text from its content (first 64 KiB).
pub fn text_ext(t: &str) -> &'static str {
    let first = t.lines().next().unwrap_or("");
    let head = t.trim_start();
    if first.starts_with("#!") {
        return if first.contains("python") { "py" } else { "sh" };
    }
    if head.starts_with("<?xml") {
        return "xml";
    }
    let low = head.get(..head.len().min(200)).unwrap_or("").to_ascii_lowercase();
    if low.starts_with("<!doctype html") || low.starts_with("<html") {
        return "html";
    }
    let tail = t.trim_end();
    // JSON object/array: the first thing inside the bracket is a string, a nested value or the closing bracket
    let inner = head.get(1..).unwrap_or("").trim_start();
    if (head.starts_with('{') && tail.ends_with('}') && inner.starts_with(['"', '}']))
        || (head.starts_with('[') && tail.ends_with(']') && inner.starts_with(['"', '{', '[', ']', '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']))
    {
        return "json";
    }
    // Score code markers line by line. Lines inside ``` fences belong to a
    // Markdown document and are not scored as code. Code is decided before
    // Markdown because `# comment` lines look like Markdown headings.
    let (mut py, mut md, mut c, mut rs, mut js, mut fences) = (0, 0, 0, 0, 0, 0);
    for l in t.lines().take(4000) {
        let x = l.trim_start();
        if l.starts_with("```") {
            fences += 1;
            continue;
        }
        if fences % 2 == 1 {
            continue;
        }
        let colon = x.trim_end().ends_with(':');
        if (x.starts_with("import ") && !x.ends_with(';'))
            || (x.starts_with("from ") && x.contains(" import "))
            || x.starts_with("if __name__")
            || (colon && ["def ", "class ", "if ", "elif ", "else", "for ", "while ", "with ", "try", "except", "async def "].iter().any(|k| x.starts_with(k)))
        {
            py += 1;
        }
        // preprocessor lines, with or without a space after '#'
        let pp = x.strip_prefix('#').map(str::trim_start).unwrap_or("");
        if ["include", "define ", "ifndef ", "ifdef ", "endif", "pragma ", "undef "].iter().any(|k| pp.starts_with(k)) || ["typedef ", "extern ", "struct ", "static "].iter().any(|k| x.starts_with(k)) {
            c += 1;
        }
        if x.starts_with("fn ") || x.starts_with("pub fn ") || (x.starts_with("use ") && x.ends_with(';')) || x.starts_with("impl ") {
            rs += 1;
        }
        if x.starts_with("function ") || (x.starts_with("const ") && x.contains(" = ") && c == 0) || x.starts_with("export ") || x.contains("=> {") {
            js += 1;
        }
        if l.starts_with("# ") || l.starts_with("## ") || l.starts_with("### ") || l.starts_with("- [") || (l.contains("](") && l.contains('[')) || l.starts_with("| ") {
            md += 1;
        }
    }
    if fences >= 2 {
        return "md";
    }
    let code = [(py, "py"), (c, "c"), (rs, "rs"), (js, "js")].into_iter().max_by_key(|v| v.0).unwrap();
    if code.0 >= 2 {
        code.1
    } else if md >= 2 {
        "md"
    } else {
        "txt"
    }
}

/// What counts as a carvable text file. `min` bytes and `lines` newline count
/// are tuned on tests/text_bench.py (see docs/RSI_ROUND_1.md).
#[derive(Clone, Copy)]
pub struct TextRule {
    pub min: u64,
    pub lines: u64,
    /// also report likely file starts inside a longer text hit (see file_start)
    pub inner: bool,
}

pub fn text_extent(d: &Disk, off: u64, limit: u64, rule: TextRule) -> Option<(u64, &'static str)> {
    const CAP: u64 = 64 << 20;
    const HEAD: usize = 65536;
    let limit = limit.min(off + CAP);
    let mut n = 0u64; // bytes accepted as valid text so far
    let mut carry: Vec<u8> = Vec::new(); // an incomplete UTF-8 sequence cut by a chunk edge
    let mut head = String::new(); // first 64 KiB, for choosing the extension
    let mut has_ws = false;
    let mut newlines = 0u64;
    let mut chunk = 4096u64; // small first read: most non-text blocks are rejected here
    let mut ended = false;
    while !ended && off + n + (carry.len() as u64) < limit {
        let at = off + n + carry.len() as u64;
        let buf = d.read_vec(at, chunk.min(limit - at) as usize);
        if buf.is_empty() {
            break;
        }
        chunk = 1 << 20;
        let stop = buf.iter().position(|&b| !text_byte(b));
        ended = stop.is_some();
        carry.extend_from_slice(&buf[..stop.unwrap_or(buf.len())]);
        let valid = match std::str::from_utf8(&carry) {
            Ok(_) => carry.len(),
            // a byte sequence that can never be UTF-8: this is binary data, not text
            Err(e) if e.error_len().is_some() => return None,
            Err(e) => e.valid_up_to(), // sequence cut by the chunk edge: keep its bytes for the next round
        };
        let t = std::str::from_utf8(&carry[..valid]).ok()?;
        has_ws |= t.contains([' ', '\n', '\t']);
        newlines += t.bytes().filter(|&b| b == b'\n').count() as u64;
        if head.len() < HEAD {
            let room = (0..=t.len().min(HEAD - head.len())).rev().find(|&i| t.is_char_boundary(i)).unwrap_or(0);
            head.push_str(&t[..room]);
        }
        n += valid as u64;
        carry.drain(..valid);
    }
    // `carry` now holds at most a cut-off sequence (1-3 bytes) that is not part of the text
    // minified JSON is one long line with no white space at all
    let json_shaped = head.starts_with(['{', '[']) && head.contains('"');
    if n < rule.min.max(1) || !(has_ws || json_shaped) || newlines < rule.lines {
        return None;
    }
    let end = off + n + carry.len() as u64;
    if end < d.size && !end.is_multiple_of(512) {
        let sector_end = (end.div_ceil(512) * 512).min(d.size);
        if d.read_vec(end, (sector_end - end) as usize).iter().any(|&b| b != 0) {
            return None;
        }
    }
    Some((n, text_ext(&head)))
}

/// `origin` anchors the alignment grid: file starts are looked for at origin + k * align.
/// For a file system this must be where cluster 0 of the data area begins. A FAT data
/// area starts after the reserved sectors, the FATs and the root directory, which is
/// usually not a multiple of the cluster size from the start of the volume.
#[allow(clippy::too_many_arguments)]
pub fn carve(d: &Disk, start: u64, end: u64, origin: u64, align: u64, text: Option<TextRule>, allocated: &dyn Fn(u64) -> bool, mut on_hit: impl FnMut(Hit)) {
    const CH: u64 = 32 << 20;
    let align = align.max(1);
    let mut pos = start;
    let mut next_free = start;
    let mut run: Option<(u64, u64)> = None; // the text hit being skipped: (offset, end)
    while pos < end {
        let buf = d.read_vec(pos, (CH + 64).min(end - pos + 64) as usize);
        if buf.is_empty() {
            break;
        }
        let scan = (CH as usize).min(buf.len());
        let mut off = if pos <= origin { origin } else { origin + (pos - origin).div_ceil(align) * align };
        while off < pos + scan as u64 {
            let i = (off - pos) as usize;
            let here = off;
            off += align;
            if allocated(here) {
                continue;
            }
            let w = &buf[i..];
            if here < next_free {
                // inside a proven file or a text run: nothing to do, except a likely file start inside text
                if let Some((outer, run_end)) = run.filter(|r| here < r.1 && text.is_some_and(|t| t.inner) && file_start(w)) {
                    let size = run_end - here;
                    let head = d.read_vec(here, size.min(65536) as usize);
                    let head = String::from_utf8_lossy(&head);
                    on_hit(Hit { offset: here, size, kind: "text", ext: text_ext(&head), proven: false, inside: Some(outer) });
                }
                continue;
            }
            let mut hit = false;
            let safet = w.len() >= 10 && &w[8..10] == b"{\"";
            for (key, max) in SIGNATURES.iter().filter(|s| w.starts_with(s.1)).map(|s| (s.0, s.2)).chain(safet.then_some(("safetensors", 1u64 << 40))) {
                let f = if key == "safetensors" { safetensors } else { sizer(key).unwrap() };
                let limit = d.size.min(here.saturating_add(max)).min(end);
                let Some(size) = f(d, here, limit) else { continue };
                if size < 16 || here + size > end {
                    continue;
                }
                let head = d.read_vec(here, 16384);
                let (kind, ext) = identify(&head);
                if matches!(kind, "unknown" | "zeros" | "text") {
                    continue; // structure looked valid but content does not confirm it
                }
                let proven = end_proven(d, here, size, key);
                on_hit(Hit { offset: here, size, kind, ext, proven, inside: None });
                if proven {
                    next_free = here + size; // only a proven range is skipped
                }
                hit = true;
                break;
            }
            if let (false, Some(rule), true) = (hit, text, w.first().is_some_and(|&b| text_byte(b))) {
                if let Some((size, ext)) = text_extent(d, here, end.min(d.size), rule) {
                    on_hit(Hit { offset: here, size, kind: "text", ext, proven: false, inside: None });
                    next_free = here + size;
                    run = Some((here, here + size));
                }
            }
        }
        pos += CH;
    }
}
