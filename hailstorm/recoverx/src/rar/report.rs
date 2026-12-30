//! Text and JSON views of a walk report.
use super::Report;
use std::fmt::Write as _;

pub fn summary(r: &Report) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "RAR{} signature at {} ({} bytes)", if r.version == 5 { "5" } else { "4" }, r.sig_off, r.file_len);
    let _ = writeln!(
        s,
        "  flags: volume={} vol#={:?} solid={} recovery_record={} locked={} encrypted_headers={} end_found={}",
        r.volume, r.volume_number, r.solid, r.recovery_record, r.locked, r.encrypted_headers, r.end_found
    );
    for (a, z) in &r.damaged {
        let _ = writeln!(s, "  damaged: bytes {a}..{z} ({} bytes skipped by resync)", z - a);
    }
    s
}

pub fn json_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o
}

pub fn to_json(r: &Report) -> String {
    let mut s = String::new();
    let _ = write!(
        s,
        "{{\"version\":{},\"sig_off\":{},\"file_len\":{},\"volume\":{},\"volume_number\":{},\"solid\":{},\"recovery_record\":{},\"locked\":{},\"encrypted_headers\":{},\"main_found\":{},\"end_found\":{},\"damaged\":[",
        r.version,
        r.sig_off,
        r.file_len,
        r.volume,
        r.volume_number.map(|v| v.to_string()).unwrap_or("null".into()),
        r.solid,
        r.recovery_record,
        r.locked,
        r.encrypted_headers,
        r.main_found,
        r.end_found
    );
    for (i, (a, z)) in r.damaged.iter().enumerate() {
        let _ = write!(s, "{}[{a},{z}]", if i > 0 { "," } else { "" });
    }
    s.push_str("],\"entries\":[");
    let mut first = true;
    for b in &r.blocks {
        let Some(e) = &b.entry else { continue };
        let _ = write!(
            s,
            "{}{{\"name\":\"{}\",\"offset\":{},\"hdr_len\":{},\"packed\":{},\"unpacked\":{},\"method\":{},\"crc32\":{},\"dir\":{},\"service\":{},\"encrypted\":{},\"solid\":{},\"split_before\":{},\"split_after\":{},\"status\":\"{}\"}}",
            if first { "" } else { "," },
            json_escape(&e.name),
            b.off,
            b.hdr_len,
            e.packed,
            e.unpacked,
            e.method,
            e.crc.map(|c| c.to_string()).unwrap_or("null".into()),
            e.is_dir,
            e.service,
            e.encrypted,
            e.solid,
            e.split_before,
            e.split_after,
            e.status.as_str()
        );
        first = false;
    }
    s.push_str("]}");
    s
}
