//! `recoverx rar`: report, rebuild and salvage a RAR archive.
use crate::disk::Disk;
use crate::{rar, util, Out};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;

/// Exit codes: 0 ok, 2 invalid input, 3 no data found, 4 output problem, 5 damage found.
pub fn run(source: &str, rebuild: Option<PathBuf>, extract: Option<PathBuf>, strict: bool, json: bool, force: bool) -> i32 {
    let d = match Disk::open(source) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: cannot open {source}: {e}");
            return 2;
        }
    };
    if d.size == 0 {
        eprintln!("error: file size is zero");
        return 2;
    }
    let mut r = rar::walk(&d);
    if r.version == 0 {
        eprintln!("error: no RAR signature found; not a RAR archive");
        return 2;
    }
    rar::verify(&d, &mut r);
    let entries: Vec<&rar::Entry> = r.blocks.iter().filter_map(|b| b.entry.as_ref()).collect();
    if json {
        println!("{}", rar::to_json(&r));
    } else {
        print!("{}", rar::summary(&r));
        for e in &entries {
            println!("  {:<22} m{} {:>12} {}", e.status.as_str(), e.method, e.unpacked, e.name);
        }
    }
    if entries.is_empty() && r.encrypted_headers {
        eprintln!("archive headers are encrypted; the file list needs the password");
        return 3;
    }
    if entries.is_empty() && r.blocks.len() <= 1 {
        eprintln!("no data found to repair");
        return 3;
    }
    if let Some(dst) = &rebuild {
        if let Err(msg) = util::check_output(dst, source, d.size, force) {
            eprintln!("error: {msg}");
            return 4;
        }
        let drop = |b: &rar::Block| strict && b.entry.as_ref().is_some_and(|e| e.status == rar::Status::CrcMismatch);
        match File::create(dst).map(BufWriter::new).and_then(|mut w| {
            let res = rar::rebuild(&d, &r, &mut w, &drop)?;
            w.flush()?;
            Ok(res)
        }) {
            Ok((n, kept, dropped)) => eprintln!("rebuilt {} ({n} bytes, {kept} blocks kept, {dropped} dropped)", dst.display()),
            Err(e) => {
                eprintln!("error: failed to create {}: {e}", dst.display());
                return 4;
            }
        }
    }
    if let Some(dir) = &extract {
        if let Err(e) = fs::create_dir_all(dir) {
            eprintln!("error: cannot create {}: {e}", dir.display());
            return 4;
        }
        let need: u64 = entries.iter().filter(|e| e.status == rar::Status::Ok && !e.is_dir).map(|e| e.packed).sum();
        if let Some(free) = util::free_bytes(dir) {
            if free < need {
                eprintln!("error: insufficient disk space ({free} free, {need} needed)");
                return 4;
            }
        }
        let mut csv = match File::create(dir.join("manifest.csv")) {
            Ok(f) => BufWriter::new(f),
            Err(e) => {
                eprintln!("error: {e}");
                return 4;
            }
        };
        let _ = writeln!(csv, "recovered_path,sha256,source,method,verified,notes");
        for b in &r.blocks {
            let Some(e) = &b.entry else { continue };
            if e.is_dir || e.service {
                continue;
            }
            if e.status != rar::Status::Ok {
                let _ = writeln!(csv, ",,{}@{},rar-salvage,not checked,{}", util::csvq(source), b.off, util::csvq(&format!("{} {}", e.status.as_str(), e.name)));
                continue;
            }
            let rel = Out::safe(&e.name);
            let mut path = dir.join(&rel);
            if path.exists() {
                path = util::unique(&path);
            }
            if let Some(p) = path.parent() {
                let _ = fs::create_dir_all(p);
            }
            // stream the entry: stored files can be larger than memory
            let written = File::create(&path).and_then(|f| {
                let mut w = BufWriter::new(f);
                let (mut crc, mut sha) = (0u32, Sha256::new());
                let mut buf = vec![0u8; 1 << 20];
                let (mut at, end) = (e.data_off, e.data_off + e.packed);
                while at < end {
                    let n = ((end - at) as usize).min(buf.len());
                    d.read_at(at, &mut buf[..n]);
                    crc = rar::crc32_update(crc, &buf[..n]);
                    sha.update(&buf[..n]);
                    w.write_all(&buf[..n])?;
                    at += n as u64;
                }
                w.flush()?;
                Ok((crc, hex(&sha.finalize())))
            });
            match written {
                Ok((crc, sha)) => {
                    let ok = e.crc.is_none_or(|want| want == crc);
                    let _ = writeln!(csv, "{},{},{}@{},rar-store,{},{}", util::csvq(&path.display().to_string()), sha, util::csvq(source), b.off, if ok { "pass" } else { "fail" }, util::csvq(&e.name));
                }
                Err(err) => {
                    let _ = writeln!(csv, ",,{}@{},rar-store,fail,{}", util::csvq(source), b.off, util::csvq(&format!("write error {err}: {}", e.name)));
                }
            }
        }
        let _ = csv.flush();
        eprintln!("manifest: {}", dir.join("manifest.csv").display());
    }
    if r.damaged.is_empty() && entries.iter().all(|e| !matches!(e.status, rar::Status::CrcMismatch | rar::Status::Truncated)) { 0 } else { 5 }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

